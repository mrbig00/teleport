/*
 * Teleport
 * Copyright (C) 2026  Gravitational, Inc.
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Affero General Public License for more details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */
package web

// sonrisa: OIDC — proxy-side OIDC SSO route tests. The auth service's OIDC
// engine is reached exclusively through authclient.ClientI (what the real
// proxy dials over the network), so these tests drive the three bound handlers
// against a fake client: fully offline and deterministic.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gravitational/trace"
	"github.com/julienschmidt/httprouter"
	"github.com/stretchr/testify/require"

	"github.com/gravitational/teleport/api/types"
	"github.com/gravitational/teleport/lib/auth"
	"github.com/gravitational/teleport/lib/auth/authclient"
	"github.com/gravitational/teleport/lib/client"
	"github.com/gravitational/teleport/lib/client/sso"
	"github.com/gravitational/teleport/lib/limiter"
	"github.com/gravitational/teleport/lib/secret"
	"github.com/gravitational/teleport/lib/utils/log/logtest"
	"github.com/gravitational/teleport/lib/web/app"
)

// testOIDCPubKey is a canned authorized_keys-formatted SSH public key.
const testOIDCPubKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIP7Kq1zP2Rk4Y1o0FQpZ3jJvB0nXhKm4sTqLdR2eN5uG test-key"

// testOIDCSecretKey is a valid 32-byte hex-encoded [secret.Key] as tsh would
// place in its redirect_url secret_key query parameter.
const testOIDCSecretKey = "4142434445464748414243444546474841424344454647484142434445464748"

// testOIDCPubKeyB64 is [testOIDCPubKey] base64-encoded for JSON transport
// (SSOLoginConsoleReq.SSHPubKey is []byte).
var testOIDCPubKeyB64 = base64.StdEncoding.EncodeToString([]byte(testOIDCPubKey))

// oidcFakeAuth is a minimal authclient.ClientI that only implements the three
// OIDC methods the proxy handlers call. Any other method call panics (nil
// interface), which is a loud, desirable failure in these tests.
type oidcFakeAuth struct {
	authclient.ClientI

	createRequests []types.OIDCAuthRequest
	createReply    func(req types.OIDCAuthRequest) (*types.OIDCAuthRequest, error)
	getRequest     func(id string) (*types.OIDCAuthRequest, error)
	validate       func(q url.Values) (*authclient.OIDCAuthResponse, error)
}

func (f *oidcFakeAuth) CreateOIDCAuthRequest(_ context.Context, req types.OIDCAuthRequest) (*types.OIDCAuthRequest, error) {
	f.createRequests = append(f.createRequests, req)
	if f.createReply != nil {
		return f.createReply(req)
	}
	return &types.OIDCAuthRequest{
		Type:        req.Type,
		StateToken:  "fake-state-token",
		RedirectURL: "https://idp.example.com/authorize?state=fake-state-token",
	}, nil
}

func (f *oidcFakeAuth) GetOIDCAuthRequest(_ context.Context, id string) (*types.OIDCAuthRequest, error) {
	if f.getRequest != nil {
		return f.getRequest(id)
	}
	return nil, trace.NotFound("auth request %q not found", id)
}

func (f *oidcFakeAuth) ValidateOIDCAuthCallback(_ context.Context, q url.Values) (*authclient.OIDCAuthResponse, error) {
	if f.validate != nil {
		return f.validate(q)
	}
	return nil, trace.BadParameter("unexpected callback")
}

// newOIDCTestHandler builds a Handler with only the three OIDC routes bound,
// using the exact same registrations (and wrappers) that
// bindDefaultEndpoints adds next to the GitHub ones. Note that routes are
// registered without the /v1 prefix: the real server strips it at the outer
// APIHandler layer (see the v1Prefix handling in NewHTTPHandler).
func newOIDCTestHandler(t *testing.T, fake authclient.ClientI, rates ...limiter.Rate) *Handler {
	t.Helper()

	if len(rates) == 0 {
		// The production limiter allows 1 request/second with burst 2, which
		// a handful of parallel subtests would trip; build a generous limiter
		// with the same constructor the real handler uses.
		rates = []limiter.Rate{{Period: time.Minute, Average: 1_000_000, Burst: 1_000_000}}
	}
	lim, err := limiter.NewRateLimiter(limiter.Config{
		Rates:          rates,
		MaxConnections: 1_000_000,
	})
	require.NoError(t, err)

	h := &Handler{
		logger:      logtest.NewLogger(),
		cfg:         Config{ProxyClient: fake},
		limiter:     lim,
		highLimiter: lim,
	}
	h.Router = *httprouter.New()
	h.GET("/webapi/oidc/login/web", h.WithRedirect(h.oidcLoginWeb))
	h.GET("/webapi/oidc/callback", h.WithMetaRedirect(h.oidcCallback))
	h.POST("/webapi/oidc/login/console", h.WithLimiter(h.oidcLoginConsole))
	return h
}

func oidcWebLoginRequest(t *testing.T, query string, cookies ...*http.Cookie) *http.Request {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, "https://proxy.example.com/webapi/oidc/login/web?"+query, nil)
	require.NoError(t, err)
	req.RemoteAddr = "192.168.1.1:1234"
	req.Header.Set("User-Agent", "teleport-oidc-test")
	for _, c := range cookies {
		req.AddCookie(c)
	}
	return req
}

func oidcCallbackRequest(t *testing.T, params url.Values, cookies ...*http.Cookie) *http.Request {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, "https://proxy.example.com/webapi/oidc/callback?"+params.Encode(), nil)
	require.NoError(t, err)
	req.RemoteAddr = "192.168.1.1:1234"
	for _, c := range cookies {
		req.AddCookie(c)
	}
	return req
}

func oidcConsoleRequest(t *testing.T, body string) *http.Request {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, "https://proxy.example.com/webapi/oidc/login/console", strings.NewReader(body))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "192.168.1.1:1234"
	return req
}

func sendOIDCRequest(t *testing.T, h *Handler, req *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// metaRedirectTarget extracts the redirect target from a WithMetaRedirect
// (HTML meta refresh) response body.
func metaRedirectTarget(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	require.Equal(t, http.StatusOK, rec.Code)
	u, err := app.GetURLFromMetaRedirect(strings.NewReader(rec.Body.String()))
	require.NoError(t, err)
	return u
}

func newTestWebSession(t *testing.T, user string, expiry time.Time) types.WebSession {
	t.Helper()
	sess, err := types.NewWebSession("test-session-id", types.KindWebSession, types.WebSessionSpecV2{
		User:    user,
		Expires: expiry,
	})
	require.NoError(t, err)
	return sess
}

// TestOIDCRoutesBound verifies the three OIDC endpoints are registered on the
// handler with their wrappers, and that the wrappers produce a 302 /
// meta-refresh rather than surfacing handler return values as JSON.
func TestOIDCRoutesBound(t *testing.T) {
	t.Parallel()

	fake := &oidcFakeAuth{}
	h := newOIDCTestHandler(t, fake)

	// Web login: reachable, answers with a 302 to the IdP URL auth returned.
	rec := sendOIDCRequest(t, h, oidcWebLoginRequest(t,
		"connector_id=okta&redirect_url=https://proxy.example.com/web/cluster/local/nodes", csrfCookie))
	require.Equal(t, http.StatusFound, rec.Code)
	require.Equal(t, "https://idp.example.com/authorize?state=fake-state-token", rec.Header().Get("Location"))
	require.Len(t, fake.createRequests, 1)

	// Console login: reachable via POST; the response uses the tsh wire type.
	rec = sendOIDCRequest(t, h, oidcConsoleRequest(t, `{"redirect_url":"http://localhost:8888/callback?secret_key=`+testOIDCSecretKey+`","connector_id":"okta","cert_ttl":3600000000000,"ssh_pub_key":"`+testOIDCPubKeyB64+`"}`))
	require.Equal(t, http.StatusOK, rec.Code)
	var consoleResp client.SSOLoginConsoleResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &consoleResp))
	require.Equal(t, "https://idp.example.com/authorize?state=fake-state-token", consoleResp.RedirectURL)

	// Callback: reachable via GET, answers with an HTML meta-refresh.
	rec = sendOIDCRequest(t, h, oidcCallbackRequest(t, url.Values{"state": []string{"nope"}}))
	require.Contains(t, rec.Body.String(), `<meta http-equiv="refresh"`)
	require.Equal(t, sso.LoginFailedBadCallbackRedirectURL, metaRedirectTarget(t, rec))

	// A method mismatch on a bound path proves the path exists but rejects
	// the method (405), as opposed to an unbound path (404).
	rec = sendOIDCRequest(t, h, oidcWebLoginRequest(t, "connector_id=okta&redirect_url=/web"))
	require.Equal(t, http.StatusFound, rec.Code)
	req, err := http.NewRequest(http.MethodGet, "https://proxy.example.com/webapi/oidc/login/console", nil)
	require.NoError(t, err)
	rec = sendOIDCRequest(t, h, req)
	require.Equal(t, http.StatusMethodNotAllowed, rec.Code)
	req, err = http.NewRequest(http.MethodGet, "https://proxy.example.com/webapi/not-oidc", nil)
	require.NoError(t, err)
	rec = sendOIDCRequest(t, h, req)
	require.Equal(t, http.StatusNotFound, rec.Code)
}

// TestOIDCLoginWeb verifies the browser-facing login start handler.
func TestOIDCLoginWeb(t *testing.T) {
	t.Parallel()

	t.Run("creates a web auth request and redirects to the IdP", func(t *testing.T) {
		t.Parallel()

		fake := &oidcFakeAuth{}
		h := newOIDCTestHandler(t, fake)

		rec := sendOIDCRequest(t, h, oidcWebLoginRequest(t,
			"connector_id=entra&login_hint=alice%40example.com&scope=team-a&redirect_url=https://proxy.example.com/web/cluster/local/nodes?search=tunnel&sort=hostname",
			csrfCookie))

		require.Equal(t, http.StatusFound, rec.Code)
		require.Equal(t, "https://idp.example.com/authorize?state=fake-state-token", rec.Header().Get("Location"))

		require.Len(t, fake.createRequests, 1)
		req := fake.createRequests[0]
		require.Equal(t, "oidc", req.Type)
		require.Equal(t, "entra", req.ConnectorID)
		require.Equal(t, "alice@example.com", req.LoginHint)
		require.Equal(t, "team-a", req.Scope)
		require.True(t, req.CreateWebSession)
		require.Equal(t, csrfToken, req.CSRFToken)
		require.Equal(t, "192.168.1.1", req.ClientLoginIP)
		require.NotEmpty(t, req.ClientUserAgent)
		// redirect_url carries its own query string: everything after
		// redirect_url= must belong to it (webclient.WebConfigAuthProviderOIDCURL
		// contract, shared with GitHub).
		require.Equal(t, "https://proxy.example.com/web/cluster/local/nodes?search=tunnel&sort=hostname", req.ClientRedirectURL)
	})

	t.Run("requires the CSRF cookie", func(t *testing.T) {
		t.Parallel()

		fake := &oidcFakeAuth{}
		h := newOIDCTestHandler(t, fake)

		rec := sendOIDCRequest(t, h, oidcWebLoginRequest(t,
			"connector_id=entra&redirect_url=https://proxy.example.com/web/home"))

		require.Equal(t, http.StatusFound, rec.Code)
		require.Equal(t, sso.LoginFailedRedirectURL, rec.Header().Get("Location"))
		require.Empty(t, fake.createRequests, "no auth request may be created without a CSRF cookie")
	})

	t.Run("requires connector_id and redirect_url", func(t *testing.T) {
		t.Parallel()

		fake := &oidcFakeAuth{}
		h := newOIDCTestHandler(t, fake)

		rec := sendOIDCRequest(t, h, oidcWebLoginRequest(t, "redirect_url=https://proxy.example.com/web/home", csrfCookie))
		require.Equal(t, sso.LoginFailedRedirectURL, rec.Header().Get("Location"))

		rec = sendOIDCRequest(t, h, oidcWebLoginRequest(t, "connector_id=entra", csrfCookie))
		require.Equal(t, sso.LoginFailedRedirectURL, rec.Header().Get("Location"))

		require.Empty(t, fake.createRequests)
	})

	t.Run("auth failures end the flow at the login error page", func(t *testing.T) {
		t.Parallel()

		fake := &oidcFakeAuth{
			createReply: func(req types.OIDCAuthRequest) (*types.OIDCAuthRequest, error) {
				return nil, trace.NotFound("connector %q not found", req.ConnectorID)
			},
		}
		h := newOIDCTestHandler(t, fake)

		rec := sendOIDCRequest(t, h, oidcWebLoginRequest(t,
			"connector_id=nope&redirect_url=https://proxy.example.com/web/home", csrfCookie))

		require.Equal(t, sso.LoginFailedRedirectURL, rec.Header().Get("Location"))
	})
}

// TestOIDCLoginConsole verifies the tsh-facing login start handler, including
// the exact console request/response wire format tsh expects.
func TestOIDCLoginConsole(t *testing.T) {
	t.Parallel()

	t.Run("happy path forwards the full console request", func(t *testing.T) {
		t.Parallel()

		fake := &oidcFakeAuth{}
		h := newOIDCTestHandler(t, fake)

		rec := sendOIDCRequest(t, h, oidcConsoleRequest(t, `{
			"redirect_url": "http://localhost:8888/callback?secret_key=`+testOIDCSecretKey+`",
			"connector_id": "google",
			"cert_ttl": 3600000000000,
			"compatibility": "openssh-ssh",
			"scope": "team-a",
			"RouteToCluster": "leaf",
			"KubernetesCluster": "k8s",
			"PKCEVerifier": "pkce-verifier-value",
			"ssh_pub_key": "`+testOIDCPubKeyB64+`"
		}`))

		require.Equal(t, http.StatusOK, rec.Code)
		var resp client.SSOLoginConsoleResponse
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
		require.Equal(t, "https://idp.example.com/authorize?state=fake-state-token", resp.RedirectURL)

		require.Len(t, fake.createRequests, 1)
		req := fake.createRequests[0]
		require.Equal(t, "google", req.ConnectorID)
		require.Equal(t, "http://localhost:8888/callback?secret_key="+testOIDCSecretKey, req.ClientRedirectURL)
		require.Equal(t, time.Hour, req.CertTTL)
		require.Equal(t, "openssh-ssh", req.Compatibility)
		require.Equal(t, "team-a", req.Scope)
		require.Equal(t, "leaf", req.RouteToCluster)
		require.Equal(t, "k8s", req.KubernetesCluster)
		require.Equal(t, "pkce-verifier-value", req.PkceVerifier)
		require.Equal(t, "192.168.1.1", req.ClientLoginIP)
		require.Equal(t, []byte(testOIDCPubKey), req.SshPublicKey)
		require.False(t, req.CreateWebSession)
		require.False(t, req.SSOTestFlow, "the proxy must never initiate the SSO test flow")
	})

	t.Run("invalid requests are rejected with the generic failure message", func(t *testing.T) {
		t.Parallel()

		fake := &oidcFakeAuth{}
		h := newOIDCTestHandler(t, fake)

		// missing connector_id
		rec := sendOIDCRequest(t, h, oidcConsoleRequest(t, `{"redirect_url":"http://localhost:8888/callback","ssh_pub_key":"`+testOIDCPubKeyB64+`"}`))
		require.Equal(t, http.StatusForbidden, rec.Code)
		require.Contains(t, rec.Body.String(), SSOLoginFailureMessage)

		// missing public keys
		rec = sendOIDCRequest(t, h, oidcConsoleRequest(t, `{"redirect_url":"http://localhost:8888/callback","connector_id":"google"}`))
		require.Equal(t, http.StatusForbidden, rec.Code)
		require.Contains(t, rec.Body.String(), SSOLoginFailureMessage)

		require.Empty(t, fake.createRequests)
	})

	t.Run("disallowed client redirect gets the redirect-specific message", func(t *testing.T) {
		t.Parallel()

		fake := &oidcFakeAuth{
			createReply: func(req types.OIDCAuthRequest) (*types.OIDCAuthRequest, error) {
				// Exactly how auth rejects open redirects: the
				// sso.ValidateClientRedirect error tagged with
				// auth.InvalidClientRedirectErrorMessage.
				return nil, trace.Wrap(trace.BadParameter("hostname evil.example.com not allowed"), "%s", auth.InvalidClientRedirectErrorMessage)
			},
		}
		h := newOIDCTestHandler(t, fake)

		rec := sendOIDCRequest(t, h, oidcConsoleRequest(t, `{
			"redirect_url": "https://evil.example.com/callback?secret_key=`+testOIDCSecretKey+`",
			"connector_id": "google",
			"ssh_pub_key": "`+testOIDCPubKeyB64+`"
		}`))

		require.Equal(t, http.StatusForbidden, rec.Code)
		require.Contains(t, rec.Body.String(), SSOLoginFailureInvalidRedirect)
		require.NotContains(t, rec.Body.String(), "evil.example.com")
	})
}

// TestOIDCCallback verifies the IdP-facing callback handler across every
// terminal branch: web success, console success (sealed response), SSO MFA
// completion, and the failure redirects.
func TestOIDCCallback(t *testing.T) {
	t.Parallel()

	t.Run("web success sets the session cookie and meta-redirects locally", func(t *testing.T) {
		t.Parallel()

		expiry := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
		fake := &oidcFakeAuth{
			validate: func(q url.Values) (*authclient.OIDCAuthResponse, error) {
				return &authclient.OIDCAuthResponse{
					Username: "alice",
					Session:  newTestWebSession(t, "alice", expiry),
					Req: authclient.OIDCAuthRequest{
						CreateWebSession:  true,
						CSRFToken:         csrfToken,
						ClientRedirectURL: "https://proxy.example.com/web/cluster/local/nodes",
					},
				}, nil
			},
		}
		h := newOIDCTestHandler(t, fake)

		rec := sendOIDCRequest(t, h, oidcCallbackRequest(t,
			url.Values{"state": []string{"fake-state-token"}, "code": []string{"code"}}, csrfCookie))

		require.Equal(t, "/web/cluster/local/nodes", metaRedirectTarget(t, rec),
			"same-origin redirect URLs must be reduced to their local URI")

		var sessCookie *http.Cookie
		for _, c := range rec.Result().Cookies() {
			if c.Name == "__Host-session" {
				sessCookie = c
			}
		}
		require.NotNil(t, sessCookie, "session cookie must be set on web SSO success")
		require.True(t, sessCookie.HttpOnly)
		require.True(t, sessCookie.Secure)
	})

	t.Run("web success fails CSRF verification without the cookie", func(t *testing.T) {
		t.Parallel()

		fake := &oidcFakeAuth{
			validate: func(q url.Values) (*authclient.OIDCAuthResponse, error) {
				return &authclient.OIDCAuthResponse{
					Username: "alice",
					Session:  newTestWebSession(t, "alice", time.Now().Add(time.Hour)),
					Req: authclient.OIDCAuthRequest{
						CreateWebSession:  true,
						CSRFToken:         csrfToken,
						ClientRedirectURL: "/web/cluster/local/nodes",
					},
				}, nil
			},
		}
		h := newOIDCTestHandler(t, fake)

		rec := sendOIDCRequest(t, h, oidcCallbackRequest(t,
			url.Values{"state": []string{"fake-state-token"}, "code": []string{"code"}}))

		require.Equal(t, sso.LoginFailedRedirectURL, metaRedirectTarget(t, rec),
			"a missing CSRF cookie must abort the web SSO login")
	})

	t.Run("console success returns the response sealed with the client secret key", func(t *testing.T) {
		t.Parallel()

		key, err := secret.ParseKey([]byte(testOIDCSecretKey))
		require.NoError(t, err)

		fake := &oidcFakeAuth{
			validate: func(q url.Values) (*authclient.OIDCAuthResponse, error) {
				return &authclient.OIDCAuthResponse{
					Username: "alice",
					Cert:     []byte("fake-ssh-cert"),
					TLSCert:  []byte("fake-tls-cert"),
					Req: authclient.OIDCAuthRequest{
						SSHPubKey:         []byte(testOIDCPubKey),
						ClientRedirectURL: "http://localhost:8888/callback?secret_key=" + key.String(),
					},
				}, nil
			},
		}
		h := newOIDCTestHandler(t, fake)

		rec := sendOIDCRequest(t, h, oidcCallbackRequest(t,
			url.Values{"state": []string{"fake-state-token"}, "code": []string{"code"}}))

		target := metaRedirectTarget(t, rec)
		u, err := url.Parse(target)
		require.NoError(t, err)
		require.Equal(t, "http", u.Scheme)
		require.Equal(t, "localhost:8888", u.Host)
		require.Equal(t, "/callback", u.Path)

		ciphertext := u.Query().Get("response")
		require.NotEmpty(t, ciphertext)
		plaintext, err := key.Open([]byte(ciphertext))
		require.NoError(t, err)
		var cliResp authclient.CLILoginResponse
		require.NoError(t, json.Unmarshal(plaintext, &cliResp))
		require.Equal(t, "alice", cliResp.Username)
		require.Equal(t, []byte("fake-ssh-cert"), cliResp.Cert)
		require.Equal(t, []byte("fake-tls-cert"), cliResp.TLSCert)
	})

	t.Run("console success without a public key or secret key cannot leak credentials", func(t *testing.T) {
		t.Parallel()

		fake := &oidcFakeAuth{
			validate: func(q url.Values) (*authclient.OIDCAuthResponse, error) {
				return &authclient.OIDCAuthResponse{
					Username: "alice",
					Cert:     []byte("fake-ssh-cert"),
					Req: authclient.OIDCAuthRequest{
						ClientRedirectURL: "http://localhost:8888/callback",
					},
				}, nil
			},
		}
		h := newOIDCTestHandler(t, fake)

		rec := sendOIDCRequest(t, h, oidcCallbackRequest(t, url.Values{"state": []string{"s"}}))

		require.Equal(t, sso.LoginFailedRedirectURL, metaRedirectTarget(t, rec))
		require.NotContains(t, rec.Body.String(), "fake-ssh-cert")
	})

	t.Run("SSO MFA completion redirects to /web/sso_confirm with the mfa token", func(t *testing.T) {
		t.Parallel()

		fake := &oidcFakeAuth{
			validate: func(q url.Values) (*authclient.OIDCAuthResponse, error) {
				return &authclient.OIDCAuthResponse{
					Username: "alice",
					MFAToken: "mfa-token-value",
					Req: authclient.OIDCAuthRequest{
						ClientRedirectURL: "https://proxy.example.com" + sso.WebMFARedirect + "?channel_id=ch1",
					},
				}, nil
			},
		}
		h := newOIDCTestHandler(t, fake)

		rec := sendOIDCRequest(t, h, oidcCallbackRequest(t, url.Values{"state": []string{"s"}}))

		target := metaRedirectTarget(t, rec)
		u, err := url.Parse(target)
		require.NoError(t, err)
		require.Equal(t, sso.WebMFARedirect, u.Path)
		require.Equal(t, "", u.Host, "the web SSO MFA redirect must be relative")
		require.Equal(t, "ch1", u.Query().Get("channel_id"))

		var cliResp authclient.CLILoginResponse
		require.NoError(t, json.Unmarshal([]byte(u.Query().Get("response")), &cliResp))
		require.Equal(t, "mfa-token-value", cliResp.MFAToken)
	})

	t.Run("callback failure returns the error to the console client redirect", func(t *testing.T) {
		t.Parallel()

		fake := &oidcFakeAuth{
			validate: func(q url.Values) (*authclient.OIDCAuthResponse, error) {
				return nil, trace.AccessDenied("idp rejected the code")
			},
			getRequest: func(id string) (*types.OIDCAuthRequest, error) {
				return &types.OIDCAuthRequest{
					StateToken:        id,
					ClientRedirectURL: "http://localhost:8888/callback?secret_key=abc",
				}, nil
			},
		}
		h := newOIDCTestHandler(t, fake)

		rec := sendOIDCRequest(t, h, oidcCallbackRequest(t,
			url.Values{"state": []string{"fake-state-token"}, "error": []string{"access_denied"}}))

		target := metaRedirectTarget(t, rec)
		require.True(t, strings.HasPrefix(target, "http://localhost:8888/callback?"), target)
		parsed, err := url.Parse(target)
		require.NoError(t, err)
		require.Equal(t, "idp rejected the code", parsed.Query().Get("err"))
	})

	t.Run("callback failure for a web request goes to the bad callback page", func(t *testing.T) {
		t.Parallel()

		fake := &oidcFakeAuth{
			validate: func(q url.Values) (*authclient.OIDCAuthResponse, error) {
				return nil, trace.AccessDenied("idp rejected the code")
			},
			getRequest: func(id string) (*types.OIDCAuthRequest, error) {
				return &types.OIDCAuthRequest{
					StateToken:        id,
					CreateWebSession:  true,
					ClientRedirectURL: "https://proxy.example.com/web/home",
				}, nil
			},
		}
		h := newOIDCTestHandler(t, fake)

		rec := sendOIDCRequest(t, h, oidcCallbackRequest(t, url.Values{"state": []string{"s"}}))

		require.Equal(t, sso.LoginFailedBadCallbackRedirectURL, metaRedirectTarget(t, rec),
			"web flows must never be bounced back to client-controlled URLs on failure")
	})

	t.Run("no-roles failure goes to the unauthorized error page", func(t *testing.T) {
		t.Parallel()

		fake := &oidcFakeAuth{
			validate: func(q url.Values) (*authclient.OIDCAuthResponse, error) {
				// Simulate the wire-reconstructed error: same trace type and
				// message as auth.ErrOIDCNoRoles, which is what errors.Is
				// matches on across the HTTP boundary.
				return nil, trace.AccessDenied("%s", auth.ErrOIDCNoRoles.Error())
			},
		}
		h := newOIDCTestHandler(t, fake)

		rec := sendOIDCRequest(t, h, oidcCallbackRequest(t, url.Values{"state": []string{"s"}}))

		require.Equal(t, sso.LoginFailedUnauthorizedRedirectURL, metaRedirectTarget(t, rec))
	})

	t.Run("callback failure with unknown state goes to the bad callback page", func(t *testing.T) {
		t.Parallel()

		fake := &oidcFakeAuth{
			validate: func(q url.Values) (*authclient.OIDCAuthResponse, error) {
				return nil, trace.BadParameter("auth request not found")
			},
		}
		h := newOIDCTestHandler(t, fake)

		rec := sendOIDCRequest(t, h, oidcCallbackRequest(t, url.Values{"state": []string{"unknown"}}))

		require.Equal(t, sso.LoginFailedBadCallbackRedirectURL, metaRedirectTarget(t, rec))
	})
}

// TestOIDCConsoleRouteUsesLimiter verifies /webapi/oidc/login/console is bound
// with WithLimiter: once the burst is exhausted, requests are rejected before
// the handler logic runs (no auth request is created).
func TestOIDCConsoleRouteUsesLimiter(t *testing.T) {
	t.Parallel()

	fake := &oidcFakeAuth{}
	h := newOIDCTestHandler(t, fake, limiter.Rate{Period: time.Minute, Average: 1, Burst: 1})

	body := `{"redirect_url":"http://localhost:8888/callback?secret_key=` + testOIDCSecretKey + `","connector_id":"google","ssh_pub_key":"` + testOIDCPubKeyB64 + `"}`
	rec := sendOIDCRequest(t, h, oidcConsoleRequest(t, body))
	require.Equal(t, http.StatusOK, rec.Code)

	rec = sendOIDCRequest(t, h, oidcConsoleRequest(t, body))
	require.NotEqual(t, http.StatusOK, rec.Code, "second burst request must be rate limited")
	require.Len(t, fake.createRequests, 1, "rate limited requests must not reach the auth service")
}
