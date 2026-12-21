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

// Tests for the open-source OIDC login engine in lib/auth/oidc_login.go.
// Behavioral expectations mirror upstream Teleport branch/v11 lib/auth/oidc.go
// (Apache-2.0 licensed).

package auth

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coreos/go-semver/semver"
	"github.com/go-jose/go-jose/v4"
	"github.com/gravitational/trace"
	"github.com/jonboulle/clockwork"
	"github.com/stretchr/testify/require"
	zoidc "github.com/zitadel/oidc/v3/pkg/oidc"
	"golang.org/x/crypto/ssh"
	"golang.org/x/oauth2"

	"github.com/gravitational/teleport"
	"github.com/gravitational/teleport/api/constants"
	"github.com/gravitational/teleport/api/types"
	apievents "github.com/gravitational/teleport/api/types/events"
	"github.com/gravitational/teleport/api/utils/keys"
	"github.com/gravitational/teleport/entitlements"
	"github.com/gravitational/teleport/lib/auth/authcatest"
	"github.com/gravitational/teleport/lib/auth/authclient"
	"github.com/gravitational/teleport/lib/auth/testauthority"
	"github.com/gravitational/teleport/lib/backend"
	"github.com/gravitational/teleport/lib/backend/memory"
	"github.com/gravitational/teleport/lib/client/sso"
	"github.com/gravitational/teleport/lib/defaults"
	"github.com/gravitational/teleport/lib/events"
	"github.com/gravitational/teleport/lib/events/eventstest"
	"github.com/gravitational/teleport/lib/loginrule"
	"github.com/gravitational/teleport/lib/modules"
	"github.com/gravitational/teleport/lib/modules/modulestest"
	"github.com/gravitational/teleport/lib/observability/tracing"
	liboidc "github.com/gravitational/teleport/lib/oidc"
	"github.com/gravitational/teleport/lib/services"
)

// ---------------------------------------------------------------------------
// fake OIDC identity provider
// ---------------------------------------------------------------------------

// oidcIdPClaims are per-authorization-code overrides applied when the fake IdP
// mints an ID token. Special keys:
//   - "iss"/"aud"/"exp"/"iat"/"acr": override the minted standard claims.
//   - "_no_sub": mint the token with the sub claim removed.
type oidcIdPClaims map[string]any

type oidcIdPAuthCode struct {
	redirectURI   string
	codeChallenge string
	codeMethod    string
	claims        oidcIdPClaims
	sub           string
}

type oidcIdPAccessToken struct {
	sub     string
	userInf map[string]any
}

// fakeOIDCIdP is an in-process OIDC provider serving discovery, JWKS, token
// and UserInfo endpoints over TLS. ID tokens are signed with ES256 by key;
// evilKey (absent from the JWKS) supports negative signature tests.
type fakeOIDCIdP struct {
	t      *testing.T
	server *httptest.Server

	key     *ecdsa.PrivateKey
	kid     string
	evilKey *ecdsa.PrivateKey

	// discoveryIssuer is echoed in the discovery document; client.Discover
	// requires it to equal the issuer URL configured on the connector.
	discoveryIssuer string
	// tokenIssuer is the iss claim minted into ID tokens.
	tokenIssuer string

	clients map[string]string

	// userinfoExtras are claims added to every UserInfo response (plus sub).
	userinfoExtras map[string]any
	// userinfoSub overrides the UserInfo sub claim (subject-mismatch test).
	userinfoSub string
	// userinfoDisabled makes the endpoint respond 404.
	userinfoDisabled bool
	// badAtHash corrupts the access-token hash bound into the ID token.
	badAtHash bool
	// noIDToken omits id_token from the token response.
	noIDToken bool
	// omitIat mints ID tokens without the required iat claim.
	omitIat bool
	// signWithEvilKey signs ID tokens with a key absent from the JWKS.
	signWithEvilKey bool

	mu       sync.Mutex
	codes    map[string]*oidcIdPAuthCode
	tokens   map[string]*oidcIdPAccessToken
	nextCode int
}

func newFakeOIDCIdP(t *testing.T) *fakeOIDCIdP {
	t.Helper()
	idp := &fakeOIDCIdP{
		t:              t,
		clients:        map[string]string{},
		codes:          map[string]*oidcIdPAuthCode{},
		tokens:         map[string]*oidcIdPAccessToken{},
		userinfoExtras: map[string]any{"nickname": "nick-from-userinfo"},
	}
	idp.key = newOIDCTestECDSAKey(t)
	idp.evilKey = newOIDCTestECDSAKey(t)
	jwk := jose.JSONWebKey{Key: &idp.key.PublicKey}
	kid, err := jwk.Thumbprint(crypto.SHA256)
	require.NoError(t, err)
	idp.kid = base64.RawURLEncoding.EncodeToString(kid)

	// Suffix routing so the same fake also answers for rewritten issuers like
	// https://login.microsoftonline.com/<tid>/v2.0/.well-known/....
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		switch {
		case strings.HasSuffix(p, "/.well-known/openid-configuration"):
			idp.handleDiscovery(w, r)
		case strings.HasSuffix(p, "/jwks"):
			idp.handleJWKS(w, r)
		case strings.HasSuffix(p, "/token"):
			idp.handleToken(w, r)
		case strings.HasSuffix(p, "/userinfo"):
			idp.handleUserInfo(w, r)
		default:
			http.NotFound(w, r)
		}
	})
	idp.server = httptest.NewTLSServer(mux)
	idp.discoveryIssuer = idp.server.URL
	idp.tokenIssuer = idp.server.URL
	t.Cleanup(idp.server.Close)
	return idp
}

func (idp *fakeOIDCIdP) url(path string) string { return idp.server.URL + path }

// registerClient adds a client id/secret pair accepted at the token endpoint.
func (idp *fakeOIDCIdP) registerClient(clientID, secret string) {
	idp.mu.Lock()
	defer idp.mu.Unlock()
	idp.clients[clientID] = secret
}

// issueCode records the claims to mint for the code implied by an
// authorization redirect produced by the engine, and returns that code.
func (idp *fakeOIDCIdP) issueCode(t *testing.T, authRedirect string, claims oidcIdPClaims) string {
	t.Helper()
	u, err := url.Parse(authRedirect)
	require.NoError(t, err)
	q := u.Query()
	require.NotEmpty(t, q.Get("state"), "authorization redirect must carry state")

	idp.mu.Lock()
	defer idp.mu.Unlock()
	idp.nextCode++
	code := fmt.Sprintf("code-%d", idp.nextCode)
	sub, _ := claims["sub"].(string)
	if sub == "" {
		sub = "idp-subject"
	}
	idp.codes[code] = &oidcIdPAuthCode{
		redirectURI:   q.Get("redirect_uri"),
		codeChallenge: q.Get("code_challenge"),
		codeMethod:    q.Get("code_challenge_method"),
		claims:        claims,
		sub:           sub,
	}
	return code
}

// swapCodeChallenge replaces the PKCE challenge recorded for an issued code,
// emulating a code/verifier substitution against the token endpoint.
func (idp *fakeOIDCIdP) swapCodeChallenge(t *testing.T, code, challenge string) {
	t.Helper()
	idp.mu.Lock()
	defer idp.mu.Unlock()
	authCode, ok := idp.codes[code]
	require.True(t, ok, "code must still be present")
	authCode.codeChallenge = challenge
}

func (idp *fakeOIDCIdP) handleDiscovery(w http.ResponseWriter, r *http.Request) {
	writeOIDCJSON(w, map[string]any{
		"issuer":                                idp.discoveryIssuer,
		"authorization_endpoint":                idp.url("/authorize"),
		"token_endpoint":                        idp.url("/token"),
		"userinfo_endpoint":                     idp.url("/userinfo"),
		"jwks_uri":                              idp.url("/jwks"),
		"response_types_supported":              []string{"code"},
		"id_token_signing_alg_values_supported": []string{"ES256"},
		"scopes_supported":                      []string{"openid", "email", "profile"},
	})
}

func (idp *fakeOIDCIdP) handleJWKS(w http.ResponseWriter, r *http.Request) {
	writeOIDCJSON(w, jose.JSONWebKeySet{
		Keys: []jose.JSONWebKey{{
			Key:       &idp.key.PublicKey,
			KeyID:     idp.kid,
			Algorithm: "ES256",
			Use:       "sig",
		}},
	})
}

func (idp *fakeOIDCIdP) handleToken(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		writeOIDCError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	clientID, clientSecret, hasBasic := r.BasicAuth()
	if !hasBasic || clientID == "" {
		// client_secret_post style (Ping/Okta auth-style workaround path).
		if cid := r.Form.Get("client_id"); cid != "" {
			clientID, clientSecret = cid, r.Form.Get("client_secret")
		}
	}
	code := r.Form.Get("code")

	idp.mu.Lock()
	defer idp.mu.Unlock()

	authCode, ok := idp.codes[code]
	if !ok {
		writeOIDCError(w, http.StatusBadRequest, "invalid_grant")
		return
	}
	secret, ok := idp.clients[clientID]
	if !ok || secret != clientSecret {
		writeOIDCError(w, http.StatusUnauthorized, "invalid_client")
		return
	}
	delete(idp.codes, code)

	if authCode.codeChallenge != "" {
		verifier := r.Form.Get("code_verifier")
		if authCode.codeMethod != "S256" || verifier == "" ||
			oauth2.S256ChallengeFromVerifier(verifier) != authCode.codeChallenge {
			writeOIDCError(w, http.StatusBadRequest, "invalid_grant")
			return
		}
	}

	accessToken := fmt.Sprintf("access-token-%d", len(idp.tokens)+1)
	resp := map[string]any{
		"access_token": accessToken,
		"token_type":   "Bearer",
		"expires_in":   300,
		"scope":        "openid email",
	}
	if !idp.noIDToken {
		resp["id_token"] = idp.mintIDTokenLocked(clientID, authCode, accessToken)
	}
	userinf := map[string]any{}
	for k, v := range idp.userinfoExtras {
		userinf[k] = v
	}
	idp.tokens[accessToken] = &oidcIdPAccessToken{sub: authCode.sub, userInf: userinf}
	writeOIDCJSON(w, resp)
}

// mintIDTokenLocked signs the ID token for an issued code. idp.mu must be held.
func (idp *fakeOIDCIdP) mintIDTokenLocked(clientID string, authCode *oidcIdPAuthCode, accessToken string) string {
	now := time.Now()
	claims := map[string]any{
		"iat":       now.Unix(),
		"exp":       now.Add(10 * time.Minute).Unix(),
		"auth_time": now.Unix(),
		"sub":       authCode.sub,
		"iss":       idp.tokenIssuer,
		"aud":       []any{clientID},
	}
	for k, v := range authCode.claims {
		if k == "_no_sub" {
			continue
		}
		claims[k] = v
	}
	// A nil/empty override drops the claim entirely.
	for k, v := range authCode.claims {
		if k == "iss" && v == "" {
			delete(claims, "iss")
		}
	}
	if idp.omitIat {
		delete(claims, "iat")
	}
	if _, ok := authCode.claims["_no_sub"]; ok {
		delete(claims, "sub")
	}
	if accessToken != "" {
		hash, err := zoidc.ClaimHash(accessToken, jose.ES256)
		if err != nil {
			idp.t.Fatalf("claim hash: %v", err)
		}
		if idp.badAtHash {
			hash = "AAAAAAAAAAAAAAAAAAAAAA"
		}
		claims["at_hash"] = hash
	}

	signingKey, kid := any(idp.key), idp.kid
	if idp.signWithEvilKey {
		signingKey, kid = any(idp.evilKey), "evil-key-not-in-jwks"
	}
	opts := jose.SignerOptions{}
	opts = *opts.WithHeader("kid", kid).WithType("JWT")
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: signingKey}, &opts)
	require.NoError(idp.t, err)
	jws, err := signer.Sign(mustOIDCJSON(claims))
	require.NoError(idp.t, err)
	tok, err := jws.CompactSerialize()
	require.NoError(idp.t, err)
	return tok
}

func (idp *fakeOIDCIdP) handleUserInfo(w http.ResponseWriter, r *http.Request) {
	if idp.userinfoDisabled {
		http.NotFound(w, r)
		return
	}
	token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	idp.mu.Lock()
	tok, ok := idp.tokens[token]
	sub := ""
	if ok {
		sub = tok.sub
		if idp.userinfoSub != "" {
			sub = idp.userinfoSub
		}
	}
	idp.mu.Unlock()
	if !ok {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	resp := map[string]any{"sub": sub}
	for k, v := range tok.userInf {
		resp[k] = v
	}
	writeOIDCJSON(w, resp)
}

func writeOIDCJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func writeOIDCError(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code})
}

func mustOIDCJSON(v any) []byte {
	data, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return data
}

func newOIDCTestECDSAKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return key
}

// oidcLoginTestTransport trusts the fake IdP's self-signed certificate and
// rewrites every outbound request to it, so connectors can be configured with
// arbitrary issuers (e.g. https://login.microsoftonline.com/<tid>/v2.0) that
// still resolve to the in-process fake.
func oidcLoginTestTransport(idp *fakeOIDCIdP) liboidc.ClientMutator {
	target, err := url.Parse(idp.server.URL)
	if err != nil {
		panic(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(idp.server.Certificate())
	base := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}
	return func(c *http.Client) error {
		c.Transport = &rewriteToIdPRoundTripper{base: base, host: target.Host}
		return nil
	}
}

type rewriteToIdPRoundTripper struct {
	base http.RoundTripper
	host string
}

func (rt *rewriteToIdPRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	r2 := req.Clone(req.Context())
	r2.URL.Scheme = "https"
	r2.URL.Host = rt.host
	return rt.base.RoundTrip(r2)
}

// ---------------------------------------------------------------------------
// test environment
// ---------------------------------------------------------------------------

type oidcLoginTestEnv struct {
	a       *Server
	bk      backend.Backend
	svc     *oidcLoginService
	emitter *eventstest.MockRecorderEmitter
	idp     *fakeOIDCIdP
}

func setupOIDCLoginTest(t *testing.T) *oidcLoginTestEnv {
	t.Helper()

	ctx := t.Context()
	mods := modulestest.OSSModules()
	mods.TestFeatures.Entitlements[entitlements.OIDC] = modules.EntitlementInfo{Enabled: true}

	bk, err := memory.New(memory.Config{Context: ctx})
	require.NoError(t, err)
	t.Cleanup(func() { bk.Close() })

	keygen, err := testauthority.NewKeygen(modules.BuildOSS, time.Now)
	require.NoError(t, err)

	clusterName, err := services.NewClusterNameWithRandomID(types.ClusterNameSpecV2{
		ClusterName: "test-cluster",
	})
	require.NoError(t, err)

	a, err := NewServer(&InitConfig{
		DataDir:                 t.TempDir(),
		HostUUID:                "00000000-0000-0000-0000-000000000001",
		NodeName:                "test-node",
		Backend:                 bk,
		VersionStorage:          &oidcLoginVersionStorage{},
		Authority:               keygen,
		ClusterName:             clusterName,
		ClusterAuditConfig:      types.DefaultClusterAuditConfig(),
		ClusterNetworkingConfig: types.DefaultClusterNetworkingConfig(),
		SessionRecordingConfig:  types.DefaultSessionRecordingConfig(),
		StaticTokens:            types.DefaultStaticTokens(),
		AuthPreference:          types.DefaultAuthPreference(),
		SkipPeriodicOperations:  true,
		Tracer:                  tracing.NoopTracer(teleport.ComponentAuth),
		Modules:                 mods,
	})
	require.NoError(t, err)
	t.Cleanup(func() { a.Close() })

	// NewServer does not persist cluster configuration resources (Init does);
	// persist them here so GetDomainName, web sessions and cert issuance work.
	require.NoError(t, a.Services.SetClusterName(clusterName))
	require.NoError(t, a.Services.SetStaticTokens(types.DefaultStaticTokens()))
	_, err = a.Services.UpsertClusterAuditConfig(ctx, types.DefaultClusterAuditConfig())
	require.NoError(t, err)
	_, err = a.Services.UpsertClusterNetworkingConfig(ctx, types.DefaultClusterNetworkingConfig())
	require.NoError(t, err)
	_, err = a.Services.UpsertSessionRecordingConfig(ctx, types.DefaultSessionRecordingConfig())
	require.NoError(t, err)
	_, err = a.Services.UpsertAuthPreference(ctx, types.DefaultAuthPreference())
	require.NoError(t, err)

	// Lock watcher (Init/authtest install one; web session creation requires it).
	lockWatcher, err := services.NewLockWatcher(ctx, services.LockWatcherConfig{
		ResourceWatcherConfig: services.ResourceWatcherConfig{
			Component:      teleport.ComponentAuth,
			Client:         a,
			MaxRetryPeriod: defaults.HighResPollingPeriod,
		},
	})
	require.NoError(t, err)
	a.SetLockWatcher(lockWatcher)

	// Setup signing authorities (mirrors authtest.NewAuthServer).
	for _, caType := range types.CertAuthTypes {
		ca, err := authcatest.NewCAWithConfig(authcatest.CAConfig{
			Type:        caType,
			ClusterName: clusterName.GetClusterName(),
			Clock:       clockwork.NewRealClock(),
		})
		require.NoError(t, err)
		if err := a.UpsertCertAuthority(ctx, ca); err != nil {
			require.NoError(t, err)
		}
	}

	// A role the connector's claims_to_roles can map to.
	role, err := types.NewRole("access", types.RoleSpecV6{
		Allow: types.RoleConditions{
			Logins: []string{teleport.TraitInternalLoginsVariable},
		},
		Options: types.RoleOptions{
			MaxSessionTTL: types.NewDuration(8 * time.Hour),
		},
	})
	require.NoError(t, err)
	_, err = a.UpsertRole(ctx, role)
	require.NoError(t, err)

	svc, err := newOIDCLoginService(a)
	require.NoError(t, err)
	idp := newFakeOIDCIdP(t)
	svc.clientMutators = []liboidc.ClientMutator{oidcLoginTestTransport(idp)}
	a.SetOIDCService(svc)

	emitter := &eventstest.MockRecorderEmitter{}
	a.SetEmitter(emitter)

	return &oidcLoginTestEnv{a: a, bk: bk, svc: svc, emitter: emitter, idp: idp}
}

// upsertConnector registers an OIDC connector on the auth server and declares
// its client (and MFA client, if any) on the fake IdP.
func (e *oidcLoginTestEnv) upsertConnector(t *testing.T, spec types.OIDCConnectorSpecV3) types.OIDCConnector {
	t.Helper()
	if spec.IssuerURL == "" {
		spec.IssuerURL = e.idp.server.URL
	}
	if spec.ClientID == "" {
		spec.ClientID = "test-client"
	}
	if spec.ClientSecret == "" {
		spec.ClientSecret = "test-secret"
	}
	if len(spec.RedirectURLs) == 0 {
		spec.RedirectURLs = []string{"https://proxy.example.com/v1/webapi/oidc/callback"}
	}
	if len(spec.ClaimsToRoles) == 0 {
		spec.ClaimsToRoles = []types.ClaimMapping{{Claim: "email", Value: "alice@example.com", Roles: []string{"access"}}}
	}
	conn, err := types.NewOIDCConnector("test-oidc", spec)
	require.NoError(t, err)
	_, err = e.a.UpsertOIDCConnector(t.Context(), conn)
	require.NoError(t, err)
	e.idp.registerClient(spec.ClientID, spec.ClientSecret)
	if spec.MFASettings != nil && spec.MFASettings.Enabled && spec.MFASettings.ClientId != "" {
		e.idp.registerClient(spec.MFASettings.ClientId, spec.MFASettings.ClientSecret)
	}
	return conn
}

// baseRequest is a minimal browser (web session) login request.
func (e *oidcLoginTestEnv) baseRequest() types.OIDCAuthRequest {
	return types.OIDCAuthRequest{
		ConnectorID:      "test-oidc",
		CSRFToken:        "csrf-token",
		CreateWebSession: true,
		CertTTL:          time.Hour,
	}
}

// createRequestAndState runs CreateOIDCAuthRequest and returns the stored
// request plus the state token taken from the authorization redirect.
func (e *oidcLoginTestEnv) createRequestAndState(t *testing.T, req types.OIDCAuthRequest) (*types.OIDCAuthRequest, string) {
	t.Helper()
	resp, err := e.a.CreateOIDCAuthRequest(t.Context(), req)
	require.NoError(t, err)
	u, err := url.Parse(resp.RedirectURL)
	require.NoError(t, err)
	return resp, u.Query().Get("state")
}

// login performs a complete login: create request, mint an IdP code for the
// given claims, then validate the callback.
func (e *oidcLoginTestEnv) login(t *testing.T, req types.OIDCAuthRequest, claims oidcIdPClaims) (*authclient.OIDCAuthResponse, error) {
	t.Helper()
	resp, state := e.createRequestAndState(t, req)
	code := e.idp.issueCode(t, resp.RedirectURL, claims)
	return e.a.ValidateOIDCAuthCallback(t.Context(), url.Values{"code": {code}, "state": {state}})
}

func defaultLoginClaims() oidcIdPClaims {
	return oidcIdPClaims{
		"sub":            "alice-idp-id",
		"email":          "alice@example.com",
		"email_verified": true,
	}
}

type oidcLoginVersionStorage struct{}

func (s *oidcLoginVersionStorage) GetTeleportVersion(context.Context) (semver.Version, error) {
	return *teleport.SemVer(), nil
}
func (s *oidcLoginVersionStorage) WriteTeleportVersion(context.Context, semver.Version) error {
	return nil
}
func (s *oidcLoginVersionStorage) DeleteTeleportVersion(context.Context) error { return nil }

// lastUserLoginEvent returns the most recent UserLogin audit event.
func lastUserLoginEvent(t *testing.T, e *eventstest.MockRecorderEmitter) *apievents.UserLogin {
	t.Helper()
	var last *apievents.UserLogin
	for _, ev := range e.Events() {
		if ul, ok := ev.(*apievents.UserLogin); ok {
			last = ul
		}
	}
	require.NotNil(t, last, "expected a UserLogin audit event")
	return last
}

// ---------------------------------------------------------------------------
// unit tests for pure helpers
// ---------------------------------------------------------------------------

func TestOIDCLoginClaimsToTraits(t *testing.T) {
	t.Parallel()
	claims := map[string]any{
		"sub":            "abc",
		"email":          "a@b.c",
		"email_verified": true,
		"exp":            float64(1234567890),
		"groups":         []any{"g1", "g2", float64(42)},
		"roles":          []any{"r1", map[string]any{"nope": 1}},
		"names":          []any{"alice", float64(1)},
		"prefs":          map[string]any{"theme": "dark"},
		"count":          json.Number("12"),
		"scores":         []string{"s1", "s2"},
	}
	got := claimsToTraits(claims)

	require.Equal(t, []string{"abc"}, got["sub"])
	require.Equal(t, []string{"a@b.c"}, got["email"])
	require.Equal(t, []string{"true"}, got["email_verified"])
	require.Equal(t, []string{"1234567890"}, got["exp"], "integral floats must not use exponent notation")
	require.Equal(t, []string{"g1", "g2", "42"}, got["groups"], "groups keeps and stringifies non-string elements")
	require.Equal(t, []string{"r1", "map[nope:1]"}, got["roles"], "roles keeps and stringifies all elements like groups")
	require.Equal(t, []string{"alice"}, got["names"], "non-groups arrays keep strings and drop non-string elements")
	require.NotContains(t, got, "prefs", "nested objects are skipped")
	require.Equal(t, []string{"12"}, got["count"])
	require.Equal(t, []string{"s1", "s2"}, got["scores"])

	// Trait slices must not alias the original claims slice.
	got["scores"][0] = "mutated"
	require.Equal(t, "s1", claims["scores"].([]string)[0])
}

func TestOIDCLoginMergeClaims(t *testing.T) {
	t.Parallel()
	a := map[string]any{"sub": "1", "email": "id@token"}
	b := map[string]any{"sub": "1", "email": "user@info", "nickname": "nick"}
	mergeClaims(a, b)
	require.Equal(t, "id@token", a["email"], "ID token claims win on collision")
	require.Equal(t, "nick", a["nickname"])
}

func TestOIDCLoginIssuerAllowlist(t *testing.T) {
	t.Parallel()
	// Azure configured with the /v2.0 endpoint also accepts the legacy
	// sts.windows.net issuer for the same tenant.
	allow := oidcIssuerAllowlist("https://login.microsoftonline.com/TENANT-ID/v2.0")
	require.Contains(t, allow, "https://login.microsoftonline.com/TENANT-ID/v2.0")
	require.Contains(t, allow, "https://sts.windows.net/TENANT-ID/")

	// The reverse direction.
	allow = oidcIssuerAllowlist("https://sts.windows.net/TENANT-ID/")
	require.Contains(t, allow, "https://sts.windows.net/TENANT-ID/")
	require.Contains(t, allow, "https://login.microsoftonline.com/TENANT-ID/v2.0")

	// Sovereign clouds map too.
	allow = oidcIssuerAllowlist("https://login.microsoftonline.us/TENANT/v2.0")
	require.Contains(t, allow, "https://sts.windows.net/TENANT/")

	// A Google issuer only accepts itself.
	allow = oidcIssuerAllowlist("https://accounts.google.com")
	require.Equal(t, []string{"https://accounts.google.com"}, allow)

	// Pathless Azure URL does not synthesize a bogus tenant.
	allow = oidcIssuerAllowlist("https://login.microsoftonline.com")
	require.Equal(t, []string{"https://login.microsoftonline.com"}, allow)

	// ADFS issuers have no sts variant.
	allow = oidcIssuerAllowlist("https://id.example.com/adfs")
	require.Equal(t, []string{"https://id.example.com/adfs"}, allow)
}

func TestOIDCLoginCheckEmailVerifiedClaim(t *testing.T) {
	t.Parallel()
	require.NoError(t, checkEmailVerifiedClaim(map[string]any{}))
	require.NoError(t, checkEmailVerifiedClaim(map[string]any{"email_verified": true}))
	require.NoError(t, checkEmailVerifiedClaim(map[string]any{"email_verified": "true"}))
	require.Error(t, checkEmailVerifiedClaim(map[string]any{"email_verified": false}))
	require.Error(t, checkEmailVerifiedClaim(map[string]any{"email_verified": "false"}))
	require.True(t, trace.IsBadParameter(checkEmailVerifiedClaim(map[string]any{"email_verified": "maybe"})))
	require.True(t, trace.IsBadParameter(checkEmailVerifiedClaim(map[string]any{"email_verified": 42})))
}

func TestOIDCLoginValidateACRValues(t *testing.T) {
	t.Parallel()
	// Default provider: acr must equal the sent value exactly.
	require.NoError(t, validateACRValues("urn:mfa", "", map[string]any{"acr": "urn:mfa"}))
	require.Error(t, validateACRValues("urn:mfa", "", map[string]any{"acr": "urn:other"}))
	require.Error(t, validateACRValues("urn:mfa", "", map[string]any{}))

	// NetIQ: acr is an object with a values array.
	require.NoError(t, validateACRValues("urn:mfa", teleport.NetIQ, map[string]any{
		"acr": map[string]any{"values": []any{"urn:low", "urn:mfa"}},
	}))
	require.Error(t, validateACRValues("urn:mfa", teleport.NetIQ, map[string]any{
		"acr": map[string]any{"values": []any{"urn:low"}},
	}))
	require.Error(t, validateACRValues("urn:mfa", teleport.NetIQ, map[string]any{"acr": "urn:mfa"}))
}

func TestOIDCLoginUsernameFromClaims(t *testing.T) {
	t.Parallel()
	conn := &types.OIDCConnectorV3{}
	conn.SetName("c")

	// Default: the email claim is the username.
	username, err := usernameFromClaims(conn, map[string]any{"email": "e@x.com"})
	require.NoError(t, err)
	require.Equal(t, "e@x.com", username)

	_, err = usernameFromClaims(conn, map[string]any{"sub": "s"})
	require.Error(t, err)
	require.Contains(t, err.Error(), "did not return an email claim")

	// username_claim selects the claim and errors when missing.
	conn.Spec.UsernameClaim = "preferred_username"
	username, err = usernameFromClaims(conn, map[string]any{"preferred_username": "pwd-user"})
	require.NoError(t, err)
	require.Equal(t, "pwd-user", username)

	_, err = usernameFromClaims(conn, map[string]any{"email": "e@x.com"})
	require.Error(t, err)
	require.Contains(t, err.Error(), `username_claim of "preferred_username" was not received`)
}

func TestOIDCLoginAuthURLParams(t *testing.T) {
	t.Parallel()
	newConn := func(mut func(*types.OIDCConnectorSpecV3)) types.OIDCConnector {
		spec := types.OIDCConnectorSpecV3{
			ClientID:      "cid",
			ClientSecret:  "csecret",
			IssuerURL:     "https://idp.example.com",
			RedirectURLs:  []string{"https://proxy.example.com/cb"},
			ClaimsToRoles: []types.ClaimMapping{{Claim: "email", Value: "a@b.c", Roles: []string{"access"}}},
		}
		if mut != nil {
			mut(&spec)
		}
		conn, err := types.NewOIDCConnector("c", spec)
		require.NoError(t, err)
		return conn
	}

	// Base parameters.
	conn := newConn(func(s *types.OIDCConnectorSpecV3) {
		s.Scope = []string{"profile", "email"}
		s.Prompt = "select_account"
		s.ACR = "urn:mfa"
		s.MaxAge = &types.MaxAge{Value: types.Duration(5 * time.Minute)}
	})
	params, err := oidcAuthURLParams(conn, types.OIDCAuthRequest{LoginHint: "hint@example.com"}, "https://proxy.example.com/cb")
	require.NoError(t, err)
	require.Equal(t, "code", params.Get("response_type"))
	require.Equal(t, "cid", params.Get("client_id"))
	require.Equal(t, "https://proxy.example.com/cb", params.Get("redirect_uri"))
	require.Equal(t, "openid email profile", params.Get("scope"), "scope is deduplicated with openid/email first")
	require.Equal(t, teleport.OIDCAccessTypeOnline, params.Get("access_type"))
	require.Equal(t, "select_account", params.Get("prompt"))
	require.Equal(t, "urn:mfa", params.Get("acr_values"))
	require.Equal(t, "300", params.Get("max_age"))
	require.Equal(t, "hint@example.com", params.Get("login_hint"))

	// PKCE parameters when enabled.
	connPKCE := newConn(func(s *types.OIDCConnectorSpecV3) {
		s.PKCEMode = string(constants.OIDCPKCEModeEnabled)
	})
	params, err = oidcAuthURLParams(connPKCE, types.OIDCAuthRequest{PkceVerifier: "verifier-value"}, "https://proxy.example.com/cb")
	require.NoError(t, err)
	require.Equal(t, oauth2.S256ChallengeFromVerifier("verifier-value"), params.Get("code_challenge"))
	require.Equal(t, "S256", params.Get("code_challenge_method"))
	_, err = oidcAuthURLParams(connPKCE, types.OIDCAuthRequest{}, "https://proxy.example.com/cb")
	require.Error(t, err, "PKCE enabled with no verifier is a hard error")

	// Google skips max_age (both issuer spellings).
	for _, issuer := range []string{"https://accounts.google.com", "https://accounts.google.com/"} {
		google := newConn(func(s *types.OIDCConnectorSpecV3) {
			s.IssuerURL = issuer
			s.MaxAge = &types.MaxAge{Value: types.Duration(time.Minute)}
		})
		params, err = oidcAuthURLParams(google, types.OIDCAuthRequest{}, "https://proxy.example.com/cb")
		require.NoError(t, err)
		require.Empty(t, params.Get("max_age"), "Google rejects max_age")
	}
}

func TestOIDCLoginConnectorWithMFASettings(t *testing.T) {
	t.Parallel()
	conn, err := types.NewOIDCConnector("c", types.OIDCConnectorSpecV3{
		ClientID:          "login-client",
		ClientSecret:      "login-secret",
		IssuerURL:         "https://idp.example.com",
		RedirectURLs:      []string{"https://proxy.example.com/cb"},
		ClaimsToRoles:     []types.ClaimMapping{{Claim: "email", Value: "a@b.c", Roles: []string{"access"}}},
		Prompt:            "consent",
		RequestObjectMode: string(constants.OIDCRequestObjectModeSigned),
		MFASettings: &types.OIDCConnectorMFASettings{
			Enabled:           true,
			ClientId:          "mfa-client",
			ClientSecret:      "mfa-secret",
			Prompt:            "login",
			AcrValues:         "urn:mfa",
			RequestObjectMode: string(constants.OIDCRequestObjectModeNone),
		},
	})
	require.NoError(t, err)

	mfaConn, err := oidcConnectorWithMFASettings(conn)
	require.NoError(t, err)

	// The MFA clone carries the MFA client credentials and prompt...
	require.Equal(t, "mfa-client", mfaConn.GetClientID())
	require.Equal(t, "mfa-secret", mfaConn.GetClientSecret())
	require.Equal(t, "login", mfaConn.GetPrompt())
	require.Equal(t, "urn:mfa", mfaConn.GetACR())
	// ...and explicitly overrides the base request object mode...
	require.Equal(t, constants.OIDCRequestObjectModeNone, mfaConn.GetRequestObjectMode())
	// ...while the original connector is untouched (deep clone).
	require.Equal(t, "login-client", conn.GetClientID())
	require.Equal(t, constants.OIDCRequestObjectModeSigned, conn.GetRequestObjectMode())

	// Non-MFA connectors are rejected.
	plain, err := types.NewOIDCConnector("plain", types.OIDCConnectorSpecV3{
		ClientID:      "c",
		ClientSecret:  "s",
		IssuerURL:     "https://idp.example.com",
		RedirectURLs:  []string{"https://proxy.example.com/cb"},
		ClaimsToRoles: []types.ClaimMapping{{Claim: "email", Value: "a@b.c", Roles: []string{"access"}}},
	})
	require.NoError(t, err)
	_, err = oidcConnectorWithMFASettings(plain)
	require.Error(t, err)
	require.Contains(t, err.Error(), "does not have MFA enabled")
}

// ---------------------------------------------------------------------------
// create auth request
// ---------------------------------------------------------------------------

func TestOIDCLoginCreateAuthRequest(t *testing.T) {
	t.Parallel()
	env := setupOIDCLoginTest(t)
	env.upsertConnector(t, types.OIDCConnectorSpecV3{Scope: []string{"groups"}})

	resp, err := env.a.CreateOIDCAuthRequest(t.Context(), env.baseRequest())
	require.NoError(t, err)
	require.NotEmpty(t, resp.StateToken)
	require.Len(t, resp.StateToken, defaults.TokenLenBytes*2)

	u, err := url.Parse(resp.RedirectURL)
	require.NoError(t, err)
	require.Equal(t, idpPath(u, "/authorize"), idpPath(u, "/authorize"))
	q := u.Query()
	require.Equal(t, "code", q.Get("response_type"))
	require.Equal(t, "test-client", q.Get("client_id"))
	require.Equal(t, "openid email groups", q.Get("scope"))
	require.Equal(t, resp.StateToken, q.Get("state"))
	require.Equal(t, teleport.OIDCAccessTypeOnline, q.Get("access_type"))
	require.Equal(t, "https://proxy.example.com/v1/webapi/oidc/callback", q.Get("redirect_uri"))
	require.Empty(t, q.Get("code_challenge"), "PKCE disabled by default")

	// The request is stored and retrievable by the state token.
	stored, err := env.a.Services.GetOIDCAuthRequest(t.Context(), resp.StateToken)
	require.NoError(t, err)
	require.Equal(t, "test-oidc", stored.ConnectorID)

	// Unknown connectors fail.
	_, err = env.a.CreateOIDCAuthRequest(t.Context(), types.OIDCAuthRequest{ConnectorID: "nope"})
	require.Error(t, err)
}

// idpPath extracts scheme://host+path from a URL (query stripped).
func idpPath(u *url.URL, expectPath string) string {
	if u.Path != expectPath {
		return u.Scheme + "://" + u.Host + u.Path
	}
	return expectPath
}

func TestOIDCLoginCreateAuthRequestPKCE(t *testing.T) {
	t.Parallel()
	env := setupOIDCLoginTest(t)
	env.upsertConnector(t, types.OIDCConnectorSpecV3{
		PKCEMode: string(constants.OIDCPKCEModeEnabled),
	})

	// Web flow: the engine generates the verifier and binds it via S256.
	resp, err := env.a.CreateOIDCAuthRequest(t.Context(), env.baseRequest())
	require.NoError(t, err)
	require.NotEmpty(t, resp.PkceVerifier, "engine must generate a verifier for the web flow")
	u, err := url.Parse(resp.RedirectURL)
	require.NoError(t, err)
	require.Equal(t, oauth2.S256ChallengeFromVerifier(resp.PkceVerifier), u.Query().Get("code_challenge"))

	// tsh flow: a client-provided verifier is preserved.
	resp, err = env.a.CreateOIDCAuthRequest(t.Context(), types.OIDCAuthRequest{
		ConnectorID:  "test-oidc",
		PkceVerifier: "tsh-supplied-verifier",
		CertTTL:      time.Hour,
	})
	require.NoError(t, err)
	require.Equal(t, "tsh-supplied-verifier", resp.PkceVerifier)
	u, err = url.Parse(resp.RedirectURL)
	require.NoError(t, err)
	require.Equal(t, oauth2.S256ChallengeFromVerifier("tsh-supplied-verifier"), u.Query().Get("code_challenge"))
}

func TestOIDCLoginCreateAuthRequestSignedRequestObject(t *testing.T) {
	t.Parallel()
	env := setupOIDCLoginTest(t)
	env.upsertConnector(t, types.OIDCConnectorSpecV3{
		PKCEMode:          string(constants.OIDCPKCEModeEnabled),
		RequestObjectMode: string(constants.OIDCRequestObjectModeSigned),
	})

	resp, err := env.a.CreateOIDCAuthRequest(t.Context(), env.baseRequest())
	require.NoError(t, err)

	u, err := url.Parse(resp.RedirectURL)
	require.NoError(t, err)
	q := u.Query()

	// RFC 9101: only client_id, scope, state and the signed request appear in
	// the URL; the remaining parameters travel in the JWS.
	requestJWT := q.Get("request")
	require.NotEmpty(t, requestJWT)
	require.Equal(t, "test-client", q.Get("client_id"))
	require.Equal(t, "openid email", q.Get("scope"))
	require.Equal(t, resp.StateToken, q.Get("state"))
	require.Empty(t, q.Get("redirect_uri"))
	require.Empty(t, q.Get("code_challenge"))

	// Verify the JWS against the cluster OIDCIdPCA public key (the same
	// material the proxy publishes at /.well-known/jwks-oidc).
	ca, err := env.a.GetCertAuthority(t.Context(), types.CertAuthID{
		Type:       types.OIDCIdPCA,
		DomainName: mustOIDCLoginDomainName(t, env.a),
	}, true)
	require.NoError(t, err)
	require.NotEmpty(t, ca.GetActiveKeys().JWT)
	caPub, err := keys.ParsePublicKey([]byte(ca.GetActiveKeys().JWT[0].PublicKey))
	require.NoError(t, err)

	jws, err := jose.ParseSigned(requestJWT, []jose.SignatureAlgorithm{jose.RS256, jose.ES256, jose.PS256})
	require.NoError(t, err)
	payload, err := jws.Verify(caPub)
	require.NoError(t, err, "request object must verify with the OIDCIdPCA key")

	var object map[string]any
	require.NoError(t, json.Unmarshal(payload, &object))
	require.Equal(t, "test-client", object["iss"])
	require.NotEmpty(t, object["aud"])
	require.Equal(t, resp.StateToken, object["state"])
	require.Equal(t, "code", object["response_type"])
	require.Equal(t, "https://proxy.example.com/v1/webapi/oidc/callback", object["redirect_uri"])
	require.NotEmpty(t, object["code_challenge"], "PKCE parameters move into the request object")
	require.NotEmpty(t, object["exp"])
	require.NotEmpty(t, object["iat"])
	require.NotContains(t, object, "client_id")
	require.NotContains(t, object, "scope")
}

func mustOIDCLoginDomainName(t *testing.T, a *Server) string {
	t.Helper()
	name, err := a.GetDomainName()
	require.NoError(t, err)
	return name
}

// ---------------------------------------------------------------------------
// callback happy paths
// ---------------------------------------------------------------------------

func TestOIDCLoginHappyPathWebSession(t *testing.T) {
	t.Parallel()
	env := setupOIDCLoginTest(t)
	env.upsertConnector(t, types.OIDCConnectorSpecV3{})

	resp, err := env.login(t, env.baseRequest(), defaultLoginClaims())
	require.NoError(t, err)

	require.Equal(t, "alice@example.com", resp.Username)
	require.Equal(t, "test-oidc", resp.Identity.ConnectorID)
	require.Equal(t, "alice@example.com", resp.Identity.Username)
	require.NotNil(t, resp.Session, "web session must be created for browser logins")
	require.Equal(t, "alice@example.com", resp.Session.GetUser())
	require.Empty(t, resp.Cert)
	require.Empty(t, resp.HostSigners)
	require.Empty(t, resp.MFAToken)

	// The user was created with traits from the merged claims plus the
	// synthesized logins trait, and mapped to the connector role.
	user, err := env.a.Services.GetUser(t.Context(), "alice@example.com", false)
	require.NoError(t, err)
	require.Equal(t, []string{"access"}, user.GetRoles())
	require.Equal(t, []string{"alice@example.com"}, user.GetTraits()[constants.TraitLogins])
	require.Equal(t, []string{"alice@example.com"}, user.GetTraits()["email"])
	require.Equal(t, []string{"nick-from-userinfo"}, user.GetTraits()["nickname"], "userinfo claims must merge in")
	require.Equal(t, []string{"true"}, user.GetTraits()["email_verified"])
	require.Equal(t, []string{"alice-idp-id"}, user.GetTraits()["sub"])
	require.Len(t, user.GetOIDCIdentities(), 1)
	require.Equal(t, "test-oidc", user.GetOIDCIdentities()[0].ConnectorID)

	// Success audit event with identity attributes.
	event := lastUserLoginEvent(t, env.emitter)
	require.Equal(t, events.UserSSOLoginCode, event.Code)
	require.Equal(t, events.LoginMethodOIDC, event.Method)
	require.True(t, event.Status.Success)
	require.Equal(t, "alice@example.com", event.User)
	require.NotNil(t, event.IdentityAttributes)
	require.Equal(t, "alice-idp-id", event.IdentityAttributes.GetFields()["sub"].GetStringValue())

	// A second login updates the same user instead of failing.
	_, err = env.login(t, env.baseRequest(), defaultLoginClaims())
	require.NoError(t, err)
	user2, err := env.a.Services.GetUser(t.Context(), "alice@example.com", false)
	require.NoError(t, err)
	require.Equal(t, []string{"access"}, user2.GetRoles())
}

func TestOIDCLoginHappyPathTshCerts(t *testing.T) {
	t.Parallel()
	env := setupOIDCLoginTest(t)
	env.upsertConnector(t, types.OIDCConnectorSpecV3{})

	sshSignerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	sshPub, err := ssh.NewPublicKey(&sshSignerKey.PublicKey)
	require.NoError(t, err)
	tlsKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tlsPubPEM, err := keys.MarshalPublicKey(&tlsKey.PublicKey)
	require.NoError(t, err)

	req := types.OIDCAuthRequest{
		ConnectorID:       "test-oidc",
		CSRFToken:         "csrf",
		CertTTL:           30 * time.Minute,
		SshPublicKey:      ssh.MarshalAuthorizedKey(sshPub),
		TlsPublicKey:      tlsPubPEM,
		ClientLoginIP:     "10.0.0.1",
		ClientUserAgent:   "tsh/19",
		ClientRedirectURL: "http://localhost:8888/callback?secret_key=12345678901234567890123456789012",
	}

	resp, err := env.login(t, req, defaultLoginClaims())
	require.NoError(t, err)

	require.Equal(t, "alice@example.com", resp.Username)
	require.NotEmpty(t, resp.Cert, "SSH certificate must be issued")
	require.NotEmpty(t, resp.TLSCert, "TLS certificate must be issued")
	require.Len(t, resp.HostSigners, 1)
	require.Nil(t, resp.Session)
	require.Empty(t, resp.MFAToken)
	require.Equal(t, "test-oidc", resp.Req.ConnectorID)
	require.Equal(t, "csrf", resp.Req.CSRFToken)

	_, _, _, _, err = ssh.ParseAuthorizedKey(resp.Cert)
	require.NoError(t, err, "issued SSH cert must parse")
	require.Equal(t, 1, strings.Count(string(resp.TLSCert), "-----BEGIN CERTIFICATE-----"))

	// The request must NOT have created a web session, but the user exists.
	_, err = env.a.Services.GetUser(t.Context(), "alice@example.com", false)
	require.NoError(t, err)
}

func TestOIDCLoginAzureSTSIssuerVariants(t *testing.T) {
	t.Parallel()

	t.Run("connector v2.0 accepts sts.windows.net token issuer", func(t *testing.T) {
		t.Parallel()
		env := setupOIDCLoginTest(t)
		const tenant = "9f2e5f3c-aaaa-bbbb-cccc-000000000001"
		azureIssuer := "https://login.microsoftonline.com/" + tenant + "/v2.0"
		stsIssuer := "https://sts.windows.net/" + tenant + "/"

		// Discovery echoes the configured v2.0 issuer; the ID token comes back
		// with the legacy sts.windows.net issuer, as real Azure does. The test
		// transport routes every host to the fake IdP.
		env.idp.discoveryIssuer = azureIssuer
		env.idp.tokenIssuer = stsIssuer
		env.upsertConnector(t, types.OIDCConnectorSpecV3{IssuerURL: azureIssuer})

		claims := defaultLoginClaims()
		claims["iss"] = stsIssuer
		claims["oid"] = "entra-object-id"
		resp, err := env.login(t, env.baseRequest(), claims)
		require.NoError(t, err, "sts.windows.net issuer must be accepted for the same tenant")
		require.Equal(t, "alice@example.com", resp.Username)

		user, err := env.a.Services.GetUser(t.Context(), "alice@example.com", false)
		require.NoError(t, err)
		require.Equal(t, []string{"entra-object-id"}, user.GetTraits()["oid"])
	})

	t.Run("connector sts.windows.net accepts v2.0 token issuer", func(t *testing.T) {
		t.Parallel()
		env := setupOIDCLoginTest(t)
		const tenant = "9f2e5f3c-aaaa-bbbb-cccc-000000000002"
		stsIssuer := "https://sts.windows.net/" + tenant + "/"
		azureIssuer := "https://login.microsoftonline.com/" + tenant + "/v2.0"

		env.idp.discoveryIssuer = stsIssuer
		env.idp.tokenIssuer = azureIssuer
		env.upsertConnector(t, types.OIDCConnectorSpecV3{IssuerURL: stsIssuer})

		claims := defaultLoginClaims()
		claims["iss"] = azureIssuer
		_, err := env.login(t, env.baseRequest(), claims)
		require.NoError(t, err, "v2.0 issuer must be accepted for a connector configured with the legacy sts issuer")
	})

	t.Run("different tenant sts issuer rejected", func(t *testing.T) {
		t.Parallel()
		env := setupOIDCLoginTest(t)
		const tenant = "9f2e5f3c-aaaa-bbbb-cccc-000000000003"
		azureIssuer := "https://login.microsoftonline.com/" + tenant + "/v2.0"
		foreignSTS := "https://sts.windows.net/OTHER-TENANT/"

		env.idp.discoveryIssuer = azureIssuer
		env.upsertConnector(t, types.OIDCConnectorSpecV3{IssuerURL: azureIssuer})

		claims := defaultLoginClaims()
		claims["iss"] = foreignSTS
		_, err := env.login(t, env.baseRequest(), claims)
		require.Error(t, err)
		require.Contains(t, err.Error(), "does not match any accepted issuer")
	})
}

// ---------------------------------------------------------------------------
// callback failure modes
// ---------------------------------------------------------------------------

func TestOIDCLoginCallbackParameterErrors(t *testing.T) {
	t.Parallel()
	env := setupOIDCLoginTest(t)
	env.upsertConnector(t, types.OIDCConnectorSpecV3{})

	// error parameter from the provider.
	resp, err := env.a.ValidateOIDCAuthCallback(t.Context(), url.Values{
		"error": {"access_denied"}, "error_description": {"user said no"}, "state": {"whatever"},
	})
	require.Nil(t, resp)
	require.Error(t, err)
	require.Contains(t, err.Error(), "access_denied")

	// missing code / missing state.
	_, err = env.a.ValidateOIDCAuthCallback(t.Context(), url.Values{"state": {"x"}})
	require.Error(t, err)
	_, err = env.a.ValidateOIDCAuthCallback(t.Context(), url.Values{"code": {"x"}})
	require.Error(t, err)

	// unknown state token.
	_, err = env.a.ValidateOIDCAuthCallback(t.Context(), url.Values{"code": {"c"}, "state": {"bogus-state"}})
	require.Error(t, err)
	require.True(t, trace.IsNotFound(err))

	// a real state token with a bogus code fails the token exchange.
	_, state := env.createRequestAndState(t, env.baseRequest())
	_, err = env.a.ValidateOIDCAuthCallback(t.Context(), url.Values{"code": {"not-a-real-code"}, "state": {state}})
	require.Error(t, err)
	require.Contains(t, err.Error(), "Failed to extract OIDC claims")
}

func TestOIDCLoginTokenRejectionModes(t *testing.T) {
	cases := []struct {
		name     string
		prepare  func(t *testing.T, idp *fakeOIDCIdP)
		claims   oidcIdPClaims
		contains string
	}{
		{
			name:     "wrong issuer",
			claims:   oidcIdPClaims{"iss": "https://evil.example"},
			contains: "does not match any accepted issuer",
		},
		{
			name:     "missing issuer",
			claims:   oidcIdPClaims{"iss": ""},
			contains: "missing iss",
		},
		{
			name:     "wrong audience",
			claims:   oidcIdPClaims{"aud": []any{"someone-elses-client"}},
			contains: "failed verification",
		},
		{
			name: "expired token",
			claims: oidcIdPClaims{
				"exp": time.Now().Add(-1 * time.Hour).Unix(),
				"iat": time.Now().Add(-2 * time.Hour).Unix(),
			},
			contains: "failed verification",
		},
		{
			name:     "bad signature",
			prepare:  func(t *testing.T, idp *fakeOIDCIdP) { idp.signWithEvilKey = true },
			contains: "failed verification",
		},
		{
			name:     "at_hash mismatch",
			prepare:  func(t *testing.T, idp *fakeOIDCIdP) { idp.badAtHash = true },
			contains: "at_hash",
		},
		{
			name:     "missing iat",
			prepare:  func(t *testing.T, idp *fakeOIDCIdP) { idp.omitIat = true },
			contains: "failed verification",
		},
		{
			name:     "missing id_token",
			prepare:  func(t *testing.T, idp *fakeOIDCIdP) { idp.noIDToken = true },
			contains: "did not return an id_token",
		},
		{
			name:     "missing sub",
			claims:   oidcIdPClaims{"_no_sub": true},
			contains: "sub",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			env := setupOIDCLoginTest(t)
			env.upsertConnector(t, types.OIDCConnectorSpecV3{})
			if tc.prepare != nil {
				tc.prepare(t, env.idp)
			}
			claims := defaultLoginClaims()
			for k, v := range tc.claims {
				claims[k] = v
			}
			_, err := env.login(t, env.baseRequest(), claims)
			require.Error(t, err)
			require.Contains(t, err.Error(), tc.contains)

			// Failures are audit-logged.
			event := lastUserLoginEvent(t, env.emitter)
			require.False(t, event.Status.Success)
			require.Equal(t, events.UserSSOLoginFailureCode, event.Code)
		})
	}
}

func TestOIDCLoginUserInfoSubjectMismatch(t *testing.T) {
	t.Parallel()
	env := setupOIDCLoginTest(t)
	env.upsertConnector(t, types.OIDCConnectorSpecV3{})
	env.idp.userinfoSub = "someone-else"

	_, err := env.login(t, env.baseRequest(), defaultLoginClaims())
	require.Error(t, err)
	require.Contains(t, err.Error(), "subjects in UserInfo does not match")
}

func TestOIDCLoginUserInfoFailureFallsBackToIDToken(t *testing.T) {
	t.Parallel()
	env := setupOIDCLoginTest(t)
	env.upsertConnector(t, types.OIDCConnectorSpecV3{})
	env.idp.userinfoDisabled = true

	resp, err := env.login(t, env.baseRequest(), defaultLoginClaims())
	require.NoError(t, err, "a missing UserInfo endpoint must not break login")
	require.Equal(t, "alice@example.com", resp.Username)

	user, err := env.a.Services.GetUser(t.Context(), "alice@example.com", false)
	require.NoError(t, err)
	require.NotContains(t, user.GetTraits(), "nickname", "no userinfo traits when the endpoint 404s")
}

func TestOIDCLoginClientSecretErrorHint(t *testing.T) {
	t.Parallel()
	env := setupOIDCLoginTest(t)
	conn := env.upsertConnector(t, types.OIDCConnectorSpecV3{})
	// Make the IdP reject the connector's stored secret.
	env.idp.registerClient(conn.GetClientID(), "rotated-different-secret")

	_, err := env.login(t, env.baseRequest(), defaultLoginClaims())
	require.Error(t, err)
	require.Contains(t, err.Error(), "client_id and/or client_secret may be incorrect")
}

func TestOIDCLoginPKCEEnforced(t *testing.T) {
	t.Parallel()
	env := setupOIDCLoginTest(t)
	env.upsertConnector(t, types.OIDCConnectorSpecV3{
		PKCEMode: string(constants.OIDCPKCEModeEnabled),
	})

	// The generated verifier satisfies the IdP's challenge check.
	_, err := env.login(t, env.baseRequest(), defaultLoginClaims())
	require.NoError(t, err)

	// The verifier must be bound to the authorization request: tamper with
	// the challenge the IdP recorded for the code, so the verifier the engine
	// replays at the token endpoint no longer matches, and the exchange (and
	// therefore the login) must fail.
	authReq, _ := env.createRequestAndState(t, env.baseRequest())
	code := env.idp.issueCode(t, authReq.RedirectURL, defaultLoginClaims())
	env.idp.swapCodeChallenge(t, code, oauth2.S256ChallengeFromVerifier("tampered-verifier"))
	_, err = env.a.ValidateOIDCAuthCallback(t.Context(), url.Values{"code": {code}, "state": {authReq.StateToken}})
	require.Error(t, err)
	require.Contains(t, err.Error(), "Failed to extract OIDC claims")
}

func TestOIDCLoginEmailVerified(t *testing.T) {
	t.Parallel()

	t.Run("unverified rejected", func(t *testing.T) {
		t.Parallel()
		env := setupOIDCLoginTest(t)
		env.upsertConnector(t, types.OIDCConnectorSpecV3{})
		claims := defaultLoginClaims()
		claims["email_verified"] = false
		_, err := env.login(t, env.baseRequest(), claims)
		require.Error(t, err)
		require.Contains(t, err.Error(), "OIDC provider did not verify email")
	})

	t.Run("string false rejected", func(t *testing.T) {
		t.Parallel()
		env := setupOIDCLoginTest(t)
		env.upsertConnector(t, types.OIDCConnectorSpecV3{})
		claims := defaultLoginClaims()
		claims["email_verified"] = "false"
		_, err := env.login(t, env.baseRequest(), claims)
		require.Error(t, err)
		require.Contains(t, err.Error(), "OIDC provider did not verify email")
	})

	t.Run("allow_unverified_email accepts", func(t *testing.T) {
		t.Parallel()
		env := setupOIDCLoginTest(t)
		env.upsertConnector(t, types.OIDCConnectorSpecV3{AllowUnverifiedEmail: true})
		claims := defaultLoginClaims()
		claims["email_verified"] = false
		_, err := env.login(t, env.baseRequest(), claims)
		require.NoError(t, err)
	})
}

func TestOIDCLoginACREndToEnd(t *testing.T) {
	t.Parallel()

	t.Run("mismatch rejected and match accepted", func(t *testing.T) {
		t.Parallel()
		env := setupOIDCLoginTest(t)
		env.upsertConnector(t, types.OIDCConnectorSpecV3{ACR: "urn:teleport:mfa"})

		claims := defaultLoginClaims()
		claims["acr"] = "urn:weak"
		_, err := env.login(t, env.baseRequest(), claims)
		require.Error(t, err)
		require.Contains(t, err.Error(), "OIDC ACR validation failure")

		claims2 := defaultLoginClaims()
		claims2["acr"] = "urn:teleport:mfa"
		_, err = env.login(t, env.baseRequest(), claims2)
		require.NoError(t, err)
	})

	t.Run("netiq acr object form", func(t *testing.T) {
		t.Parallel()
		env := setupOIDCLoginTest(t)
		env.upsertConnector(t, types.OIDCConnectorSpecV3{
			ACR:      "urn:teleport:mfa",
			Provider: teleport.NetIQ,
		})
		claims := defaultLoginClaims()
		claims["acr"] = map[string]any{"values": []any{"urn:teleport:mfa"}}
		_, err := env.login(t, env.baseRequest(), claims)
		require.NoError(t, err)

		claims2 := defaultLoginClaims()
		claims2["acr"] = map[string]any{"values": []any{"urn:other"}}
		_, err = env.login(t, env.baseRequest(), claims2)
		require.Error(t, err)
		require.Contains(t, err.Error(), "OIDC ACR validation failure")
	})
}

func TestOIDCLoginNoRolesError(t *testing.T) {
	t.Parallel()
	env := setupOIDCLoginTest(t)
	env.upsertConnector(t, types.OIDCConnectorSpecV3{
		ClaimsToRoles: []types.ClaimMapping{
			{Claim: "email", Value: "someone-else@example.com", Roles: []string{"access"}},
		},
	})

	_, err := env.login(t, env.baseRequest(), defaultLoginClaims())
	require.Error(t, err)
	require.Contains(t, err.Error(), "No roles mapped from claims. The mappings may contain typos.")

	// The SSO user must not have been created.
	_, err = env.a.Services.GetUser(t.Context(), "alice@example.com", false)
	require.True(t, trace.IsNotFound(err))
}

func TestOIDCLoginEmptyClaimsToRoles(t *testing.T) {
	t.Parallel()
	env := setupOIDCLoginTest(t)
	// Current API types reject an empty claims_to_roles mapping when the
	// connector resource is created/updated (v11 caught it at callback time),
	// so a connector that could never assign roles cannot even be stored.
	conn, err := types.NewOIDCConnector("test-oidc", types.OIDCConnectorSpecV3{
		IssuerURL:    env.idp.server.URL,
		ClientID:     "test-client",
		ClientSecret: "test-secret",
		RedirectURLs: []string{"https://proxy.example.com/v1/webapi/oidc/callback"},
	})
	require.NoError(t, err)

	_, err = env.a.UpsertOIDCConnector(t.Context(), conn)
	require.Error(t, err)
	require.Contains(t, err.Error(), "claims_to_roles is empty")
}

func TestOIDCLoginUsernameClaimEndToEnd(t *testing.T) {
	t.Parallel()

	t.Run("selects claim", func(t *testing.T) {
		t.Parallel()
		env := setupOIDCLoginTest(t)
		env.upsertConnector(t, types.OIDCConnectorSpecV3{
			UsernameClaim: "preferred_username",
		})
		claims := defaultLoginClaims()
		claims["preferred_username"] = "alice.pw"
		resp, err := env.login(t, env.baseRequest(), claims)
		require.NoError(t, err)
		require.Equal(t, "alice.pw", resp.Username)

		user, err := env.a.Services.GetUser(t.Context(), "alice.pw", false)
		require.NoError(t, err)
		require.Equal(t, []string{"alice.pw"}, user.GetTraits()[constants.TraitLogins])
	})

	t.Run("missing claim errors", func(t *testing.T) {
		t.Parallel()
		env := setupOIDCLoginTest(t)
		env.upsertConnector(t, types.OIDCConnectorSpecV3{
			UsernameClaim: "preferred_username",
		})
		_, err := env.login(t, env.baseRequest(), defaultLoginClaims())
		require.Error(t, err)
		require.Contains(t, err.Error(), `username_claim of "preferred_username" was not received`)
	})

	t.Run("missing email errors", func(t *testing.T) {
		t.Parallel()
		env := setupOIDCLoginTest(t)
		env.upsertConnector(t, types.OIDCConnectorSpecV3{})
		claims := oidcIdPClaims{"sub": "s", "email_verified": true}
		_, err := env.login(t, env.baseRequest(), claims)
		require.Error(t, err)
		require.Contains(t, err.Error(), "did not return an email claim")
	})
}

// oidcTestRuleEvaluator is a login rule evaluator that rewrites the logins
// trait, standing in for the enterprise login-rule service.
type oidcTestRuleEvaluator struct{}

func (oidcTestRuleEvaluator) Evaluate(_ context.Context, in *loginrule.EvaluationInput) (*loginrule.EvaluationOutput, error) {
	traits := map[string][]string{}
	for k, v := range in.Traits {
		traits[k] = v
	}
	if email := traits["email"]; len(email) > 0 {
		traits[constants.TraitLogins] = []string{"sso-" + email[0]}
	}
	return &loginrule.EvaluationOutput{Traits: traits, AppliedRules: []string{"test-rule"}}, nil
}

func TestOIDCLoginLoginRulesApplied(t *testing.T) {
	t.Parallel()
	env := setupOIDCLoginTest(t)
	env.a.SetLoginRuleEvaluator(oidcTestRuleEvaluator{})
	env.upsertConnector(t, types.OIDCConnectorSpecV3{
		ClaimsToRoles: []types.ClaimMapping{{Claim: "email", Value: "alice@example.com", Roles: []string{"access"}}},
	})

	_, err := env.login(t, env.baseRequest(), defaultLoginClaims())
	require.NoError(t, err)

	user, err := env.a.Services.GetUser(t.Context(), "alice@example.com", false)
	require.NoError(t, err)
	require.Equal(t, []string{"sso-alice@example.com"}, user.GetTraits()[constants.TraitLogins],
		"login rules must be able to rewrite the logins trait")

	event := lastUserLoginEvent(t, env.emitter)
	require.Equal(t, []string{"test-rule"}, event.AppliedLoginRules)
}

// ---------------------------------------------------------------------------
// SSO test flow (tctl sso test)
// ---------------------------------------------------------------------------

func TestOIDCLoginSSOTestFlow(t *testing.T) {
	t.Parallel()
	env := setupOIDCLoginTest(t)

	// The connector does not exist on the server; its spec is embedded in the
	// request and nothing about the flow may be persisted.
	spec := types.OIDCConnectorSpecV3{
		IssuerURL:     env.idp.server.URL,
		ClientID:      "testflow-client",
		ClientSecret:  "testflow-secret",
		RedirectURLs:  []string{"https://proxy.example.com/v1/webapi/oidc/callback"},
		ClaimsToRoles: []types.ClaimMapping{{Claim: "email", Value: "alice@example.com", Roles: []string{"access"}}},
	}
	env.idp.registerClient(spec.ClientID, spec.ClientSecret)

	req := types.OIDCAuthRequest{
		ConnectorID:   "not-a-real-connector",
		SSOTestFlow:   true,
		ConnectorSpec: &spec,
		CertTTL:       time.Hour,
		CheckUser:     true,
	}
	resp, state := env.createRequestAndState(t, req)
	code := env.idp.issueCode(t, resp.RedirectURL, defaultLoginClaims())
	authResp, err := env.a.ValidateOIDCAuthCallback(t.Context(), url.Values{"code": {code}, "state": {state}})
	require.NoError(t, err)

	// Test flow returns identity info but no session, no certs, no user.
	require.Equal(t, "alice@example.com", authResp.Username)
	require.Equal(t, "alice@example.com", authResp.Identity.Username)
	require.Equal(t, "not-a-real-connector", authResp.Identity.ConnectorID)
	require.Equal(t, "not-a-real-connector", authResp.Req.ConnectorID)
	require.Nil(t, authResp.Session)
	require.Empty(t, authResp.Cert)

	_, err = env.a.Services.GetUser(t.Context(), "alice@example.com", false)
	require.True(t, trace.IsNotFound(err), "test flow must not create users (dry run)")

	// Diagnostics were written for the test request.
	diag, err := env.a.GetSSODiagnosticInfo(t.Context(), types.KindOIDC, state)
	require.NoError(t, err)
	require.True(t, diag.Success)
	require.True(t, diag.TestFlow)
	require.NotNil(t, diag.OIDCIdentity)
	require.Equal(t, "alice-idp-id", diag.OIDCIdentity.ID)
	require.Equal(t, "alice@example.com", diag.CreateUserParams.Username)
	require.Equal(t, []string{"access"}, diag.CreateUserParams.Roles)
	require.Contains(t, diag.OIDCClaims, "email")

	// Test-flow event codes are distinct.
	event := lastUserLoginEvent(t, env.emitter)
	require.Equal(t, events.UserSSOTestFlowLoginCode, event.Code)
}

// ---------------------------------------------------------------------------
// claims enricher seam (Entra-specific behavior covered in oidc_entra_test.go)
// ---------------------------------------------------------------------------

func TestOIDCLoginClaimsEnricher(t *testing.T) {
	t.Parallel()
	env := setupOIDCLoginTest(t)
	env.upsertConnector(t, types.OIDCConnectorSpecV3{
		// Map a role off a claim that only exists after enrichment.
		ClaimsToRoles: []types.ClaimMapping{{Claim: "enriched_claim", Value: "yes", Roles: []string{"access"}}},
	})

	var mu sync.Mutex
	var seenConnectorName, seenNickname string
	var seenHasNickname bool

	// Use the per-instance override rather than the global registry so
	// parallel tests are unaffected.
	env.svc.enrichersOverride = []oidcClaimsEnricher{
		func(_ context.Context, connector types.OIDCConnector, claims map[string]any, _ *SSODiagContext) (map[string]any, error) {
			mu.Lock()
			defer mu.Unlock()
			seenConnectorName = connector.GetName()
			v, ok := claims["nickname"]
			seenHasNickname = ok
			seenNickname, _ = v.(string)
			claims["enriched_claim"] = "yes"
			return claims, nil
		},
	}

	resp, err := env.login(t, env.baseRequest(), defaultLoginClaims())
	require.NoError(t, err, "a role mapped from an enriched claim must be usable")
	require.Equal(t, "alice@example.com", resp.Username)

	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, "test-oidc", seenConnectorName)
	require.True(t, seenHasNickname, "enrichers must run after the UserInfo merge")
	require.Equal(t, "nick-from-userinfo", seenNickname)
}

func TestOIDCLoginClaimsEnricherErrorAborts(t *testing.T) {
	t.Parallel()
	env := setupOIDCLoginTest(t)
	env.upsertConnector(t, types.OIDCConnectorSpecV3{})

	// Use the per-instance override rather than the global registry so
	// parallel tests are unaffected.
	env.svc.enrichersOverride = []oidcClaimsEnricher{
		func(_ context.Context, _ types.OIDCConnector, _ map[string]any, _ *SSODiagContext) (map[string]any, error) {
			return nil, trace.BadParameter("oid claim not found")
		},
	}

	_, err := env.login(t, env.baseRequest(), defaultLoginClaims())
	require.Error(t, err)
	require.Contains(t, err.Error(), "oid claim not found", "enricher errors must surface their message")
}

// ---------------------------------------------------------------------------
// SSO MFA
// ---------------------------------------------------------------------------

func TestOIDCLoginMFAFlow(t *testing.T) {
	t.Parallel()
	env := setupOIDCLoginTest(t)
	env.upsertConnector(t, types.OIDCConnectorSpecV3{
		MFASettings: &types.OIDCConnectorMFASettings{
			Enabled:      true,
			ClientId:     "mfa-client",
			ClientSecret: "mfa-secret",
			Prompt:       "login",
		},
	})

	// The MFA request must be created through CreateOIDCAuthRequestForMFA so
	// the MFA connector settings apply.
	resp, err := env.a.CreateOIDCAuthRequestForMFA(t.Context(), types.OIDCAuthRequest{
		ConnectorID:       "test-oidc",
		CheckUser:         true,
		CertTTL:           time.Hour,
		ClientRedirectURL: sso.WebMFARedirect + "?channel_id=12345678901234567890123456789012",
	})
	require.NoError(t, err)
	u, err := url.Parse(resp.RedirectURL)
	require.NoError(t, err)
	require.Equal(t, "mfa-client", u.Query().Get("client_id"), "MFA client id must be used for the challenge")
	require.Equal(t, "login", u.Query().Get("prompt"))

	// BeginSSOMFAChallenge stores the MFA session under the auth request's
	// state token (chal.RequestId == resp.StateToken); emulate that binding.
	require.NoError(t, env.a.Services.UpsertMFASessionData(t.Context(), &services.MFASessionData{
		RequestID:     resp.StateToken,
		Username:      "alice@example.com",
		ConnectorID:   "test-oidc",
		ConnectorType: constants.OIDC,
	}))

	code := env.idp.issueCode(t, resp.RedirectURL, defaultLoginClaims())
	authResp, err := env.a.ValidateOIDCAuthCallback(t.Context(), url.Values{"code": {code}, "state": {resp.StateToken}})
	require.NoError(t, err)

	// The MFA callback returns a token, not a session or certs.
	require.NotEmpty(t, authResp.MFAToken)
	require.Nil(t, authResp.Session)
	require.Empty(t, authResp.Cert)
	require.Empty(t, authResp.TLSCert)
	require.Equal(t, "alice@example.com", authResp.Username)

	// The token is persisted on the MFA session for VerifySSOMFASession.
	stored, err := env.a.Services.GetMFASessionData(t.Context(), resp.StateToken)
	require.NoError(t, err)
	require.Equal(t, authResp.MFAToken, stored.Token)
}

func TestOIDCLoginMFASubstitutionRejected(t *testing.T) {
	t.Parallel()
	env := setupOIDCLoginTest(t)
	env.upsertConnector(t, types.OIDCConnectorSpecV3{
		MFASettings: &types.OIDCConnectorMFASettings{
			Enabled:      true,
			ClientId:     "mfa-client",
			ClientSecret: "mfa-secret",
		},
	})

	resp, err := env.a.CreateOIDCAuthRequestForMFA(t.Context(), types.OIDCAuthRequest{
		ConnectorID:       "test-oidc",
		CheckUser:         true,
		CertTTL:           time.Hour,
		ClientRedirectURL: sso.WebMFARedirect + "?channel_id=12345678901234567890123456789012",
	})
	require.NoError(t, err)

	// The MFA session belongs to a different user than the identity that
	// authenticates at the callback: reject the substitution.
	require.NoError(t, env.a.Services.UpsertMFASessionData(t.Context(), &services.MFASessionData{
		RequestID:     resp.StateToken,
		Username:      "victim@example.com",
		ConnectorID:   "test-oidc",
		ConnectorType: constants.OIDC,
	}))

	code := env.idp.issueCode(t, resp.RedirectURL, defaultLoginClaims())
	_, err = env.a.ValidateOIDCAuthCallback(t.Context(), url.Values{"code": {code}, "state": {resp.StateToken}})
	require.Error(t, err)
	require.True(t, trace.IsAccessDenied(err))
	require.Contains(t, err.Error(), "does not match the user")
}

func TestOIDCLoginMFARequiresMFAConnector(t *testing.T) {
	t.Parallel()
	env := setupOIDCLoginTest(t)
	env.upsertConnector(t, types.OIDCConnectorSpecV3{})

	_, err := env.a.CreateOIDCAuthRequestForMFA(t.Context(), types.OIDCAuthRequest{
		ConnectorID:       "test-oidc",
		CheckUser:         true,
		ClientRedirectURL: sso.WebMFARedirect + "?channel_id=12345678901234567890123456789012",
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "does not have MFA enabled")
}
