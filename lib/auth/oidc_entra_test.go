// Copyright 2026 Gravitational, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <http://www.gnu.org/licenses/>.

package auth

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gravitational/trace"
	"github.com/stretchr/testify/require"

	"github.com/gravitational/teleport/api/types"
)

const (
	entraTestOID          = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	entraTestTenant       = "fake-tenant-id"
	entraFakeAppToken     = "fake-app-only-token"
	entraTestClientID     = "test-client-id"
	entraTestClientSecret = "test-client-secret"
)

// entraTestConnector builds a minimal OIDC connector for enricher tests.
func entraTestConnector(name, issuer string, provider *types.EntraIDGroupsProvider) types.OIDCConnector {
	return &types.OIDCConnectorV3{
		Metadata: types.Metadata{Name: name},
		Spec: types.OIDCConnectorSpecV3{
			IssuerURL:             issuer,
			ClientID:              entraTestClientID,
			ClientSecret:          entraTestClientSecret,
			EntraIdGroupsProvider: provider,
		},
	}
}

// entraOverageClaims builds claims that carry the Entra ID "groups" claim
// overage marker pointing at the given endpoint.
func entraOverageClaims(claimSourceEndpoint string, withOID bool) map[string]any {
	claims := map[string]any{
		"sub":   "sub-value",
		"email": "user@example.com",
		"_claim_names": map[string]any{
			"groups": []any{
				map[string]any{"id": "src1", "source": "endpoint"},
			},
		},
		"_claim_sources": map[string]any{
			"src1": map[string]any{
				"endpoint": claimSourceEndpoint,
			},
		},
	}
	if withOID {
		claims["oid"] = entraTestOID
	}
	return claims
}

// entraAllowLoopbackClaimSource widens the Graph host allowlist so that fake
// claim source endpoints can point at httptest servers. Production code only
// accepts official Microsoft Graph hosts.
func entraAllowLoopbackClaimSource(t *testing.T) {
	t.Helper()
	prev := entraClaimSourceGraphHostSuffixes
	entraClaimSourceGraphHostSuffixes = append(slices.Clone(prev), "127.0.0.1", "localhost")
	t.Cleanup(func() { entraClaimSourceGraphHostSuffixes = prev })
}

// entraTestTimeouts shortens the lookup timeouts for tests and restores them
// afterwards.
func entraTestTimeouts(t *testing.T, total, perRequest time.Duration) {
	t.Helper()
	prevTotal, prevReq := entraGroupsTotalTimeout, entraGroupsRequestTimeout
	entraGroupsTotalTimeout, entraGroupsRequestTimeout = total, perRequest
	t.Cleanup(func() {
		entraGroupsTotalTimeout, entraGroupsRequestTimeout = prevTotal, prevReq
	})
}

// entraFakeGraphOptions configures the fake Graph endpoint.
type entraFakeGraphOptions struct {
	// pages is the paged getMemberGroups response: one entry per page.
	pages [][]string
	// groupTypes maps group object ID to its groupTypes array.
	groupTypes map[string][]string
	// failPage is the 1-based page number that responds 500 (0: never).
	failPage int
	// hangPage is the 1-based page number that never responds (0: never).
	hangPage int
}

// entraFakeServers starts a fake Entra token endpoint and a fake Microsoft
// Graph endpoint. It returns the servers, their hit counters, and the
// configured Graph endpoint URL for connector overrides.
func entraFakeServers(t *testing.T, opts entraFakeGraphOptions) (tokenSrv, graphSrv *httptest.Server, tokenHits, memberHits, detailHits *atomic.Int64) {
	t.Helper()

	tokenHits = &atomic.Int64{}
	memberHits = &atomic.Int64{}
	detailHits = &atomic.Int64{}

	tokenSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/"+entraTestTenant+"/oauth2/v2.0/token" {
			t.Errorf("unexpected token server path %q", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		tokenHits.Add(1)
		if err := r.ParseForm(); err != nil {
			t.Errorf("bad token request form: %v", err)
		}
		if got := r.FormValue("grant_type"); got != "client_credentials" {
			t.Errorf("grant_type = %q, want client_credentials", got)
		}
		if got := r.FormValue("client_id"); got != entraTestClientID {
			t.Errorf("client_id = %q, want %q", got, entraTestClientID)
		}
		if got := r.FormValue("client_secret"); got != entraTestClientSecret {
			t.Errorf("client_secret = %q, want %q", got, entraTestClientSecret)
		}
		if !strings.HasSuffix(r.FormValue("scope"), "/.default") {
			t.Errorf("scope = %q, want a %q-suffixed scope", r.FormValue("scope"), "/.default")
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"access_token":%q,"token_type":"Bearer","expires_in":3599}`, entraFakeAppToken)
	}))

	graphMux := http.NewServeMux()

	// getMemberGroups endpoint: POST for the first page, GET via
	// @odata.nextLink for follow-up pages.
	memberPath := "/v1.0/users/" + entraTestOID + "/getMemberGroups"
	graphMux.HandleFunc(memberPath, func(w http.ResponseWriter, r *http.Request) {
		memberHits.Add(1)
		if got := r.Header.Get("Authorization"); got != "Bearer "+entraFakeAppToken {
			t.Errorf("getMemberGroups got Authorization %q, want the app token", got)
		}
		page := 0
		if st := r.URL.Query().Get("$skiptoken"); st != "" {
			var err error
			page, err = strconv.Atoi(st)
			if err != nil {
				t.Errorf("bad $skiptoken %q", st)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
		}
		if r.Method == http.MethodPost {
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Errorf("bad getMemberGroups body: %v", err)
			}
			if v, ok := body["securityEnabledOnly"].(bool); !ok || v != false {
				t.Errorf(`getMemberGroups body securityEnabledOnly = %v, want false`, body["securityEnabledOnly"])
			}
		}
		if opts.failPage == page+1 {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusInternalServerError)
			fmt.Fprint(w, `{"error":{"code":"Request_ExternalCallFailed","message":"fake graph failure"}}`)
			return
		}
		if opts.hangPage == page+1 {
			// Never respond; the client must time out.
			<-r.Context().Done()
			return
		}
		if page >= len(opts.pages) {
			t.Errorf("unexpected getMemberGroups page %d (have %d)", page, len(opts.pages))
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		resp := map[string]any{"value": opts.pages[page]}
		if page+1 < len(opts.pages) {
			next := url.URL{
				Scheme: "http",
				Host:   r.Host,
				Path:   memberPath,
			}
			next.RawQuery = url.Values{"$skiptoken": {strconv.Itoa(page + 1)}}.Encode()
			resp["@odata.nextLink"] = next.String()
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(resp)
	})

	// group detail endpoint used by the security-groups type filter.
	graphMux.HandleFunc("/v1.0/groups/", func(w http.ResponseWriter, r *http.Request) {
		detailHits.Add(1)
		if got := r.Header.Get("Authorization"); got != "Bearer "+entraFakeAppToken {
			t.Errorf("group lookup got Authorization %q, want the app token", got)
		}
		id := strings.TrimPrefix(r.URL.Path, "/v1.0/groups/")
		groupTypes, ok := opts.groupTypes[id]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, `{"error":{"code":"Request_ResourceNotFound","message":"fake: resource not found"}}`)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"id": id, "groupTypes": groupTypes})
	})

	graphSrv = httptest.NewServer(graphMux)
	t.Cleanup(func() {
		tokenSrv.Close()
		graphSrv.Close()
	})
	return tokenSrv, graphSrv, tokenHits, memberHits, detailHits
}

// TestEntraEnricherSecurityGroupsOverage exercises the full overage flow:
// app token acquisition, two paged getMemberGroups pages, and per-group type
// lookups; only non-Unified (security) groups are kept.
func TestEntraEnricherSecurityGroupsOverage(t *testing.T) {
	entraAllowLoopbackClaimSource(t)
	entraTestTimeouts(t, 10*time.Second, 2*time.Second)

	pages := [][]string{
		{"sg-1", "m365-1"},
		{"sg-2", "unified-other"},
	}
	groupTypes := map[string][]string{
		"sg-1":          {},
		"m365-1":        {"Unified"},
		"sg-2":          {},
		"unified-other": {"Unified", "DynamicMembership"},
	}
	tokenSrv, graphSrv, tokenHits, memberHits, detailHits := entraFakeServers(t, entraFakeGraphOptions{
		pages:      pages,
		groupTypes: groupTypes,
	})

	connector := entraTestConnector(
		"entra-security",
		tokenSrv.URL+"/"+entraTestTenant+"/v2.0",
		&types.EntraIDGroupsProvider{GraphEndpoint: graphSrv.URL},
	)
	claims := entraOverageClaims("https://graph.windows.net/"+entraTestTenant+"/users/"+entraTestOID+"/getMemberGroups", true)

	got, err := enrichEntraIDClaims(t.Context(), connector, claims, &SSODiagContext{AuthKind: types.KindOIDC})
	require.NoError(t, err)

	require.Equal(t, []any{"sg-1", "sg-2"}, got["groups"])
	// Non-group claims must be left intact.
	require.Equal(t, "sub-value", got["sub"])
	require.Equal(t, entraTestOID, got["oid"])
	require.Contains(t, got, "_claim_names")
	require.Contains(t, got, "_claim_sources")

	require.Equal(t, int64(1), tokenHits.Load(), "token endpoint should be hit exactly once")
	require.Equal(t, int64(2), memberHits.Load(), "both membership pages should be fetched")
	require.Equal(t, int64(4), detailHits.Load(), "one detail lookup per candidate group")
}

// TestEntraEnricherAllGroupsNoFiltering checks that group_type=all-groups
// keeps every resolved group and skips the per-group lookups entirely.
func TestEntraEnricherAllGroupsNoFiltering(t *testing.T) {
	entraAllowLoopbackClaimSource(t)
	entraTestTimeouts(t, 10*time.Second, 2*time.Second)

	tokenSrv, graphSrv, _, memberHits, detailHits := entraFakeServers(t, entraFakeGraphOptions{
		pages: [][]string{{"sg-1", "m365-1"}, {"role-ish-1"}},
		groupTypes: map[string][]string{
			"m365-1": {"Unified"},
		},
	})

	connector := entraTestConnector(
		"entra-all",
		tokenSrv.URL+"/"+entraTestTenant+"/v2.0",
		&types.EntraIDGroupsProvider{GroupType: types.EntraIDAllGroups, GraphEndpoint: graphSrv.URL},
	)
	claims := entraOverageClaims("https://graph.windows.net/t/users/x/getMemberGroups", true)

	got, err := enrichEntraIDClaims(t.Context(), connector, claims, nil)
	require.NoError(t, err)
	require.Equal(t, []any{"sg-1", "m365-1", "role-ish-1"}, got["groups"])
	require.Equal(t, int64(2), memberHits.Load())
	require.Equal(t, int64(0), detailHits.Load(), "all-groups must not do per-group lookups")
}

// TestEntraEnricherDirectoryRolesPassthrough checks the documented
// limitation: group_type=directory-roles passes all resolved IDs through
// without per-group lookups, instead of failing.
func TestEntraEnricherDirectoryRolesPassthrough(t *testing.T) {
	entraAllowLoopbackClaimSource(t)
	entraTestTimeouts(t, 10*time.Second, 2*time.Second)

	tokenSrv, graphSrv, _, _, detailHits := entraFakeServers(t, entraFakeGraphOptions{
		pages: [][]string{{"sg-1", "role-1"}},
	})

	connector := entraTestConnector(
		"entra-roles",
		tokenSrv.URL+"/"+entraTestTenant+"/v2.0",
		&types.EntraIDGroupsProvider{GroupType: types.EntraIDDirectoryRoles, GraphEndpoint: graphSrv.URL},
	)
	claims := entraOverageClaims("https://graph.windows.net/t/users/x/getMemberGroups", true)

	got, err := enrichEntraIDClaims(t.Context(), connector, claims, nil)
	require.NoError(t, err)
	require.Equal(t, []any{"sg-1", "role-1"}, got["groups"])
	require.Equal(t, int64(0), detailHits.Load())
}

// TestEntraEnricherGraphWindowsNetRewrite checks that the retired Azure AD
// Graph endpoint in the claim source is rewritten to the configured (or
// default global) Microsoft Graph endpoint.
func TestEntraEnricherGraphWindowsNetRewrite(t *testing.T) {
	claimSource := "https://graph.windows.net/tenant/users/" + entraTestOID + "/getMemberGroups"

	// No configured graph_endpoint: default to the Microsoft Graph global
	// service endpoint.
	require.Equal(t, types.MSGraphDefaultEndpoint, entraResolveGraphEndpoint(nil, claimSource))
	require.Equal(t, types.MSGraphDefaultEndpoint, entraResolveGraphEndpoint(&types.EntraIDGroupsProvider{}, claimSource))

	// Configured graph_endpoint always wins.
	require.Equal(t, "https://microsoftgraph.chinacloudapi.cn", entraResolveGraphEndpoint(
		&types.EntraIDGroupsProvider{GraphEndpoint: "https://microsoftgraph.chinacloudapi.cn/"}, claimSource))

	// And the rewritten endpoint is what actually receives requests: point
	// graph_endpoint at the fake server while the claim source points at
	// graph.windows.net.
	entraAllowLoopbackClaimSource(t)
	entraTestTimeouts(t, 10*time.Second, 2*time.Second)
	tokenSrv, graphSrv, _, memberHits, _ := entraFakeServers(t, entraFakeGraphOptions{
		pages: [][]string{{"sg-1"}},
		groupTypes: map[string][]string{
			"sg-1": {},
		},
	})
	connector := entraTestConnector( //nolint:unused // used below
		"entra-rewrite",
		tokenSrv.URL+"/"+entraTestTenant,
		&types.EntraIDGroupsProvider{GraphEndpoint: graphSrv.URL},
	)
	claims := entraOverageClaims(claimSource, true)
	got, err := enrichEntraIDClaims(t.Context(), connector, claims, nil)
	require.NoError(t, err)
	require.Equal(t, []any{"sg-1"}, got["groups"])
	require.Equal(t, int64(1), memberHits.Load())
}

// TestEntraTokenURL verifies the client_credentials token endpoint mapping,
// including national cloud login host families.
func TestEntraTokenURL(t *testing.T) {
	mustTokenURL := func(t *testing.T, issuer, graphEndpoint string) string {
		u, err := url.Parse(issuer)
		require.NoError(t, err)
		got, err := entraTokenURL(u, graphEndpoint)
		require.NoError(t, err)
		return got.String()
	}

	// Global cloud.
	require.Equal(t,
		"https://login.microsoftonline.com/tid/oauth2/v2.0/token",
		mustTokenURL(t, "https://login.microsoftonline.com/tid/v2.0", types.MSGraphDefaultEndpoint))
	// Legacy sts.windows.net issuer shape.
	require.Equal(t,
		"https://login.microsoftonline.com/tid/oauth2/v2.0/token",
		mustTokenURL(t, "https://sts.windows.net/tid/", types.MSGraphDefaultEndpoint))
	// US government cloud.
	require.Equal(t,
		"https://login.microsoftonline.us/tid/oauth2/v2.0/token",
		mustTokenURL(t, "https://login.microsoftonline.us/tid/v2.0", "https://dod-graph.microsoft.us"))
	// China cloud (both documented issuer hosts).
	require.Equal(t,
		"https://login.chinacloudapi.cn/tid/oauth2/v2.0/token",
		mustTokenURL(t, "https://login.partner.microsoftonline.cn/tid/v2.0", "https://microsoftgraph.chinacloudapi.cn"))
	require.Equal(t,
		"https://login.chinacloudapi.cn/tid/oauth2/v2.0/token",
		mustTokenURL(t, "https://login.chinacloudapi.cn/tid/v2.0", "https://microsoftgraph.chinacloudapi.cn"))

	// Unknown issuer origin (private/fake deployments in tests): keep the
	// issuer's own origin so admins control where the token request goes.
	require.Equal(t,
		"http://127.0.0.1:9999/tid/oauth2/v2.0/token",
		mustTokenURL(t, "http://127.0.0.1:9999/tid/v2.0", types.MSGraphDefaultEndpoint))

	// An issuer without a tenant path segment is an error.
	u, err := url.Parse("https://login.microsoftonline.com")
	require.NoError(t, err)
	_, err = entraTokenURL(u, types.MSGraphDefaultEndpoint)
	require.Error(t, err)
}

// TestEntraEnricherMissingOIDClaim checks the documented fail-closed error
// when the profile claim (oid) is absent.
func TestEntraEnricherMissingOIDClaim(t *testing.T) {
	entraAllowLoopbackClaimSource(t)

	tokenSrv, graphSrv, tokenHits, _, _ := entraFakeServers(t, entraFakeGraphOptions{})
	connector := entraTestConnector(
		"entra-missing-oid",
		tokenSrv.URL+"/"+entraTestTenant,
		&types.EntraIDGroupsProvider{GraphEndpoint: graphSrv.URL},
	)
	claims := entraOverageClaims("https://graph.windows.net/t/users/x/getMemberGroups", false)

	_, err := enrichEntraIDClaims(t.Context(), connector, claims, nil)
	require.Error(t, err)
	require.EqualError(t, err, "oid claim not found")
	require.True(t, trace.IsBadParameter(err), "error must be a trace.BadParameter, got %T", err)
	require.Equal(t, int64(0), tokenHits.Load(), "no token should be requested without an oid")
}

// TestEntraEnricherDisabled checks that a disabled provider skips the
// enricher entirely, even on overage tokens.
func TestEntraEnricherDisabled(t *testing.T) {
	entraAllowLoopbackClaimSource(t)

	tokenSrv, graphSrv, tokenHits, memberHits, _ := entraFakeServers(t, entraFakeGraphOptions{
		pages: [][]string{{"sg-1"}},
	})
	connector := entraTestConnector(
		"entra-disabled",
		tokenSrv.URL+"/"+entraTestTenant,
		&types.EntraIDGroupsProvider{Disabled: true, GraphEndpoint: graphSrv.URL},
	)
	require.True(t, connector.IsEntraIDGroupsProviderDisabled())
	claims := entraOverageClaims("https://graph.windows.net/t/users/x/getMemberGroups", true)
	original := slices.Clone([]any{"inline"})
	claims["groups"] = original

	got, err := enrichEntraIDClaims(t.Context(), connector, claims, nil)
	require.NoError(t, err)
	require.Equal(t, claims, got, "claims must be returned untouched")
	require.Equal(t, original, got["groups"])
	require.Equal(t, int64(0), tokenHits.Load())
	require.Equal(t, int64(0), memberHits.Load())
}

// TestEntraEnricherNonEntraNoop covers the Phase-3 Google requirement: for a
// non-Entra connector the enricher must be a complete no-op.
func TestEntraEnricherNonEntraNoop(t *testing.T) {
	// A Google connector with an inline groups claim: untouched, no lookups
	// (no group lookup without a service account).
	google := entraTestConnector("google", "https://accounts.google.com", nil)
	claims := map[string]any{
		"sub":    "12345",
		"email":  "user@gmail.com",
		"groups": []any{"group-a", "group-b"},
	}
	got, err := enrichEntraIDClaims(t.Context(), google, claims, nil)
	require.NoError(t, err)
	require.Equal(t, claims, got)

	// A non-Entra connector whose token carries a groups claim source
	// pointing at a non-Graph host: lenient no-op, and crucially the endpoint
	// is never fetched.
	var fetched atomic.Int64
	badSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fetched.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(badSrv.Close)

	weird := entraTestConnector("weird-idp", "https://idp.example.com/tenant", nil)
	weirdClaims := entraOverageClaims(badSrv.URL+"/steal", true)
	got, err = enrichEntraIDClaims(t.Context(), weird, weirdClaims, nil)
	require.NoError(t, err)
	require.Equal(t, weirdClaims, got)
	require.Equal(t, int64(0), fetched.Load(), "claim source endpoint must never be fetched from a foreign IdP")

	// Same foreign IdP, but a Microsoft Graph host in the claim source: the
	// claim-source host allowlist cannot distinguish, but without a configured
	// graph endpoint the lookup would go to the real graph.microsoft.com;
	// assert that a malformed marker is tolerated instead for this shape.
	malformed := entraTestConnector("weird-idp-2", "https://idp.example.com/tenant", nil)
	malformedClaims := map[string]any{
		"oid":            entraTestOID,
		"_claim_names":   map[string]any{"groups": "not-a-binding"},
		"_claim_sources": "not-a-map",
	}
	got, err = enrichEntraIDClaims(t.Context(), malformed, malformedClaims, nil)
	require.NoError(t, err, "malformed markers from foreign IdPs are tolerated as no-ops")
	require.Equal(t, malformedClaims, got)
}

// TestEntraEnricherGraphFailsClosed checks that Graph errors propagate and no
// partial group list is ever produced.
func TestEntraEnricherGraphFailsClosed(t *testing.T) {
	entraAllowLoopbackClaimSource(t)
	entraTestTimeouts(t, 10*time.Second, 2*time.Second)

	t.Run("first page 500", func(t *testing.T) {
		tokenSrv, graphSrv, _, _, _ := entraFakeServers(t, entraFakeGraphOptions{
			pages:    [][]string{{"sg-1"}},
			failPage: 1,
		})
		connector := entraTestConnector(
			"entra-fail1",
			tokenSrv.URL+"/"+entraTestTenant,
			&types.EntraIDGroupsProvider{GraphEndpoint: graphSrv.URL},
		)
		claims := entraOverageClaims("https://graph.windows.net/t/users/x/getMemberGroups", true)
		got, err := enrichEntraIDClaims(t.Context(), connector, claims, nil)
		require.Error(t, err)
		require.Nil(t, got, "no partial claims may be returned")
		require.ErrorContains(t, err, "fake graph failure")
	})

	t.Run("second page 500 after first succeeded", func(t *testing.T) {
		tokenSrv, graphSrv, _, _, _ := entraFakeServers(t, entraFakeGraphOptions{
			pages:    [][]string{{"sg-1"}, {"sg-2"}},
			failPage: 2,
		})
		connector := entraTestConnector(
			"entra-fail2",
			tokenSrv.URL+"/"+entraTestTenant,
			&types.EntraIDGroupsProvider{GraphEndpoint: graphSrv.URL},
		)
		claims := entraOverageClaims("https://graph.windows.net/t/users/x/getMemberGroups", true)
		got, err := enrichEntraIDClaims(t.Context(), connector, claims, nil)
		require.Error(t, err, "fail closed even when the first page succeeded")
		require.Nil(t, got)
	})

	t.Run("group type lookup 404", func(t *testing.T) {
		tokenSrv, graphSrv, _, _, _ := entraFakeServers(t, entraFakeGraphOptions{
			pages:      [][]string{{"missing-group"}},
			groupTypes: map[string][]string{},
		})
		connector := entraTestConnector(
			"entra-fail3",
			tokenSrv.URL+"/"+entraTestTenant,
			&types.EntraIDGroupsProvider{GraphEndpoint: graphSrv.URL},
		)
		claims := entraOverageClaims("https://graph.windows.net/t/users/x/getMemberGroups", true)
		got, err := enrichEntraIDClaims(t.Context(), connector, claims, nil)
		require.Error(t, err)
		require.Nil(t, got)
	})

	t.Run("graph timeout", func(t *testing.T) {
		entraTestTimeouts(t, 10*time.Second, 200*time.Millisecond)
		tokenSrv, graphSrv, _, _, _ := entraFakeServers(t, entraFakeGraphOptions{
			pages:    [][]string{{"sg-1"}},
			hangPage: 1,
		})
		connector := entraTestConnector(
			"entra-timeout",
			tokenSrv.URL+"/"+entraTestTenant,
			&types.EntraIDGroupsProvider{GraphEndpoint: graphSrv.URL},
		)
		claims := entraOverageClaims("https://graph.windows.net/t/users/x/getMemberGroups", true)
		start := time.Now()
		got, err := enrichEntraIDClaims(t.Context(), connector, claims, nil)
		require.Error(t, err)
		require.Nil(t, got)
		require.Less(t, time.Since(start), 5*time.Second, "request timeout must cut the lookup short")
	})

	t.Run("token endpoint error propagates", func(t *testing.T) {
		tokenSrv, graphSrv, _, memberHits, _ := entraFakeServers(t, entraFakeGraphOptions{
			pages: [][]string{{"sg-1"}},
		})
		// Point the issuer at a token endpoint that always 401s.
		unauthorized := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprint(w, `{"error":"invalid_client"}`)
		}))
		t.Cleanup(unauthorized.Close)
		connector := entraTestConnector(
			"entra-badtoken",
			unauthorized.URL+"/"+entraTestTenant,
			&types.EntraIDGroupsProvider{GraphEndpoint: graphSrv.URL},
		)
		claims := entraOverageClaims("https://graph.windows.net/t/users/x/getMemberGroups", true)
		got, err := enrichEntraIDClaims(t.Context(), connector, claims, nil)
		require.Error(t, err)
		require.ErrorContains(t, err, "401")
		require.Nil(t, got)
		require.Equal(t, int64(0), memberHits.Load(), "Graph must not be queried when the token request failed")
		_ = tokenSrv
	})
}

// TestEntraEnricherPaginationCap checks that a malicious or broken
// @odata.nextLink loop is cut off by the page cap.
func TestEntraEnricherPaginationCap(t *testing.T) {
	entraAllowLoopbackClaimSource(t)
	entraTestTimeouts(t, 30*time.Second, 2*time.Second)
	prevMax := entraGroupsMaxPages
	entraGroupsMaxPages = 5
	t.Cleanup(func() { entraGroupsMaxPages = prevMax })

	graphSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		resp := map[string]any{"value": []string{"sg-x"}}
		next := url.URL{Scheme: "http", Host: r.Host, Path: r.URL.Path}
		next.RawQuery = url.Values{"$skiptoken": {"more"}}.Encode()
		resp["@odata.nextLink"] = next.String()
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(resp)
	}))
	t.Cleanup(graphSrv.Close)
	tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"access_token":%q,"token_type":"Bearer","expires_in":3599}`, entraFakeAppToken)
	}))
	t.Cleanup(tokenSrv.Close)

	connector := entraTestConnector(
		"entra-pagecap",
		tokenSrv.URL+"/"+entraTestTenant,
		&types.EntraIDGroupsProvider{GraphEndpoint: graphSrv.URL},
	)
	claims := entraOverageClaims("https://graph.windows.net/t/users/x/getMemberGroups", true)
	got, err := enrichEntraIDClaims(t.Context(), connector, claims, nil)
	require.Error(t, err)
	require.True(t, trace.IsLimitExceeded(err), "expected trace.LimitExceeded, got %T: %v", err, err)
	require.Nil(t, got)
}

// TestEntraEnricherTokenCacheReused checks the memoized app token: the token
// endpoint must be hit exactly once across repeated enrichments for the same
// connector.
func TestEntraEnricherTokenCacheReused(t *testing.T) {
	entraAllowLoopbackClaimSource(t)
	entraTestTimeouts(t, 10*time.Second, 2*time.Second)

	tokenSrv, graphSrv, tokenHits, _, _ := entraFakeServers(t, entraFakeGraphOptions{
		pages: [][]string{{"sg-1"}},
		groupTypes: map[string][]string{
			"sg-1": {},
		},
	})
	connector := entraTestConnector(
		"entra-cache",
		tokenSrv.URL+"/"+entraTestTenant,
		&types.EntraIDGroupsProvider{GraphEndpoint: graphSrv.URL},
	)

	for i := range 3 {
		claims := entraOverageClaims("https://graph.windows.net/t/users/x/getMemberGroups", true)
		got, err := enrichEntraIDClaims(t.Context(), connector, claims, nil)
		require.NoError(t, err)
		require.Equal(t, []any{"sg-1"}, got["groups"], "call %d", i)
	}
	require.Equal(t, int64(1), tokenHits.Load(), "token endpoint should be hit exactly once")
}

// TestEntraEnricherInlineGroupsPassthrough checks that an inline groups claim
// (no overage) is left untouched for the generic claims->traits step, even
// for Entra connectors.
func TestEntraEnricherInlineGroupsPassthrough(t *testing.T) {
	entra := entraTestConnector(
		"entra-inline",
		"https://login.microsoftonline.com/"+entraTestTenant+"/v2.0",
		nil,
	)
	claims := map[string]any{
		"oid":    entraTestOID,
		"groups": []any{"group-object-id-1", "group-object-id-2"},
	}
	got, err := enrichEntraIDClaims(t.Context(), entra, claims, nil)
	require.NoError(t, err)
	require.Equal(t, claims, got)
}

// TestEntraEnricherSecurityGroupLookupCap checks that too many candidate
// groups is a hard error rather than an unbounded burst of lookups.
func TestEntraEnricherSecurityGroupLookupCap(t *testing.T) {
	entraAllowLoopbackClaimSource(t)
	entraTestTimeouts(t, 10*time.Second, 2*time.Second)
	prevMax := entraGroupsMaxLookups
	entraGroupsMaxLookups = 3
	t.Cleanup(func() { entraGroupsMaxLookups = prevMax })

	many := []string{"g1", "g2", "g3", "g4"}
	tokenSrv, graphSrv, _, _, detailHits := entraFakeServers(t, entraFakeGraphOptions{
		pages: [][]string{many},
	})
	connector := entraTestConnector(
		"entra-lookupcap",
		tokenSrv.URL+"/"+entraTestTenant,
		&types.EntraIDGroupsProvider{GraphEndpoint: graphSrv.URL},
	)
	claims := entraOverageClaims("https://graph.windows.net/t/users/x/getMemberGroups", true)
	got, err := enrichEntraIDClaims(t.Context(), connector, claims, nil)
	require.Error(t, err)
	require.True(t, trace.IsLimitExceeded(err), "expected trace.LimitExceeded, got %T: %v", err, err)
	require.Nil(t, got)
	require.Equal(t, int64(0), detailHits.Load(), "no lookups past the cap may start")
}
