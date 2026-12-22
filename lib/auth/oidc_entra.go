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
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/gravitational/trace"
	"golang.org/x/sync/errgroup"

	"github.com/gravitational/teleport"
	apidefaults "github.com/gravitational/teleport/api/defaults"
	"github.com/gravitational/teleport/api/types"
	"github.com/gravitational/teleport/lib/defaults"
)

// This file implements the Microsoft Entra ID groups claims enricher for the
// OIDC login engine. Entra ID stops embedding the "groups" claim in tokens
// once the user's group membership exceeds the max item limit (200 groups),
// and instead sends a "groups" claim source ("overage") that the relying
// party is expected to follow out-of-band, against the Microsoft Graph API,
// using app-only credentials.
//
// Behavior mirrors the official Teleport Entra ID (OIDC) documentation:
//   - the "groups" claim (array of group object IDs), when present inline, is
//     passed through untouched and becomes the "groups" trait via the
//     generic claims->traits step;
//   - on overage, Teleport acquires an app-only token with the connector's
//     client_id/client_secret (client_credentials grant) and pages through
//     POST {graph_endpoint}/v1.0/users/{oid}/getMemberGroups;
//   - groups are filtered by group_type (security-groups by default);
//   - the retired Azure AD Graph endpoint (graph.windows.net) found in the
//     claim source is replaced by the configured (or default global) Microsoft
//     Graph endpoint;
//   - any failure is fatal for the login (fail closed): an incomplete group
//     list could silently drop or, worse, keep the wrong role mappings.

// Timeouts and safety caps for the out-of-band Entra ID groups lookup. They
// are vars (rather than consts) so that tests can shorten them.
var (
	// entraGroupsTotalTimeout caps the whole out-of-band lookup (token
	// acquisition + all Graph pages + group type filtering).
	entraGroupsTotalTimeout = 15 * time.Second
	// entraGroupsRequestTimeout bounds a single token or Graph HTTP request.
	entraGroupsRequestTimeout = 5 * time.Second
	// entraGroupsMaxPages caps how far we are willing to page through
	// @odata.nextLink responses.
	entraGroupsMaxPages = 100
	// entraGroupsMaxLookups caps the number of per-group requests used for
	// the security-groups type filter.
	entraGroupsMaxLookups = 500
	// entraGroupsLookupConcurrency is how many group detail lookups run in
	// parallel.
	entraGroupsLookupConcurrency = 8
	// entraTokenExpirySkew refreshes cached app tokens this far before their
	// actual expiry to avoid boundary races.
	entraTokenExpirySkew = time.Minute
)

func init() {
	registerOIDCClaimsEnricher(enrichEntraIDClaims)
}

// entraLogger is the logger used by the Entra ID groups enricher.
var entraLogger = slog.With(teleport.ComponentKey, "oidc-entra")

// entraOfficialIssuerHosts are hosts that identify a Microsoft Entra ID
// (or legacy Azure AD) issuer. National cloud variants and the legacy
// sts.windows.net / login.windows.net hosts are included; both documented
// issuer shapes (sts.windows.net/<tid>/ and
// login.microsoftonline.com/<tid>/v2.0) are detected.
var entraOfficialIssuerHosts = map[string]bool{
	"login.microsoftonline.com":        true,
	"login.microsoftonline.us":         true,
	"login.chinacloudapi.cn":           true,
	"login.partner.microsoftonline.cn": true,
	"login.windows.net":                true,
	"sts.windows.net":                  true,
}

// entraGraphLoginEndpoints maps an official Microsoft Graph endpoint to the
// login endpoint family of the same national cloud deployment.
// https://learn.microsoft.com/en-us/graph/deployments
var entraGraphLoginEndpoints = map[string]string{
	"https://graph.microsoft.com":             "https://login.microsoftonline.com",
	"https://graph.microsoft.us":              "https://login.microsoftonline.us",
	"https://dod-graph.microsoft.us":          "https://login.microsoftonline.us",
	"https://microsoftgraph.chinacloudapi.cn": "https://login.chinacloudapi.cn",
}

// entraClaimSourceGraphHostSuffixes are host suffixes that identify a
// Microsoft (Azure AD) Graph claim source endpoint.
var entraClaimSourceGraphHostSuffixes = []string{
	"graph.windows.net",
	"graph.microsoft.com",
	"graph.microsoft.us",
	"microsoftgraph.chinacloudapi.cn",
}

// enrichEntraIDClaims is the OIDC claims enricher that resolves Entra ID
// group memberships when the ID token came back with a "groups" claim
// overage marker instead of an inline groups list.
//
// Detection happens here, at call time, not at registration: the enricher
// acts only when the issuer is a Microsoft Entra/Azure AD host or the token
// carries a Entra-style "groups" claim source whose endpoint is a Microsoft
// Graph host; anything else (e.g. a Google issuer) is returned unchanged
// with a nil error.
//
// On success, claims["groups"] is replaced by the full list of resolved group
// object IDs; all other claims are left intact.
func enrichEntraIDClaims(ctx context.Context, connector types.OIDCConnector, claims map[string]any, diag *SSODiagContext) (map[string]any, error) {
	if connector == nil || claims == nil {
		return claims, nil
	}
	// The kill switch from the connector spec: skip the out-of-band lookup
	// entirely, even when Entra ID responded with a groups claim source.
	if connector.IsEntraIDGroupsProviderDisabled() {
		return claims, nil
	}

	provider := connector.GetEntraIDGroupsProvider()
	issuerURL, err := url.Parse(connector.GetIssuerURL())
	if err != nil {
		// GetIssuerURL is validated at connector creation; be permissive and
		// treat an unparseable issuer as "not Entra".
		issuerURL = nil
	}
	isEntraIssuer := issuerURL != nil && entraOfficialIssuerHosts[strings.ToLower(issuerURL.Hostname())]
	// Whether we treat anomalies as fatal: only for connectors that clearly
	// target Entra ID (official issuer host or an explicit
	// entra_id_groups_provider). Third-party IdPs get a lenient no-op.
	strict := isEntraIssuer || provider != nil

	claimSource, overage, err := entraGroupsClaimSource(claims)
	switch {
	case err != nil:
		// Malformed overage markers: for an Entra-flavored flow we cannot
		// know whether the true group list was truncated, so fail closed.
		if strict {
			return nil, trace.Wrap(err)
		}
		return claims, nil
	case !overage:
		// No groups claim source. An inline "groups" claim (if any) flows
		// through the generic claims->traits conversion untouched.
		return claims, nil
	}
	// overage: the claim source endpoint host was already checked against the
	// Microsoft Graph host allowlist by entraGroupsClaimSource, which is what
	// keeps a foreign IdP's token from steering us into arbitrary fetches.
	// Note that this also means a Google-issued token (which never carries
	// Entra claim sources) is a no-op here.

	// The out-of-band lookup needs the user's object ID. Without the
	// "Profile" claim (oid) there is no way to query Graph for memberships.
	oid, _ := claims["oid"].(string)
	if oid == "" {
		return nil, trace.BadParameter("oid claim not found")
	}

	graphEndpoint := entraResolveGraphEndpoint(provider, claimSource)
	graphBase, err := url.Parse(strings.TrimSuffix(graphEndpoint, "/") + "/" + entraGraphVersion)
	if err != nil {
		return nil, trace.Wrap(err, "bad Microsoft Graph endpoint %q", graphEndpoint)
	}
	tokenURL, err := entraTokenURL(issuerURL, graphEndpoint)
	if err != nil {
		return nil, trace.Wrap(err)
	}

	ctx, cancel := context.WithTimeout(ctx, entraGroupsTotalTimeout)
	defer cancel()

	// Note on diagnostics: nothing in types.SSODiagnosticInfo has an
	// Entra-specific field suitable for a groups-lookup note, and mutating
	// diag.Info.OIDCClaims here would race with the engine's own bookkeeping,
	// so all notes go to the log via entraLogger and diag is left untouched.

	token, err := entraAppToken(ctx, connector, tokenURL.String(), graphEndpoint+"/.default")
	if err != nil {
		return nil, trace.Wrap(err, "acquiring Microsoft Graph app token")
	}

	graph := &entraGraphClient{
		httpClient: entraHTTPClient(),
		base:       graphBase,
		token:      token,
	}

	groupIDs, err := graph.userMemberGroups(ctx, oid)
	if err != nil {
		return nil, trace.Wrap(err, "resolving Entra ID groups claim source")
	}

	groupType := types.EntraIDSecurityGroups
	if provider != nil && provider.GroupType != "" {
		groupType = provider.GroupType
	}

	switch groupType {
	case types.EntraIDAllGroups:
		// No type filtering, no per-group lookups.
	case types.EntraIDDirectoryRoles:
		// Limitation: filtering directory roles from the getMemberGroups id
		// list would require a forward membership check per role
		// (GET /v1.0/directoryRoles/{id}/members), which scales poorly. All
		// resolved IDs are passed through, mirroring what the visible Graph
		// data supports.
		entraLogger.WarnContext(ctx, "entra_id_groups_provider group_type is directory-roles: group IDs are not filtered by directory role membership, all resolved group object IDs are passed through",
			"connector", connector.GetName(),
			"group_count", len(groupIDs),
		)
	case types.EntraIDSecurityGroups:
		groupIDs, err = graph.filterSecurityGroups(ctx, groupIDs)
		if err != nil {
			return nil, trace.Wrap(err, "filtering Entra ID security groups")
		}
	default:
		return nil, trace.BadParameter("expected group type to be one of %q, got %q", types.EntraIDGroupsTypes, groupType)
	}

	// Replace the overage marker list with the resolved object IDs. Other
	// claims (including _claim_names/_claim_sources) are left intact.
	groups := make([]any, 0, len(groupIDs))
	for _, id := range groupIDs {
		groups = append(groups, id)
	}
	claims["groups"] = groups

	entraLogger.DebugContext(ctx, "resolved Entra ID groups claim source",
		"connector", connector.GetName(),
		"group_type", groupType,
		"group_count", len(groupIDs),
	)
	return claims, nil
}

// entraGroupsClaimSource inspects the _claim_names/_claim_sources claims for
// a "groups" claim source served over an endpoint (the Entra ID "overage"
// case). It returns the claim source endpoint URL when found.
//
// Documented claim shape:
//
//	"_claim_names":  {"groups": [{"id": "src1", "source": "endpoint"}]}
//	"_claim_sources": {"src1": {"endpoint": "https://graph.windows.net/{tid}/users/{oid}/getMemberGroups"}}
func entraGroupsClaimSource(claims map[string]any) (endpoint string, found bool, err error) {
	names, ok := claims["_claim_names"].(map[string]any)
	if !ok {
		return "", false, nil
	}
	raw, ok := names["groups"]
	if !ok {
		return "", false, nil
	}

	// A claim binding is normally an array of {"id": ..., "source": ...}
	// objects; accept a bare object too.
	bindings := []any{}
	switch v := raw.(type) {
	case []any:
		bindings = v
	case map[string]any:
		bindings = []any{v}
	default:
		return "", false, trace.BadParameter(`malformed "_claim_names" claim: unexpected groups binding %T`, raw)
	}

	sources, ok := claims["_claim_sources"].(map[string]any)
	if !ok {
		return "", false, trace.BadParameter(`groups claim source is missing the "_claim_sources" claim`)
	}

	for _, b := range bindings {
		binding, ok := b.(map[string]any)
		if !ok {
			return "", false, trace.BadParameter(`malformed "_claim_names" claim: unexpected claim binding %T`, b)
		}
		// Only "endpoint" sources are fetchable; an "internal" source means
		// the claim was delivered with the token by other means.
		if source, _ := binding["source"].(string); source != "endpoint" {
			continue
		}
		id, _ := binding["id"].(string)
		entry, ok := sources[id].(map[string]any)
		if !ok {
			return "", false, trace.BadParameter(`malformed "_claim_sources" claim: missing source %q`, id)
		}
		endpoint, ok := entry["endpoint"].(string)
		if !ok || endpoint == "" {
			return "", false, trace.BadParameter(`malformed "_claim_sources" claim: source %q has no endpoint`, id)
		}
		u, err := url.Parse(endpoint)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			return "", false, trace.BadParameter(`malformed "_claim_sources" claim: invalid endpoint %q`, endpoint)
		}
		if !entraIsGraphHost(strings.ToLower(u.Hostname())) {
			// Endpoint does not point at a Microsoft Graph host; refuse to
			// fetch arbitrary URLs from token-provided data.
			return "", false, trace.BadParameter(`unsupported groups claim source endpoint host %q`, u.Hostname())
		}
		return endpoint, true, nil
	}
	// Claim name present but no endpoint binding: nothing to fetch.
	return "", false, nil
}

// entraIsGraphHost reports whether host belongs to a Microsoft (Azure AD)
// Graph deployment.
func entraIsGraphHost(host string) bool {
	for _, suffix := range entraClaimSourceGraphHostSuffixes {
		if host == suffix || strings.HasSuffix(host, "."+suffix) {
			return true
		}
	}
	return false
}

// entraResolveGraphEndpoint picks the Microsoft Graph endpoint to query.
// The connector's configured graph_endpoint always wins; otherwise the
// retired Azure AD Graph endpoint from the claim source is rewritten to the
// default Microsoft Graph global service endpoint.
func entraResolveGraphEndpoint(provider *types.EntraIDGroupsProvider, claimSource string) string {
	if provider != nil && provider.GraphEndpoint != "" {
		return strings.TrimSuffix(provider.GraphEndpoint, "/")
	}
	// The claim source points at the retired graph.windows.net API; always
	// default to the Microsoft Graph global endpoint instead. Per-cloud
	// tenants are expected to configure graph_endpoint.
	return types.MSGraphDefaultEndpoint
}

// entraGraphVersion is the Microsoft Graph API version used for lookups.
const entraGraphVersion = "v1.0"

// entraTokenURL builds the OAuth2 token endpoint used for the
// client_credentials grant: {login_endpoint}/{tenant}/oauth2/v2.0/token.
//
// For official Entra issuers the login endpoint family is matched to the
// cloud of the Graph endpoint. For non-Microsoft issuers (private test
// deployments) the issuer's own origin is used, which keeps the token request
// pointed at whatever the admin configured in the connector.
func entraTokenURL(issuer *url.URL, graphEndpoint string) (*url.URL, error) {
	if issuer == nil {
		return nil, trace.BadParameter("cannot derive token endpoint: unparseable connector issuer URL")
	}
	tenant := ""
	for _, seg := range strings.Split(strings.Trim(issuer.Path, "/"), "/") {
		if seg == "" {
			continue
		}
		tenant = seg
		break
	}
	if tenant == "" {
		return nil, trace.BadParameter("cannot derive Entra ID tenant from issuer URL %q", issuer.String())
	}

	loginBase := issuer.Scheme + "://" + issuer.Host
	if entraOfficialIssuerHosts[strings.ToLower(issuer.Hostname())] {
		if login, ok := entraGraphLoginEndpoints[graphEndpoint]; ok {
			loginBase = login
		} else {
			loginBase = types.MSGraphDefaultLoginEndpoint
		}
	}
	tokenURL, err := url.Parse(loginBase + "/" + url.PathEscape(tenant) + "/oauth2/v2.0/token")
	if err != nil {
		return nil, trace.Wrap(err, "building token endpoint URL")
	}
	return tokenURL, nil
}

// entraCachedToken is a memoized app-only token for one connector.
type entraCachedToken struct {
	token     string
	expiresAt time.Time
}

// entraTokenCache memoizes app-only tokens per (connector, token endpoint,
// client) so that bursts of logins do not hammer the token endpoint. Tokens
// are short-lived (~1h) and are refreshed a minute early.
var entraTokenCache = struct {
	mu    sync.Mutex
	items map[string]entraCachedToken
}{items: make(map[string]entraCachedToken)}

// entraAppToken performs the OAuth2 client_credentials grant against the
// Entra ID token endpoint using the connector's client_id/client_secret,
// returning a (briefly cached) Microsoft Graph app token.
func entraAppToken(ctx context.Context, connector types.OIDCConnector, tokenURL, scope string) (string, error) {
	key := connector.GetName() + "|" + tokenURL + "|" + connector.GetClientID() + "|" + scope

	entraTokenCache.mu.Lock()
	if cached, ok := entraTokenCache.items[key]; ok && cached.expiresAt.After(time.Now().Add(entraTokenExpirySkew)) {
		defer entraTokenCache.mu.Unlock()
		return cached.token, nil
	}
	entraTokenCache.mu.Unlock()

	form := url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {connector.GetClientID()},
		"client_secret": {connector.GetClientSecret()},
		"scope":         {scope},
	}

	reqCtx, cancel := context.WithTimeout(ctx, entraGroupsRequestTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", trace.Wrap(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := entraHTTPClient().Do(req)
	if err != nil {
		return "", trace.Wrap(err, "requesting app token from %s", tokenURL)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, teleport.MaxHTTPResponseSize))
	if err != nil {
		return "", trace.Wrap(err)
	}
	if resp.StatusCode != http.StatusOK {
		// The response body of Entra token errors never contains the client
		// secret; safe to surface (truncated) for troubleshooting.
		return "", trace.Errorf("token endpoint %s returned %s: %s", tokenURL, resp.Status, trimTokenErrorBody(body))
	}

	var tokenResp struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
		ExpiresIn   int64  `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &tokenResp); err != nil {
		return "", trace.Wrap(err, "parsing token endpoint response")
	}
	if tokenResp.AccessToken == "" {
		return "", trace.Errorf("token endpoint %s returned no access_token", tokenURL)
	}
	if !strings.EqualFold(tokenResp.TokenType, "bearer") {
		return "", trace.Errorf("token endpoint %s returned unexpected token_type %q", tokenURL, tokenResp.TokenType)
	}

	ttl := time.Duration(tokenResp.ExpiresIn) * time.Second
	if ttl <= 0 {
		// Be conservative if the endpoint omits expires_in.
		ttl = 5 * time.Minute
	}
	entraTokenCache.mu.Lock()
	entraTokenCache.items[key] = entraCachedToken{
		token:     tokenResp.AccessToken,
		expiresAt: time.Now().Add(ttl),
	}
	entraTokenCache.mu.Unlock()
	return tokenResp.AccessToken, nil
}

// trimTokenErrorBody keeps token endpoint error bodies from getting huge.
func trimTokenErrorBody(body []byte) string {
	const max = 512
	if len(body) > max {
		return string(body[:max]) + "..."
	}
	return string(body)
}

// entraHTTPClientOnce lazily builds the shared HTTP client used for token and
// Graph requests, so that tests can also use it against httptest servers
// (plain http, no TLS pinning).
var entraHTTPClientOnce sync.Once
var entraHTTPClientValue *http.Client

func entraHTTPClient() *http.Client {
	entraHTTPClientOnce.Do(func() {
		transport, err := defaults.Transport()
		if err != nil {
			entraHTTPClientValue = &http.Client{Timeout: apidefaults.DefaultIOTimeout}
			return
		}
		transport.ResponseHeaderTimeout = entraGroupsRequestTimeout
		entraHTTPClientValue = &http.Client{
			Transport: transport,
			Timeout:   apidefaults.DefaultIOTimeout,
		}
	})
	return entraHTTPClientValue
}

// entraGraphClient is a minimal Microsoft Graph client for the groups lookup.
// lib/msgraph's Client is not usable here: it requires an azidentity token
// provider and has no user-groups call.
type entraGraphClient struct {
	httpClient *http.Client
	base       *url.URL
	token      string
}

// entraGraphError parses the OData error envelope Graph returns alongside
// non-2xx statuses.
type entraGraphError struct {
	Error struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

// get performs a GET request against an absolute URL, decoding the JSON
// response into out.
func (c *entraGraphClient) get(ctx context.Context, uri string, out any) error {
	return c.request(ctx, http.MethodGet, uri, nil, out)
}

// post performs a JSON POST request, decoding the JSON response into out.
func (c *entraGraphClient) post(ctx context.Context, uri string, in any, out any) error {
	return c.request(ctx, http.MethodPost, uri, in, out)
}

func (c *entraGraphClient) request(ctx context.Context, method, uri string, in any, out any) error {
	reqCtx, cancel := context.WithTimeout(ctx, entraGroupsRequestTimeout)
	defer cancel()

	var body io.Reader
	if in != nil {
		payload, err := json.Marshal(in)
		if err != nil {
			return trace.Wrap(err)
		}
		body = bytes.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(reqCtx, method, uri, body)
	if err != nil {
		return trace.Wrap(err)
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return trace.Wrap(err, "%s %s", method, uri)
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, teleport.MaxHTTPResponseSize))
	if err != nil {
		return trace.Wrap(err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var graphErr entraGraphError
		if json.Unmarshal(respBody, &graphErr) == nil && graphErr.Error.Message != "" {
			return trace.Errorf("%s %s returned %s: %s: %s", method, uri, resp.Status, graphErr.Error.Code, graphErr.Error.Message)
		}
		return trace.Errorf("%s %s returned %s", method, uri, resp.Status)
	}
	if out != nil {
		if err := json.Unmarshal(respBody, out); err != nil {
			return trace.Wrap(err, "decoding response from %s", uri)
		}
	}
	return nil
}

// userMemberGroups resolves the full group membership list via
// POST {base}/users/{oid}/getMemberGroups, paging through @odata.nextLink.
// Any page failure aborts the whole lookup (fail closed, no partial lists).
func (c *entraGraphClient) userMemberGroups(ctx context.Context, oid string) ([]string, error) {
	firstPage := c.base.JoinPath("users", url.PathEscape(oid), "getMemberGroups").String()
	var groups []string
	uri := firstPage
	for page := 0; uri != ""; page++ {
		if page >= entraGroupsMaxPages {
			return nil, trace.LimitExceeded("entra ID groups lookup exceeded the maximum of %d pages", entraGroupsMaxPages)
		}
		var resp struct {
			NextLink string   `json:"@odata.nextLink"`
			Value    []string `json:"value"`
		}
		if page == 0 {
			// App-only tokens require securityEnabledOnly=false; the type
			// filtering is done by us, on top of the full membership list.
			body := map[string]any{"securityEnabledOnly": false}
			if err := c.post(ctx, uri, body, &resp); err != nil {
				return nil, trace.Wrap(err)
			}
		} else {
			// Follow-up pages are fetched by GET-ing the returned
			// @odata.nextLink, same pattern as lib/msgraph iteration.
			if err := c.get(ctx, uri, &resp); err != nil {
				return nil, trace.Wrap(err)
			}
		}
		groups = append(groups, resp.Value...)
		uri = resp.NextLink
	}
	return groups, nil
}

// filterSecurityGroups keeps only groups whose directory object is *not* a
// Microsoft 365 group, i.e. groupTypes does not include "Unified". Security
// groups have an empty groupTypes array.
func (c *entraGraphClient) filterSecurityGroups(ctx context.Context, groupIDs []string) ([]string, error) {
	if len(groupIDs) > entraGroupsMaxLookups {
		return nil, trace.LimitExceeded("user belongs to %d groups, exceeding the maximum of %d groups that Teleport will filter by type", len(groupIDs), entraGroupsMaxLookups)
	}

	keep := make([]bool, len(groupIDs))
	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(entraGroupsLookupConcurrency)
	for i, id := range groupIDs {
		g.Go(func() error {
			unified, err := c.isUnifiedGroup(gctx, id)
			if err != nil {
				return trace.Wrap(err, "looking up group %s", id)
			}
			keep[i] = !unified
			return nil
		})
	}
	if err := g.Wait(); err != nil {
		return nil, trace.Wrap(err)
	}

	kept := make([]string, 0, len(groupIDs))
	for i, id := range groupIDs {
		if keep[i] {
			kept = append(kept, id)
		}
	}
	return kept, nil
}

// isUnifiedGroup reports whether the group is a Microsoft 365 group
// (groupTypes contains "Unified").
func (c *entraGraphClient) isUnifiedGroup(ctx context.Context, groupID string) (bool, error) {
	uri := c.base.JoinPath("groups", url.PathEscape(groupID))
	uri.RawQuery = url.Values{"$select": {"id,groupTypes"}}.Encode()
	var group struct {
		ID         string   `json:"id"`
		GroupTypes []string `json:"groupTypes"`
	}
	if err := c.get(ctx, uri.String(), &group); err != nil {
		return false, trace.Wrap(err)
	}
	return slices.Contains(group.GroupTypes, "Unified"), nil
}
