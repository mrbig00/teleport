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

// This file implements the open-source OIDC login engine. It is behaviorally
// modeled on upstream Teleport branch/v11 lib/auth/oidc.go (last open-source
// OIDC implementation, Apache-2.0 licensed), ported to the current (v19-era)
// helper APIs. Functions ported or heavily adapted from v11 carry an
// Apache-2.0 attribution comment; the original notice:
//
//	Copyright 2017-2021 Gravitational, Inc.
//	Licensed under the Apache License, Version 2.0 (the "License");
//	you may not use this file except in compliance with the License.
//	You may obtain a copy of the License at
//	    http://www.apache.org/licenses/LICENSE-2.0

package auth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v3"
	josejwt "github.com/go-jose/go-jose/v3/jwt"
	"github.com/gogo/protobuf/proto"
	"github.com/gravitational/trace"
	"github.com/zitadel/oidc/v3/pkg/client"
	"github.com/zitadel/oidc/v3/pkg/client/rp"
	zoidc "github.com/zitadel/oidc/v3/pkg/oidc"
	"golang.org/x/oauth2"

	"github.com/gravitational/teleport"
	"github.com/gravitational/teleport/api/constants"
	apidefaults "github.com/gravitational/teleport/api/defaults"
	"github.com/gravitational/teleport/api/types"
	apievents "github.com/gravitational/teleport/api/types/events"
	apiutils "github.com/gravitational/teleport/api/utils"
	"github.com/gravitational/teleport/api/utils/keys/hardwarekey"
	"github.com/gravitational/teleport/lib/auth/authclient"
	"github.com/gravitational/teleport/lib/authz"
	"github.com/gravitational/teleport/lib/client/sso"
	"github.com/gravitational/teleport/lib/defaults"
	"github.com/gravitational/teleport/lib/events"
	"github.com/gravitational/teleport/lib/jwt"
	"github.com/gravitational/teleport/lib/loginrule"
	liboidc "github.com/gravitational/teleport/lib/oidc"
	"github.com/gravitational/teleport/lib/services"
	"github.com/gravitational/teleport/lib/utils"
)

// ErrOIDCNoRoles results from not mapping any roles from OIDC claims.
// (Ported from upstream v11 lib/auth/oidc.go, Apache-2.0.)
var ErrOIDCNoRoles = trace.AccessDenied("No roles mapped from claims. The mappings may contain typos.")

// googleIssuer is the issuer of Google's OIDC provider (personal Gmail and
// Workspace). Google rejects authorization requests carrying a max_age
// parameter, so the engine must skip it for this issuer.
const googleIssuer = "https://accounts.google.com"

// oidcLoginService implements [OIDCService] on top of the open-source
// [Server]. It is registered via (*Server).SetOIDCService when the OIDC
// entitlement is enabled (see lib/auth/init.go).
type oidcLoginService struct {
	a *Server

	// validator caches one zitadel-based ID token validator (discovery
	// document + JWKS) per (issuer, audience/client_id) pair.
	validator *liboidc.CachingTokenValidator[*oidcVerifiedIDClaims, liboidc.StandardValidatorKey]

	// discoveryCache caches the raw discovery document per issuer so the
	// authorization/token/userinfo endpoints can be resolved without
	// re-fetching on every login.
	discoveryCache *utils.FnCache

	// clientMutators are applied to every outbound HTTP client this engine
	// builds (discovery, JWKS, token exchange, UserInfo). It exists so
	// deployments (and tests) can pin a custom CA or equivalent without the
	// engine owning any TLS configuration of its own.
	clientMutators []liboidc.ClientMutator

	// enrichersOverride, when non-nil, replaces the global enricher registry
	// (oidcClaimsEnrichers) for this service instance only. Test hook: it
	// lets tests inject enrichers without mutating process-global state
	// that parallel tests read.
	enrichersOverride []oidcClaimsEnricher
}

// oidcVerifiedIDClaims is a thin wrapper of [zoidc.IDTokenClaims] that
// tolerates an object-form "acr" claim ({"values": [...]}) as sent by NetIQ:
// the typed library model declares acr a string and would fail the whole
// unmarshal. The object form is validated from the raw claims map (see
// validateACRValues), so the typed claims only need to carry the standard
// verification fields.
type oidcVerifiedIDClaims struct {
	zoidc.IDTokenClaims
}

// UnmarshalJSON strips a non-string "acr" claim before delegating to the
// standard typed unmarshal.
func (c *oidcVerifiedIDClaims) UnmarshalJSON(data []byte) error {
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		return trace.Wrap(err)
	}
	if acr, ok := raw["acr"]; ok {
		if _, isString := acr.(string); !isString {
			delete(raw, "acr")
		}
	}
	stripped, err := json.Marshal(raw)
	if err != nil {
		return trace.Wrap(err)
	}
	return c.IDTokenClaims.UnmarshalJSON(stripped)
}

// newOIDCLoginService returns the OSS OIDC login engine bound to a.
func newOIDCLoginService(a *Server) (*oidcLoginService, error) {
	validator, err := liboidc.NewCachingTokenValidator[*oidcVerifiedIDClaims, liboidc.StandardValidatorKey](a.GetClock())
	if err != nil {
		return nil, trace.Wrap(err)
	}
	cache, err := utils.NewFnCache(utils.FnCacheConfig{
		TTL:         time.Hour,
		Clock:       a.GetClock(),
		ReloadOnErr: true,
	})
	if err != nil {
		return nil, trace.Wrap(err)
	}
	return &oidcLoginService{
		a:              a,
		validator:      validator,
		discoveryCache: cache,
	}, nil
}

// oidcClaimsEnricher is a hook invoked after ID token + UserInfo claims have
// been merged, and before email/acr validation, username extraction and
// claims->traits conversion. An enricher may return a modified copy of the
// claims (e.g. Entra ID group resolution) or the claims unchanged.
type oidcClaimsEnricher func(ctx context.Context, connector types.OIDCConnector, claims map[string]any, diag *SSODiagContext) (map[string]any, error)

// oidcClaimsEnrichers is the set of registered enrichers. Registration
// happens from init() in files that provide optional enrichment (e.g.
// lib/auth/oidc_entra.go); an empty set is a no-op.
var oidcClaimsEnrichers []oidcClaimsEnricher

// registerOIDCClaimsEnricher appends f to the list of enrichers applied to
// merged OIDC claims during callback validation. It is not safe for
// concurrent use; enrichers must register from init().
func registerOIDCClaimsEnricher(f oidcClaimsEnricher) {
	if f == nil {
		return
	}
	oidcClaimsEnrichers = append(oidcClaimsEnrichers, f)
}

// newHTTPClient returns a client for outbound IdP requests with the engine's
// client mutators applied.
func (s *oidcLoginService) newHTTPClient() (*http.Client, error) {
	httpClient, err := defaults.HTTPClient()
	if err != nil {
		return nil, trace.Wrap(err)
	}
	httpClient.Transport = liboidc.NewOIDCRoundTripper(httpClient.Transport)
	for _, mutator := range s.clientMutators {
		if err := mutator(httpClient); err != nil {
			return nil, trace.Wrap(err, "constructing OIDC HTTP client")
		}
	}
	return httpClient, nil
}

// oidcDiscovery resolves the OIDC discovery document for the given issuer.
// Results are cached per issuer except during the stateless SSOTestFlow,
// where nothing derived from an ephemeral test connector may be retained
// (matches upstream v11 getOIDCConnectorAndClient's no-cache test flow).
func (s *oidcLoginService) oidcDiscovery(ctx context.Context, issuer string, testFlow bool) (*zoidc.DiscoveryConfiguration, error) {
	if testFlow {
		return s.fetchDiscovery(ctx, issuer)
	}
	disc, err := utils.FnCacheGet(ctx, s.discoveryCache, issuer, func(ctx context.Context) (*zoidc.DiscoveryConfiguration, error) {
		return s.fetchDiscovery(ctx, issuer)
	})
	return disc, trace.Wrap(err)
}

// fetchDiscovery queries the issuer's well-known configuration directly.
func (s *oidcLoginService) fetchDiscovery(ctx context.Context, issuer string) (*zoidc.DiscoveryConfiguration, error) {
	httpClient, err := s.newHTTPClient()
	if err != nil {
		return nil, trace.Wrap(err)
	}
	ctx, cancel := context.WithTimeout(ctx, defaults.HTTPRequestTimeout)
	defer cancel()
	cfg, err := client.Discover(ctx, issuer, httpClient)
	if err != nil {
		return nil, trace.ConnectionProblem(err, "failed to query OIDC provider %q, ensure the issuer URL is valid and accessible", issuer)
	}
	return cfg, nil
}

// getOIDCConnector loads the connector for the request. When
// req.SSOTestFlow is set the connector is constructed from the embedded
// ConnectorSpec without any caching, matching the stateless `tctl sso test`
// flow. (Ported from upstream v11 getOIDCConnectorAndClient, Apache-2.0.)
func (s *oidcLoginService) getOIDCConnector(ctx context.Context, request types.OIDCAuthRequest) (types.OIDCConnector, error) {
	if request.SSOTestFlow {
		if request.ConnectorSpec == nil {
			return nil, trace.BadParameter("ConnectorSpec cannot be nil when SSOTestFlow is true")
		}
		if request.ConnectorID == "" {
			return nil, trace.BadParameter("ConnectorID cannot be empty")
		}
		// Stateless test flow: build the connector directly and never cache
		// anything derived from it.
		return types.NewOIDCConnector(request.ConnectorID, *request.ConnectorSpec)
	}
	return s.a.GetOIDCConnector(ctx, request.ConnectorID, true /*withSecrets*/)
}

// createOIDCAuthRequest is the shared implementation of
// CreateOIDCAuthRequest and CreateOIDCAuthRequestForMFA.
func (s *oidcLoginService) createOIDCAuthRequest(ctx context.Context, req types.OIDCAuthRequest, mfaFlow bool) (*types.OIDCAuthRequest, error) {
	logger := s.a.logger.With(teleport.ComponentKey, "oidc")

	connector, err := s.getOIDCConnector(ctx, req)
	if err != nil {
		return nil, trace.Wrap(err)
	}
	if mfaFlow {
		connector, err = oidcConnectorWithMFASettings(connector)
		if err != nil {
			return nil, trace.Wrap(err)
		}
	}

	// Requests for a web session originate from the proxy, so they are
	// trusted and handled in such a way that minimizes misuse in the
	// callback endpoint; requests for a client session (as used by
	// tsh login), test flows and MFA flows need their redirect checked
	// (mirrors CreateGithubAuthRequest).
	if !req.CreateWebSession {
		ceremonyType := sso.CeremonyTypeLogin
		switch {
		case mfaFlow:
			ceremonyType = sso.CeremonyTypeMFA
		case req.SSOTestFlow:
			ceremonyType = sso.CeremonyTypeTest
		}
		if err := sso.ValidateClientRedirect(req.ClientRedirectURL, ceremonyType, connector.GetClientRedirectSettings()); err != nil {
			return nil, trace.Wrap(err, InvalidClientRedirectErrorMessage)
		}
	}

	redirectURL, err := services.GetRedirectURL(connector, req.ProxyAddress)
	if err != nil {
		return nil, trace.Wrap(err)
	}
	disc, err := s.oidcDiscovery(ctx, connector.GetIssuerURL(), req.SSOTestFlow)
	if err != nil {
		return nil, trace.Wrap(err)
	}

	stateToken, err := utils.CryptoRandomHex(defaults.TokenLenBytes)
	if err != nil {
		return nil, trace.Wrap(err)
	}
	req.StateToken = stateToken

	if connector.IsPKCEEnabled() && req.PkceVerifier == "" {
		// tsh sends its own verifier (lib/client/sso.go); the web flow does
		// not, so generate one and persist it with the auth request.
		req.PkceVerifier = oauth2.GenerateVerifier()
	}

	params, err := oidcAuthURLParams(connector, req, redirectURL)
	if err != nil {
		return nil, trace.Wrap(err)
	}

	authorizationEndpoint := disc.AuthorizationEndpoint
	if connector.GetRequestObjectMode() == constants.OIDCRequestObjectModeSigned {
		// RFC 9101 JWT-Secured Authorization Request: move the request
		// parameters into a JWS signed with the cluster OIDCIdPCA key
		// (published by the proxy at /.well-known/jwks-oidc). Per the RFC,
		// client_id and the openid scope remain in the URL.
		requestObject, err := s.buildSignedRequestObject(ctx, connector, disc, params)
		if err != nil {
			return nil, trace.Wrap(err, "building signed request object")
		}
		// RFC 9101 §3: client_id and scope MUST also appear in the URL; all
		// other request parameters travel inside the signed object.
		urlParams := url.Values{}
		urlParams.Set("client_id", connector.GetClientID())
		urlParams.Set("scope", params.Get("scope"))
		urlParams.Set("state", req.StateToken)
		urlParams.Set("request", requestObject)
		params = urlParams
	}

	u, err := url.Parse(authorizationEndpoint)
	if err != nil {
		return nil, trace.Wrap(err)
	}
	u.RawQuery = params.Encode()
	req.RedirectURL = u.String()

	logger.DebugContext(ctx, "Creating OIDC auth request",
		"connector", connector.GetName(),
		"redirect_url", req.RedirectURL,
		"mfa_flow", mfaFlow,
	)

	if err := s.a.Services.CreateOIDCAuthRequest(ctx, req, defaults.OIDCAuthRequestTTL); err != nil {
		return nil, trace.Wrap(err)
	}
	return &req, nil
}

// oidcAuthURLParams builds the authorization-request query parameters for
// the connector and request. (Parameter set ported from upstream v11
// CreateOIDCAuthRequest plus the current PKCE/MFA additions, Apache-2.0.)
func oidcAuthURLParams(connector types.OIDCConnector, req types.OIDCAuthRequest, redirectURL string) (url.Values, error) {
	params := url.Values{}
	params.Set("response_type", "code")
	params.Set("client_id", connector.GetClientID())
	params.Set("redirect_uri", redirectURL)
	// open id notifies provider that we are using OIDC scopes
	params.Set("scope", strings.Join(apiutils.Deduplicate(append([]string{"openid", "email"}, connector.GetScope()...)), " "))
	params.Set("state", req.StateToken)
	// online indicates that this login should only work online
	params.Set("access_type", teleport.OIDCAccessTypeOnline)

	if connector.IsPKCEEnabled() {
		if req.PkceVerifier == "" {
			return nil, trace.BadParameter("PKCE is enabled but no code verifier is available")
		}
		params.Set("code_challenge", oauth2.S256ChallengeFromVerifier(req.PkceVerifier))
		params.Set("code_challenge_method", "S256")
	}

	if prompt := connector.GetPrompt(); prompt != "" {
		params.Set("prompt", prompt)
	}
	// If the connector has an Authentication Context Class Reference (ACR)
	// value set, add it as a query value (and validate it on callback).
	if acrValue := connector.GetACR(); acrValue != "" {
		params.Set("acr_values", acrValue)
	}
	// Google rejects max_age in authorization requests; skip it there.
	if maxAge, ok := connector.GetMaxAge(); ok && !isGoogleIssuer(connector.GetIssuerURL()) {
		if maxAge < 0 {
			return nil, trace.BadParameter("max_age must be a positive duration")
		}
		params.Set("max_age", strconv.Itoa(int(maxAge.Seconds())))
	}
	if req.LoginHint != "" {
		params.Set("login_hint", req.LoginHint)
	}
	return params, nil
}

// oidcRequestSigner signs RFC 9101 JWT request objects for connectors with
// request_object_mode: signed (JWT-Secured Authorization Requests).
type oidcRequestSigner interface {
	// signRequestObject signs claims as a compact JWS using the cluster's
	// OIDC identity provider CA (OIDCIdPCA), whose JWKS is already served by
	// the proxy at /.well-known/jwks-oidc; no new routes are required.
	signRequestObject(ctx context.Context, claims map[string]any) (string, error)
}

// serverRequestSigner implements [oidcRequestSigner] with the auth server's
// keystore, signing with the cluster OIDCIdPCA key like lib/auth generateAppToken
// and lib/integrations/awsoidc do for their token flows.
type serverRequestSigner struct {
	a *Server
}

func (s *serverRequestSigner) signRequestObject(ctx context.Context, claims map[string]any) (string, error) {
	clusterName, err := s.a.GetDomainName()
	if err != nil {
		return "", trace.Wrap(err)
	}
	ca, err := s.a.GetCertAuthority(ctx, types.CertAuthID{
		Type:       types.OIDCIdPCA,
		DomainName: clusterName,
	}, true /*loadKeys*/)
	if err != nil {
		return "", trace.Wrap(err, "loading cluster OIDCIdPCA authority")
	}
	signer, err := s.a.GetKeyStore().GetJWTSigner(ctx, ca)
	if err != nil {
		return "", trace.Wrap(err, "getting OIDCIdPCA JWT signer")
	}
	// lib/jwt's typed Sign helpers embed Teleport-specific claims; a request
	// object needs the raw RFC 9101 claim set, so sign through go-jose with
	// the key material and header conventions lib/jwt uses.
	signingKey, err := jwt.SigningKeyFromPrivateKey(signer)
	if err != nil {
		return "", trace.Wrap(err)
	}
	kid, err := jwt.KeyID(signer.Public())
	if err != nil {
		return "", trace.Wrap(err)
	}
	joseSigner, err := jose.NewSigner(signingKey, (&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", kid))
	if err != nil {
		return "", trace.Wrap(err)
	}
	token, err := josejwt.Signed(joseSigner).Claims(claims).CompactSerialize()
	return token, trace.Wrap(err)
}

// buildSignedRequestObject returns a signed (unencrypted) JWT request object
// per RFC 9101 for connectors in request_object_mode: signed.
func (s *oidcLoginService) buildSignedRequestObject(ctx context.Context, connector types.OIDCConnector, disc *zoidc.DiscoveryConfiguration, params url.Values) (string, error) {
	now := s.a.GetClock().Now().UTC()
	object := map[string]any{
		// RFC 9101 §3: iss is the client id, aud is the authorization
		// server; exp/iat bound the validity of the signed request.
		"iss": connector.GetClientID(),
		"aud": disc.AuthorizationEndpoint,
		"iat": now.Unix(),
		"exp": now.Add(defaults.OIDCAuthRequestTTL).Unix(),
	}
	for k, vs := range params {
		if len(vs) == 0 || k == "client_id" || k == "scope" {
			continue
		}
		object[k] = vs[0]
	}

	signer := oidcRequestSigner(&serverRequestSigner{a: s.a})
	return signer.signRequestObject(ctx, object)
}

// CreateOIDCAuthRequest creates a new request for the OIDC login flow.
func (s *oidcLoginService) CreateOIDCAuthRequest(ctx context.Context, req types.OIDCAuthRequest) (*types.OIDCAuthRequest, error) {
	return s.createOIDCAuthRequest(ctx, req, false /*mfaFlow*/)
}

// CreateOIDCAuthRequestForMFA creates a new OIDC auth request for use as an
// SSO MFA challenge. It uses the connector's mfa settings (own client id and
// secret, request object mode, max_age) when configured.
func (s *oidcLoginService) CreateOIDCAuthRequestForMFA(ctx context.Context, req types.OIDCAuthRequest) (*types.OIDCAuthRequest, error) {
	return s.createOIDCAuthRequest(ctx, req, true /*mfaFlow*/)
}

// oidcConnectorWithMFASettings returns a deep copy of connector with its MFA
// settings applied (connector.WithMFASettings mutates in place).
func oidcConnectorWithMFASettings(connector types.OIDCConnector) (types.OIDCConnector, error) {
	if !connector.IsMFAEnabled() {
		return nil, trace.BadParameter("OIDC connector %q does not have MFA enabled", connector.GetName())
	}
	orig, ok := connector.(*types.OIDCConnectorV3)
	if !ok {
		return nil, trace.BadParameter("unexpected OIDC connector implementation %T", connector)
	}
	clone, ok := proto.Clone(orig).(*types.OIDCConnectorV3)
	if !ok {
		return nil, trace.BadParameter("failed to clone OIDC connector %q", connector.GetName())
	}
	if err := clone.WithMFASettings(); err != nil {
		return nil, trace.Wrap(err)
	}
	return clone, nil
}

// ValidateOIDCAuthCallback is called by the proxy to check OIDC query
// parameters returned by the OIDC provider; on success the auth server
// responds with an OIDCAuthResponse. It wraps the actual validation with SSO
// diagnostics and UserLogin audit events (mirrors ValidateGithubAuthCallback
// and upstream v11 ValidateOIDCAuthCallback, Apache-2.0).
func (s *oidcLoginService) ValidateOIDCAuthCallback(ctx context.Context, q url.Values) (*authclient.OIDCAuthResponse, error) {
	logger := s.a.logger.With(teleport.ComponentKey, "oidc")
	event := &apievents.UserLogin{
		Metadata: apievents.Metadata{
			Type: events.UserLoginEvent,
		},
		Method:             events.LoginMethodOIDC,
		ConnectionMetadata: authz.ConnectionMetadata(ctx),
	}

	diagCtx := NewSSODiagContext(types.KindOIDC, s.a)

	auth, err := s.validateOIDCAuthCallback(ctx, diagCtx, q)
	diagCtx.Info.Error = trace.UserMessage(err)
	event.AppliedLoginRules = diagCtx.Info.AppliedLoginRules

	diagCtx.WriteToBackend(ctx)

	if claims := diagCtx.Info.OIDCClaims; claims != nil {
		attributes, err := apievents.EncodeMap(claims)
		if err != nil {
			event.Status.UserMessage = fmt.Sprintf("Failed to encode identity attributes: %v", err.Error())
			logger.DebugContext(ctx, "Failed to encode identity attributes", "error", err)
		} else {
			event.IdentityAttributes = attributes
		}
	}

	if err != nil {
		event.Code = events.UserSSOLoginFailureCode
		if diagCtx.Info.TestFlow {
			event.Code = events.UserSSOTestFlowLoginFailureCode
		}
		event.Status.Success = false
		event.Status.Error = trace.Unwrap(err).Error()
		event.Status.UserMessage = err.Error()

		if err := s.a.emitter.EmitAuditEvent(ctx, event); err != nil {
			logger.WarnContext(ctx, "Failed to emit OIDC login failed event", "error", err)
		}
		return nil, trace.Wrap(err)
	}
	event.Code = events.UserSSOLoginCode
	if diagCtx.Info.TestFlow {
		event.Code = events.UserSSOTestFlowLoginCode
	}
	event.Status.Success = true
	event.User = auth.Username

	if err := s.a.emitter.EmitAuditEvent(ctx, event); err != nil {
		logger.WarnContext(ctx, "Failed to emit OIDC login event", "error", err)
	}

	return auth, nil
}

func (s *oidcLoginService) validateOIDCAuthCallback(ctx context.Context, diagCtx *SSODiagContext, q url.Values) (*authclient.OIDCAuthResponse, error) {
	logger := s.a.logger.With(teleport.ComponentKey, "oidc")

	if errParam := q.Get("error"); errParam != "" {
		// Try to find the request so the error gets logged against it.
		state := q.Get("state")
		if state != "" {
			diagCtx.RequestID = state
			req, err := s.a.Services.GetOIDCAuthRequest(ctx, state)
			if err == nil {
				diagCtx.Info.TestFlow = req.SSOTestFlow
			}
		}

		// optional parameter: error_description
		errDesc := q.Get("error_description")
		oauthErr := trace.OAuth2("invalid_request", errParam, q)
		return nil, trace.WithUserMessage(oauthErr, "OIDC provider returned error: %v [%v]", errDesc, errParam)
	}

	code := q.Get("code")
	if code == "" {
		oauthErr := trace.OAuth2("invalid_request", "code query param must be set", q)
		return nil, trace.WithUserMessage(oauthErr, "Invalid parameters received from OIDC provider.")
	}

	stateToken := q.Get("state")
	if stateToken == "" {
		oauthErr := trace.OAuth2("invalid_request", "missing state query param", q)
		return nil, trace.WithUserMessage(oauthErr, "Invalid parameters received from OIDC provider.")
	}
	diagCtx.RequestID = stateToken

	req, err := s.a.Services.GetOIDCAuthRequest(ctx, stateToken)
	if err != nil {
		return nil, trace.Wrap(err, "Failed to get OIDC Auth Request.")
	}
	diagCtx.Info.TestFlow = req.SSOTestFlow

	connector, err := s.getOIDCAuthCallbackConnector(ctx, req, stateToken)
	if err != nil {
		return nil, trace.Wrap(err)
	}

	diagCtx.Info.OIDCClaimsToRoles = connector.GetClaimsToRoles()
	logger.DebugContext(ctx, "Connector found",
		"connector", connector.GetName(),
		"claims_to_roles", connector.GetClaimsToRoles(),
	)

	// Exchange the authorization code and extract claims from the ID token
	// and the UserInfo endpoint, merging them.
	claims, err := s.getClaims(ctx, connector, req, code, diagCtx)
	if err != nil {
		return nil, trace.Wrap(err, "Failed to extract OIDC claims. This may indicate need to set 'provider' flag in connector definition. See: https://goteleport.com/docs/connect/guides/oidc/#provider-specific-workarounds")
	}
	diagCtx.Info.OIDCClaims = types.OIDCClaims(claims)
	logger.DebugContext(ctx, "Retrieved OIDC claims", "claims", claims)

	if !connector.GetAllowUnverifiedEmail() {
		if err := checkEmailVerifiedClaim(claims); err != nil {
			return nil, trace.Wrap(err, "OIDC provider did not verify email.")
		}
	}

	// If we are sending acr values, make sure we also validate them.
	if acrValue := connector.GetACR(); acrValue != "" {
		if err := validateACRValues(acrValue, connector.GetProvider(), claims); err != nil {
			return nil, trace.Wrap(err, "OIDC ACR validation failure.")
		}
		logger.DebugContext(ctx, "OIDC ACR values successfully validated", "acr", acrValue)
	}

	ident, err := oidcIdentityFromClaims(claims)
	if err != nil {
		return nil, trace.OAuth2("unsupported_response_type", "unable to convert claims to identity", q)
	}
	diagCtx.Info.OIDCIdentity = ident
	logger.DebugContext(ctx, "Extracted OIDC identity", "email", ident.Email, "expires_at", ident.ExpiresAt)

	if len(connector.GetClaimsToRoles()) == 0 {
		oidcErr := trace.BadParameter("no claims to roles mapping, check connector documentation")
		return nil, trace.WithUserMessage(oidcErr, "Claims-to-roles mapping is empty, SSO user will never have any roles.")
	}

	// Calculate (figure out name, roles, traits, session TTL) of user.
	params, err := s.calculateOIDCUser(ctx, diagCtx, connector, claims, req)
	if err != nil {
		return nil, trace.Wrap(err, "Failed to calculate user attributes.")
	}

	diagCtx.Info.CreateUserParams = &types.CreateUserParams{
		ConnectorName: params.ConnectorName,
		Username:      params.Username,
		KubeGroups:    params.KubeGroups,
		KubeUsers:     params.KubeUsers,
		Roles:         params.Roles,
		Traits:        params.Traits,
		SessionTTL:    types.Duration(params.SessionTTL),
	}

	user, err := s.createOIDCUser(ctx, params, req.SSOTestFlow)
	if err != nil {
		return nil, trace.Wrap(err, "Failed to create user from provided parameters.")
	}

	// Auth was successful, return session, certificate, etc. to caller.
	auth := &authclient.OIDCAuthResponse{
		Req: OIDCAuthRequestFromProto(req),
		Identity: types.ExternalIdentity{
			ConnectorID: params.ConnectorName,
			Username:    params.Username,
		},
		Username: user.GetName(),
	}

	// In test flow skip signing and creating web sessions.
	if req.SSOTestFlow {
		diagCtx.Info.Success = true
		return auth, nil
	}

	// SSO MFA branch: the request was created by BeginSSOMFAChallenge (its
	// state token is the MFA session ID). Finish the MFA session with a
	// token instead of issuing sessions/certificates; the caller completes
	// the original credential request by presenting the token, which is
	// checked by VerifySSOMFASession.
	mfaSess, err := s.a.GetMFASessionData(ctx, stateToken)
	if err != nil {
		if !trace.IsNotFound(err) {
			return nil, trace.Wrap(err, "Failed to look up SSO MFA session.")
		}
	} else {
		if mfaSess.ConnectorType != constants.OIDC {
			return nil, trace.AccessDenied("OIDC auth request %q is linked to a non-OIDC MFA session", stateToken)
		}
		if mfaSess.ConnectorID != "" && mfaSess.ConnectorID != params.ConnectorName {
			return nil, trace.AccessDenied("OIDC connector %q does not match the connector the MFA challenge was started with", params.ConnectorName)
		}
		if mfaSess.Username != params.Username {
			return nil, trace.AccessDenied("authenticated OIDC identity %q does not match the user %q that started the MFA challenge", params.Username, mfaSess.Username)
		}
		token, err := s.a.UpsertMFASessionWithToken(ctx, mfaSess)
		if err != nil {
			return nil, trace.Wrap(err, "Failed to finish SSO MFA session.")
		}
		auth.MFAToken = token
		return auth, nil
	}

	if err := s.a.CallLoginHooks(ctx, user); err != nil {
		return nil, trace.Wrap(err)
	}

	userState, err := s.a.GetUserOrLoginState(ctx, user.GetName())
	if err != nil {
		return nil, trace.Wrap(err)
	}
	if len(userState.GetRoles()) == 0 {
		return nil, trace.Wrap(ErrOIDCNoRoles)
	}

	return s.makeOIDCAuthResponse(ctx, req, userState, params)
}

// getOIDCAuthCallbackConnector loads the connector for a callback, applying
// the connector's MFA settings when the auth request is bound to an SSO MFA
// session (BeginSSOMFAChallenge uses the state token as the MFA sessionID, so
// the existence of that session is the recognition signal at callback time).
// The returned session (when non-nil) is the unverified MFA session to be
// finished after successful authentication.
func (s *oidcLoginService) getOIDCAuthCallbackConnector(ctx context.Context, req *types.OIDCAuthRequest, stateToken string) (types.OIDCConnector, error) {
	connector, err := s.getOIDCConnector(ctx, *req)
	if err != nil {
		return nil, trace.Wrap(err, "Failed to get OIDC connector.")
	}

	mfaSess, err := s.a.GetMFASessionData(ctx, stateToken)
	if err != nil {
		if !trace.IsNotFound(err) {
			return nil, trace.Wrap(err, "Failed to look up SSO MFA session.")
		}
		return connector, nil
	}
	if mfaSess.ConnectorType != constants.OIDC {
		return nil, trace.AccessDenied("OIDC auth request %q is linked to a non-OIDC MFA session", stateToken)
	}
	connector, err = oidcConnectorWithMFASettings(connector)
	if err != nil {
		return nil, trace.Wrap(err, "Failed to apply OIDC connector MFA settings.")
	}
	return connector, nil
}

// makeOIDCAuthResponse issues the credentials requested by the auth request,
// mirroring makeGithubAuthResponse.
func (s *oidcLoginService) makeOIDCAuthResponse(ctx context.Context, req *types.OIDCAuthRequest, userState services.UserState, params *CreateUserParams) (*authclient.OIDCAuthResponse, error) {
	auth := &authclient.OIDCAuthResponse{
		Req: OIDCAuthRequestFromProto(req),
		Identity: types.ExternalIdentity{
			ConnectorID: params.ConnectorName,
			Username:    params.Username,
		},
		Username: userState.GetName(),
	}

	// If the request is coming from a browser, create a web session.
	if req.CreateWebSession {
		session, err := s.a.CreateWebSessionFromReq(ctx, NewWebSessionRequest{
			User:                 userState.GetName(),
			Roles:                userState.GetRoles(),
			Traits:               userState.GetTraits(),
			SessionTTL:           params.SessionTTL,
			LoginTime:            s.a.clock.Now().UTC(),
			LoginIP:              req.ClientLoginIP,
			LoginUserAgent:       req.ClientUserAgent,
			AttestWebSession:     true,
			CreateDeviceWebToken: true,
			Scope:                req.Scope,
		})
		if err != nil {
			return nil, trace.Wrap(err, "Failed to create web session.")
		}
		auth.Session = session
	}

	// If a public key was provided, sign it and return a certificate.
	if len(req.SshPublicKey) != 0 || len(req.TlsPublicKey) != 0 {
		sshCert, tlsCert, err := s.a.CreateSessionCerts(ctx, &SessionCertsRequest{
			UserState:               userState,
			SessionTTL:              params.SessionTTL,
			SSHPubKey:               req.SshPublicKey,
			TLSPubKey:               req.TlsPublicKey,
			SSHAttestationStatement: hardwarekey.AttestationStatementFromProto(req.SshAttestationStatement),
			TLSAttestationStatement: hardwarekey.AttestationStatementFromProto(req.TlsAttestationStatement),
			Compatibility:           req.Compatibility,
			RouteToCluster:          req.RouteToCluster,
			KubernetesCluster:       req.KubernetesCluster,
			LoginIP:                 req.ClientLoginIP,
			Scope:                   req.Scope,
		})
		if err != nil {
			return nil, trace.Wrap(err, "Failed to create session certificate.")
		}

		clusterName, err := s.a.GetClusterName(ctx)
		if err != nil {
			return nil, trace.Wrap(err, "Failed to obtain cluster name.")
		}

		auth.Cert = sshCert
		auth.TLSCert = tlsCert

		// Return the host CA for this cluster only.
		authority, err := s.a.GetCertAuthority(ctx, types.CertAuthID{
			Type:       types.HostCA,
			DomainName: clusterName.GetClusterName(),
		}, false)
		if err != nil {
			return nil, trace.Wrap(err, "Failed to obtain cluster's host CA.")
		}
		auth.HostSigners = append(auth.HostSigners, authority)
	}

	if o, err := s.a.ClientOptionsForLogin(userState); err == nil {
		auth.ClientOptions = o
	} else {
		s.a.logger.WarnContext(ctx, "Failed to calculate client options for OIDC login", "username", userState.GetName(), "error", err)
	}

	return auth, nil
}

// OIDCAuthRequestFromProto converts the types.OIDCAuthRequest to the
// json-marshalable authclient.OIDCAuthRequest (mirrors
// GithubAuthRequestFromProto; the v11 equivalent was OIDCAuthRequestFromProto).
func OIDCAuthRequestFromProto(req *types.OIDCAuthRequest) authclient.OIDCAuthRequest {
	return authclient.OIDCAuthRequest{
		ConnectorID:       req.ConnectorID,
		SSHPubKey:         req.SshPublicKey,
		TLSPubKey:         req.TlsPublicKey,
		CSRFToken:         req.CSRFToken,
		CreateWebSession:  req.CreateWebSession,
		ClientRedirectURL: req.ClientRedirectURL,
	}
}

func (s *oidcLoginService) calculateOIDCUser(ctx context.Context, diagCtx *SSODiagContext, connector types.OIDCConnector, claims map[string]any, request *types.OIDCAuthRequest) (*CreateUserParams, error) {
	logger := s.a.logger.With(teleport.ComponentKey, "oidc")

	username, err := usernameFromClaims(connector, claims)
	if err != nil {
		return nil, err
	}

	p := CreateUserParams{
		ConnectorName: connector.GetName(),
		Username:      username,
	}

	p.Traits = claimsToTraits(claims)
	// Like the GitHub engine's traits, SSO users always get the logins trait
	// set to their Teleport username; roles reference it via
	// {{internal.logins}} / external.traits.
	p.Traits[constants.TraitLogins] = []string{username}

	evaluationOutput, err := s.a.GetLoginRuleEvaluator().Evaluate(ctx, &loginrule.EvaluationInput{
		Traits: p.Traits,
	})
	if err != nil {
		return nil, trace.Wrap(err)
	}
	p.Traits = evaluationOutput.Traits
	diagCtx.Info.AppliedLoginRules = evaluationOutput.AppliedRules

	diagCtx.Info.OIDCTraitsFromClaims = p.Traits
	diagCtx.Info.OIDCConnectorTraitMapping = connector.GetTraitMappings()

	var warnings []string
	warnings, p.Roles = services.TraitsToRoles(connector.GetTraitMappings(), p.Traits)
	if len(p.Roles) == 0 {
		if len(warnings) != 0 {
			logger.WarnContext(ctx, "No roles mapped from claims", "connector", connector.GetName(), "warnings", warnings)
			diagCtx.Info.OIDCClaimsToRolesWarnings = &types.SSOWarnings{
				Message:  "No roles mapped for the user",
				Warnings: warnings,
			}
		} else {
			logger.WarnContext(ctx, "No roles mapped from claims", "connector", connector.GetName())
			diagCtx.Info.OIDCClaimsToRolesWarnings = &types.SSOWarnings{
				Message: "No roles mapped for the user. The mappings may contain typos.",
			}
		}
		return nil, trace.Wrap(ErrOIDCNoRoles)
	}

	// Pick smaller for role: session TTL from role or requested TTL.
	roles, err := services.FetchRolesWithContext(p.Roles, s.a, services.RoleTemplateContext{
		Username: p.Username,
		Traits:   p.Traits,
	})
	if err != nil {
		return nil, trace.Wrap(err)
	}
	roleTTL := roles.AdjustSessionTTL(apidefaults.MaxCertDuration)
	p.SessionTTL = utils.MinTTL(roleTTL, request.CertTTL)

	return &p, nil
}

// createOIDCUser creates or updates the Teleport user backing an OIDC
// identity, mirroring createGithubUser with the local-user collision
// semantics of upstream v11 createOIDCUser (Apache-2.0).
func (s *oidcLoginService) createOIDCUser(ctx context.Context, p *CreateUserParams, dryRun bool) (types.User, error) {
	s.a.logger.DebugContext(ctx, "Generating dynamic OIDC identity",
		"connector_name", p.ConnectorName,
		"user_name", p.Username,
		"role", p.Roles,
		"dry_run", dryRun,
	)

	expires := s.a.GetClock().Now().UTC().Add(p.SessionTTL)

	user := &types.UserV2{
		Kind:    types.KindUser,
		Version: types.V2,
		Metadata: types.Metadata{
			Name:      p.Username,
			Namespace: apidefaults.Namespace,
			Expires:   &expires,
		},
		Spec: types.UserSpecV2{
			Roles:  p.Roles,
			Traits: p.Traits,
			OIDCIdentities: []types.ExternalIdentity{{
				ConnectorID: p.ConnectorName,
				Username:    p.Username,
			}},
			CreatedBy: types.CreatedBy{
				User: types.UserRef{Name: teleport.UserSystem},
				Time: s.a.GetClock().Now().UTC(),
				Connector: &types.ConnectorRef{
					Type:     constants.OIDC,
					ID:       p.ConnectorName,
					Identity: p.Username,
				},
			},
		},
	}

	if dryRun {
		return user, nil
	}

	existingUser, err := s.a.Services.GetUser(ctx, p.Username, false)
	if err != nil && !trace.IsNotFound(err) {
		return nil, trace.Wrap(err)
	}

	if existingUser != nil {
		connectorRef := existingUser.GetCreatedBy().Connector

		// If the existing user is a local user, fail and advise how to fix
		// the problem (v11 wording kept for compatibility).
		if connectorRef == nil {
			return nil, trace.AlreadyExists("local user with name %q already exists. Either change "+
				"email in OIDC identity or remove local user and try again.", existingUser.GetName())
		}

		s.a.logger.DebugContext(ctx, "Overwriting existing user created with connector",
			"user_name", existingUser.GetName(),
			"connector_type", connectorRef.Type,
			"connector_id", connectorRef.ID,
		)

		user.SetRevision(existingUser.GetRevision())
		if _, err := s.a.UpdateUser(ctx, user); err != nil {
			return nil, trace.Wrap(err)
		}
	} else {
		if _, err := s.a.CreateUser(ctx, user); err != nil {
			return nil, trace.Wrap(err)
		}
	}

	return user, nil
}

// tokenExchange exchanges the authorization code for tokens at the
// discovered token endpoint. (Client auth method workaround ported from
// upstream v11 getOAuthClient, Apache-2.0.)
func (s *oidcLoginService) tokenExchange(ctx context.Context, connector types.OIDCConnector, req *types.OIDCAuthRequest, disc *zoidc.DiscoveryConfiguration, redirectURL, code string) (*oauth2.Token, error) {
	cfg := oauth2.Config{
		ClientID:     connector.GetClientID(),
		ClientSecret: connector.GetClientSecret(),
		RedirectURL:  redirectURL,
		Scopes:       apiutils.Deduplicate(append([]string{"openid", "email"}, connector.GetScope()...)),
		Endpoint: oauth2.Endpoint{
			AuthURL:  disc.AuthorizationEndpoint,
			TokenURL: disc.TokenEndpoint,
		},
	}
	// Ping and Okta throw an error when the default client_secret_basic
	// method is used. See: https://github.com/gravitational/teleport/issues/8374
	switch connector.GetProvider() {
	case teleport.Ping, teleport.Okta:
		cfg.Endpoint.AuthStyle = oauth2.AuthStyleInParams
	}

	opts := []oauth2.AuthCodeOption{oauth2.AccessTypeOnline}
	if req.PkceVerifier != "" {
		opts = append(opts, oauth2.VerifierOption(req.PkceVerifier))
	}

	httpClient, err := s.newHTTPClient()
	if err != nil {
		return nil, trace.Wrap(err)
	}
	ctx = context.WithValue(ctx, oauth2.HTTPClient, httpClient)

	token, err := cfg.Exchange(ctx, code, opts...)
	if err != nil {
		if strings.Contains(err.Error(), "invalid client") || strings.Contains(err.Error(), "invalid_client") {
			return nil, trace.Wrap(err, "the client_id and/or client_secret may be incorrect")
		}
		return nil, trace.Wrap(err)
	}
	return token, nil
}

// getClaims exchanges the code, verifies the ID token, fetches UserInfo
// claims and merges them; the result is the full merged claims map. Modeled
// on upstream v11 getClaims/claimsFromIDToken/claimsFromUserInfo
// (Apache-2.0), with strict signature/iss/aud/exp/nbf/at_hash validation via
// the cached lib/oidc (zitadel-based) validator.
//
// Note on nonce: the stored types.OIDCAuthRequest proto has no nonce field
// (see api/proto/teleport/legacy/types/types.proto OIDCAuthRequest), and we
// deliberately do not invent nonce storage in this engine. The callback is
// instead bound to the auth request through the unguessable single-use state
// token, PKCE (code_challenge/code_verifier when enabled) and at_hash binding
// of the access token to the ID token (verified whenever both are present).
// Do not weaken any of those three.
func (s *oidcLoginService) getClaims(ctx context.Context, connector types.OIDCConnector, req *types.OIDCAuthRequest, code string, diagCtx *SSODiagContext) (map[string]any, error) {
	logger := s.a.logger.With(teleport.ComponentKey, "oidc")

	redirectURL, err := services.GetRedirectURL(connector, req.ProxyAddress)
	if err != nil {
		return nil, trace.Wrap(err)
	}
	disc, err := s.oidcDiscovery(ctx, connector.GetIssuerURL(), req.SSOTestFlow)
	if err != nil {
		return nil, trace.Wrap(err)
	}

	token, err := s.tokenExchange(ctx, connector, req, disc, redirectURL, code)
	if err != nil {
		return nil, trace.Wrap(err, "OIDC token exchange failed")
	}

	idToken, ok := token.Extra("id_token").(string)
	if !ok || idToken == "" {
		return nil, trace.BadParameter("OIDC provider did not return an id_token")
	}

	idTokenClaims, err := s.verifyIDToken(ctx, connector, disc, idToken, token.AccessToken)
	if err != nil {
		logger.DebugContext(ctx, "Unable to verify OIDC ID token", "error", err)
		return nil, trace.Wrap(err, "unable to fetch OIDC ID token claims")
	}

	// Full claim map from the now-verified payload, including any claims the
	// typed verifier does not model.
	claims, err := parseClaimsJWT(idToken)
	if err != nil {
		return nil, trace.Wrap(err, "unable to parse OIDC ID token claims")
	}
	logger.DebugContext(ctx, "Verified OIDC ID token", "sub", idTokenClaims.Subject)

	userInfoClaims, err := s.claimsFromUserInfo(ctx, disc, connector.GetIssuerURL(), token.AccessToken)
	if err != nil {
		if trace.IsNotFound(err) {
			logger.DebugContext(ctx, "OIDC provider doesn't offer a usable UserInfo endpoint, returning ID token claims only", "reason", err)
		} else if trace.IsAccessDenied(err) {
			// This captures 400, 401, 403, and 405 responses.
			logger.DebugContext(ctx, "UserInfo endpoint returned an error, returning ID token claims only", "error", err)
		} else {
			logger.DebugContext(ctx, "Unable to fetch UserInfo claims", "error", err)
			return nil, trace.Wrap(err, "unable to fetch UserInfo claims")
		}
	} else {
		// Make sure that the subject in the UserInfo claims matches the
		// subject in the ID token, otherwise there is the possibility of a
		// token substitution attack. See section 16.11 of the OIDC spec.
		idsub, _ := claims["sub"].(string)
		uisub, hasUISub := userInfoClaims["sub"].(string)
		if idsub == "" || !hasUISub || uisub == "" {
			return nil, trace.BadParameter("unable to extract OIDC sub claim from ID token and UserInfo")
		}
		if idsub != uisub {
			logger.DebugContext(ctx, "OIDC claim subjects don't match", "id_sub", idsub, "userinfo_sub", uisub)
			return nil, trace.BadParameter("OIDC claim subjects in UserInfo does not match")
		}
		// UserInfo claims merge in without overwriting ID token claims.
		claims = mergeClaims(claims, userInfoClaims)
	}

	// Entra hook seam: optional claim enrichment (e.g. resolving Entra ID
	// group memberships via Microsoft Graph). No-op when nothing is
	// registered.
	enrichers := s.enrichersOverride
	if enrichers == nil {
		enrichers = oidcClaimsEnrichers
	}
	for _, enrich := range enrichers {
		claims, err = enrich(ctx, connector, claims, diagCtx)
		if err != nil {
			return nil, trace.Wrap(err)
		}
		if claims == nil {
			return nil, trace.BadParameter("OIDC claims enricher returned nil claims")
		}
	}

	return claims, nil
}

// verifyIDToken verifies signature, issuer (allowlist), audience, expiry,
// issued-at, not-before and at_hash binding of the access token.
//
// The JWKS/validator used here is cached per (issuer, client_id) and only
// ever contains public issuer-served data (discovery document + JWKS), so it
// is safe to share with the normal login flow even during SSOTestFlow; no
// connector secret is ever derived into it. The authorization-time discovery
// fetch is still uncached for test flows (see oidcDiscovery).
func (s *oidcLoginService) verifyIDToken(ctx context.Context, connector types.OIDCConnector, disc *zoidc.DiscoveryConfiguration, idToken, accessToken string) (*oidcVerifiedIDClaims, error) {
	// Pre-parse the unverified payload only to learn the token's issuer and
	// nonce. Nothing from this parse is a trust decision: the issuer must
	// still match the allowlist derived from the connector's configured
	// issuer, and the signature is verified afterwards.
	rawClaims, err := parseClaimsJWT(idToken)
	if err != nil {
		return nil, trace.Wrap(err, "malformed id_token")
	}
	tokenIssuer, _ := rawClaims["iss"].(string)
	if tokenIssuer == "" {
		return nil, trace.BadParameter("id_token missing iss claim")
	}
	if !slices.ContainsFunc(oidcIssuerAllowlist(connector.GetIssuerURL()), func(iss string) bool {
		return strings.TrimSuffix(iss, "/") == strings.TrimSuffix(tokenIssuer, "/")
	}) {
		return nil, trace.BadParameter("id_token issuer %q does not match any accepted issuer for connector issuer %q", tokenIssuer, connector.GetIssuerURL())
	}

	instance, err := s.validator.GetValidatorWithKey(ctx,
		liboidc.NewStandardValidatorKey(connector.GetIssuerURL(), connector.GetClientID()),
		func(c *http.Client) error {
			for _, mutator := range s.clientMutators {
				if err := mutator(c); err != nil {
					return trace.Wrap(err)
				}
			}
			return nil
		},
	)
	if err != nil {
		return nil, trace.Wrap(err, "failed to initialize OIDC token validator")
	}

	nonce, _ := rawClaims["nonce"].(string)
	opts := []rp.VerifierOption{
		// Validate the signature/claims against the allow-listed iss claim
		// from the token instead of the connector's configured issuer
		// string, so both documented Azure shapes (configured
		// login.microsoftonline.com/<tid>/v2.0 issuer and the legacy
		// https://sts.windows.net/<tid>/) verify. The allowlist check above
		// is the actual trust boundary.
		func(v *rp.IDTokenVerifier) { v.Issuer = tokenIssuer },
		// The stored auth request has no nonce field (see getClaims doc
		// comment); callback binding relies on state+PKCE+at_hash. Satisfy
		// the library's nonce plumbing trivially so tokens that do carry a
		// nonce are not rejected for lack of one on our side.
		rp.WithNonce(func(context.Context) string { return nonce }),
		rp.WithSupportedSigningAlgorithms(oidcSupportedSigningAlgorithms(disc)...),
	}

	claims, err := instance.ValidateToken(ctx, idToken, opts...)
	if err != nil {
		return nil, trace.Wrap(err, "id_token failed verification")
	}

	// zitadel checks exp/iat/aud/sub/azp; nbf is not checked by the library.
	if nb := claims.NotBefore.AsTime(); !nb.IsZero() && s.a.GetClock().Now().Before(nb) {
		return nil, trace.BadParameter("id_token not valid before %v", nb)
	}

	// Verify at_hash binds the access token to the ID token (OIDC Core
	// 3.1.3.7) whenever the provider issued both.
	if accessToken != "" && claims.GetAccessTokenHash() != "" {
		if err := rp.VerifyAccessToken(accessToken, claims.GetAccessTokenHash(), claims.GetSignatureAlgorithm()); err != nil {
			return nil, trace.Wrap(err, "access token hash (at_hash) mismatch")
		}
	}

	return claims, nil
}

// oidcDefaultSigningAlgorithms are the acceptable asymmetric algorithms for
// ID token verification (RFC 8725 B.2.1 subset matching zitadel defaults).
var oidcDefaultSigningAlgorithms = []string{"RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "PS256", "PS384", "PS512"}

// oidcSupportedSigningAlgorithms returns the algorithms acceptable for ID
// token verification: the discovery document's advertised set intersected
// with our acceptable set, falling back to the defaults.
func oidcSupportedSigningAlgorithms(disc *zoidc.DiscoveryConfiguration) []string {
	if disc == nil || len(disc.IDTokenSigningAlgValuesSupported) == 0 {
		return slices.Clone(oidcDefaultSigningAlgorithms)
	}
	var algs []string
	for _, alg := range disc.IDTokenSigningAlgValuesSupported {
		if slices.Contains(oidcDefaultSigningAlgorithms, alg) {
			algs = append(algs, alg)
		}
	}
	if len(algs) == 0 {
		return slices.Clone(oidcDefaultSigningAlgorithms)
	}
	return algs
}

// oidcIssuerAllowlist returns the set of iss values accepted for a connector
// configured with issuerURL. Microsoft identity platforms emit two
// interchangeable issuer shapes for the same tenant:
// https://login.microsoftonline.com/<tid>/v2.0 (configured) and the legacy
// https://sts.windows.net/<tid>/; both are accepted in either direction.
func oidcIssuerAllowlist(issuerURL string) []string {
	issuers := []string{issuerURL}
	u, err := url.Parse(issuerURL)
	if err != nil || u.Host == "" {
		return issuers
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	tenantID := ""
	if len(parts) >= 1 && parts[0] != "" && parts[0] != "adfs" {
		tenantID = parts[0]
	}
	switch strings.ToLower(u.Host) {
	case "sts.windows.net":
		if tenantID != "" {
			issuers = append(issuers, "https://login.microsoftonline.com/"+tenantID+"/v2.0")
		}
	case "login.microsoftonline.com", "login.windows.net",
		"login.microsoftonline.us", "login.chinacloudapi.cn",
		"login.partner.microsoftonline.cn":
		if tenantID != "" {
			issuers = append(issuers, "https://sts.windows.net/"+tenantID+"/")
		}
	}
	return issuers
}

// parseClaimsJWT decodes the payload of a compact JWS into a generic claims
// map. Never use the result for trust decisions before signature verification.
func parseClaimsJWT(idToken string) (map[string]any, error) {
	parts := strings.Split(idToken, ".")
	if len(parts) != 3 {
		return nil, trace.BadParameter("id_token contains an invalid number of segments")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, trace.BadParameter("malformed id_token payload")
	}
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil, trace.Wrap(err, "malformed id_token claims")
	}
	return claims, nil
}

// claimsFromUserInfo finds the UserInfo endpoint from the discovery document
// and extracts claims from it. (Ported from upstream v11 claimsFromUserInfo,
// Apache-2.0.)
//
// Note: We don't request signed JWT responses for UserInfo, instead we force
// the issuer and the endpoint to be HTTPS and leave integrity and
// confidentiality to TLS. Authenticity is taken care of during the token
// exchange. Conditions that well-configured providers commonly exhibit (no
// endpoint, non-HTTPS, provider refuses UserInfo) are reported as
// trace.NotFound / trace.AccessDenied so the caller can gracefully fall back
// to ID token claims.
func (s *oidcLoginService) claimsFromUserInfo(ctx context.Context, disc *zoidc.DiscoveryConfiguration, issuerURL string, accessToken string) (map[string]any, error) {
	if err := isHTTPS(issuerURL); err != nil {
		return nil, trace.NotFound("%s", err.Error())
	}
	if disc == nil || disc.UserinfoEndpoint == "" {
		return nil, trace.NotFound("UserInfo endpoint not found")
	}
	if err := isHTTPS(disc.UserinfoEndpoint); err != nil {
		return nil, trace.NotFound("%s", err.Error())
	}

	httpClient, err := s.newHTTPClient()
	if err != nil {
		return nil, trace.Wrap(err)
	}

	ctx, cancel := context.WithTimeout(ctx, defaults.HTTPRequestTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, disc.UserinfoEndpoint, nil)
	if err != nil {
		return nil, trace.Wrap(err)
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)

	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, trace.Wrap(err)
	}
	defer resp.Body.Close()

	code := resp.StatusCode
	if code < 200 || code > 299 {
		// These are expected userinfo failures.
		if code == http.StatusBadRequest || code == http.StatusUnauthorized ||
			code == http.StatusForbidden || code == http.StatusMethodNotAllowed {
			return nil, trace.AccessDenied("bad status code: %v", code)
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, teleport.MaxHTTPResponseSize))
		if err != nil {
			return nil, trace.Wrap(err)
		}
		return nil, trace.ReadError(code, body)
	}

	var claims map[string]any
	if err := json.NewDecoder(io.LimitReader(resp.Body, teleport.MaxHTTPResponseSize)).Decode(&claims); err != nil {
		return nil, trace.Wrap(err)
	}
	return claims, nil
}

// mergeClaims merges b into a without overwriting existing keys (ID token
// claims win) and returns a. (Ported from upstream v11 mergeClaims,
// Apache-2.0.)
func mergeClaims(a map[string]any, b map[string]any) map[string]any {
	for k, v := range b {
		if _, ok := a[k]; !ok {
			a[k] = v
		}
	}
	return a
}

// oidcIdentityFromClaims builds the external identity from verified claims
// (upstream v11 oidc.IdentityFromClaims equivalent, Apache-2.0).
func oidcIdentityFromClaims(claims map[string]any) (*types.OIDCIdentity, error) {
	sub, ok := claims["sub"].(string)
	if !ok || sub == "" {
		return nil, trace.BadParameter("id_token missing sub claim")
	}
	ident := &types.OIDCIdentity{ID: sub}
	if email, ok := claims["email"].(string); ok {
		ident.Email = email
	}
	if exp, ok := jsonTime(claims["exp"]); ok {
		ident.ExpiresAt = exp
	}
	return ident, nil
}

// checkEmailVerifiedClaim enforces the email_verified claim semantics.
// (Ported from upstream v11 checkEmailVerifiedClaim, Apache-2.0: the claim
// may be a bool or the strings "true"/"false"; absent claims pass.)
func checkEmailVerifiedClaim(claims map[string]any) error {
	const claimName = "email_verified"
	unverifiedErr := trace.AccessDenied("email not verified by OIDC provider")

	if s, ok := claims[claimName].(string); ok {
		switch s {
		case "false":
			return unverifiedErr
		case "true":
			return nil
		default:
			return trace.BadParameter("unable to parse oidc claim: %q, must be either 'true' or 'false', got '%s'", claimName, s)
		}
	}

	data, ok := claims[claimName]
	if !ok {
		return nil
	}

	emailVerifiedBool, ok := data.(bool)
	if !ok {
		return trace.BadParameter("unable to parse oidc claim: %q, must be a string or bool", claimName)
	}
	if !emailVerifiedBool {
		return unverifiedErr
	}
	return nil
}

// validateACRValues validates that we get an appropriate response for acr
// values. By default we expect the same value we sent, but this function also
// handles Identity Provider specific forms of validation. (Ported from
// upstream v11 validateACRValues, Apache-2.0.)
func validateACRValues(acrValue string, identityProvider string, claims map[string]any) error {
	switch identityProvider {
	case teleport.NetIQ:
		tokenAcr, ok := claims["acr"]
		if !ok {
			return trace.BadParameter("acr not found in claims")
		}
		tokenAcrMap, ok := tokenAcr.(map[string]any)
		if !ok {
			return trace.BadParameter("acr unexpected type: %T", tokenAcr)
		}
		tokenAcrValues, ok := tokenAcrMap["values"]
		if !ok {
			return trace.BadParameter("acr.values not found in claims")
		}
		tokenAcrValuesSlice, ok := tokenAcrValues.([]any)
		if !ok {
			return trace.BadParameter("acr.values unexpected type: %T", tokenAcr)
		}

		acrValueMatched := false
		for _, v := range tokenAcrValuesSlice {
			vv, ok := v.(string)
			if !ok {
				continue
			}
			if acrValue == vv {
				acrValueMatched = true
				break
			}
		}
		if !acrValueMatched {
			return trace.BadParameter("acr claim does not match")
		}
	default:
		claimValue, exists := claims["acr"].(string)
		if !exists {
			return trace.BadParameter("acr claim does not exist")
		}
		if claimValue != acrValue {
			return trace.BadParameter("acr claim does not match")
		}
	}
	return nil
}

// usernameFromClaims gets the username of the OIDC user based on the claims
// received. The `username_claim` field in the OIDC config specifies which
// claim from the OIDC provider to use as the user's username. If it isn't
// specified, the email will be used as the username. If it is specified but
// names a claim that wasn't received, an error is returned. (Ported from
// upstream v11 usernameFromClaims, Apache-2.0.)
func usernameFromClaims(connector types.OIDCConnector, claims map[string]any) (string, error) {
	usernameClaim := connector.GetUsernameClaim()
	if usernameClaim == "" {
		email, _ := claims["email"].(string)
		if email == "" {
			return "", trace.BadParameter("The IdP did not return an email claim to use as the username. Please add a username_claim to connector %q.", connector.GetName())
		}
		return email, nil
	}

	username, ok := claims[usernameClaim].(string)
	if !ok || username == "" {
		return "", trace.BadParameter("The configured username_claim of %q was not received from the IdP. Please update the username_claim in connector %q.", usernameClaim, connector.GetName())
	}
	return username, nil
}

// claimsToTraits converts OIDC claims into Teleport traits. Claim names are
// kept verbatim as trait keys (connector trait mappings match on claim
// name). Strings become single-value traits and string arrays pass through;
// scalars (numbers, bools) are stringified; nested objects are skipped,
// except the conventional "roles"/"groups" claims whose non-string array
// elements are stringified rather than dropped. This mirrors the
// claims->traits conversion upstream used for OIDC
// (services.OIDCClaimsToTraits, which is Enterprise-only; behaviorally equal
// to the reference implementation in lib/services/user_test.go with the
// documented scalar/roles/groups extensions).
func claimsToTraits(claims map[string]any) map[string][]string {
	traits := make(map[string][]string)

	for claimName, v := range claims {
		switch claimValue := v.(type) {
		case string:
			traits[claimName] = []string{claimValue}
		case []string:
			traits[claimName] = slices.Clone(claimValue)
		case []any:
			keepAll := claimName == "roles" || claimName == "groups"
			var values []string
			for _, vv := range claimValue {
				switch s := vv.(type) {
				case string:
					values = append(values, s)
				default:
					if keepAll {
						values = append(values, scalarToString(vv))
					}
				}
			}
			if len(values) > 0 {
				traits[claimName] = values
			}
		case bool:
			traits[claimName] = []string{strconv.FormatBool(claimValue)}
		case float64:
			traits[claimName] = []string{scalarToString(claimValue)}
		case json.Number:
			traits[claimName] = []string{claimValue.String()}
		case int, int32, int64, uint, uint32, uint64:
			traits[claimName] = []string{fmt.Sprint(claimValue)}
		default:
			// Nested objects (map/slice of maps) and unknown types are skipped.
		}
	}

	return traits
}

// scalarToString renders a JSON scalar without exponent notation for
// integral floats (JSON numbers decode to float64).
func scalarToString(v any) string {
	if f, ok := v.(float64); ok && f == math.Trunc(f) && math.Abs(f) < 1e15 {
		return strconv.FormatInt(int64(f), 10)
	}
	return fmt.Sprint(v)
}

// jsonTime converts a JWT numeric-time claim (seconds since epoch, as
// produced by encoding/json decoding) to a time.
func jsonTime(v any) (time.Time, bool) {
	switch n := v.(type) {
	case float64:
		return time.Unix(int64(n), 0).UTC(), true
	case json.Number:
		i, err := n.Int64()
		if err != nil {
			return time.Time{}, false
		}
		return time.Unix(i, 0).UTC(), true
	case int64:
		return time.Unix(n, 0).UTC(), true
	}
	return time.Time{}, false
}

// isGoogleIssuer reports whether the connector targets Google's OIDC provider
// (accounts.google.com), whose authorization endpoint rejects max_age.
func isGoogleIssuer(issuerURL string) bool {
	return strings.TrimSuffix(issuerURL, "/") == googleIssuer
}

// isHTTPS returns an error if the given URL does not use HTTPS. (Upstream
// v11 had an equivalent helper in lib/auth; the OSS tree does not export one.)
func isHTTPS(rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return trace.Wrap(err)
	}
	if u.Scheme != "https" {
		return trace.BadParameter("URL %q must use HTTPS", rawURL)
	}
	return nil
}
