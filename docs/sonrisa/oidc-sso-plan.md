# Entra ID and Google login for the Teleport fork — implementation plan (rev. 2)

Dec 17 2026 · Szanto Zoltan · verified against the fork at `1283425b` (v19.0.0-prealpha.2)

Rev. 2 replaces the original plan after a code-verification pass. Corrections are marked
**[C1]–[C6]**; everything not marked was verified unchanged.

## Summary

One generic OIDC login engine in the open-source fork, configured with two connectors:
Microsoft Entra ID (roles from groups) and Google personal accounts (roles from email).
Connectors, commands and URLs are the official Teleport ones, so the official guides apply
as written.

- Implement the missing `OIDCService` in `lib/auth`, the three proxy routes, the auth HTTP
  route, and switch on the OIDC entitlement.
- Model the code on **today's GitHub connector (`lib/auth/github.go`)** — it is the
  structural template. Upstream `branch/v11` (Apache-2.0, last open OIDC) is the
  *behavioral* spec only; its interfaces (coreos/go-oidc v1, `PublicKey`,
  `createWebSession`, `ssoDiagContext`) are years stale. Keep Apache-2.0 notices on
  ported logic.
- Scope: Web UI + tsh login, `tctl sso test`, role mapping from groups, SSO MFA (tsh and
  web). Entra ID and Google both ship in the first release; each production cluster runs
  exactly one connector.

## Corrections from rev. 1

- **[C1] Web UI admin pages for OIDC connectors do not exist and are not a flag flip.**
  The OSS Auth Connectors page is GitHub-only (`AuthConnectors.tsx` → `fetchGithubConnectors`,
  `GitHubConnectorEditor`, `/webapi/github` CRUD; everything else shows an "Unlock with
  Enterprise" CTA). OIDC/SAML connector CRUD in the web UI was Enterprise-only code.
  `web/packages/teleport/src/config.ts:286` `oidc: false` is a *deprecated, unconsumed* flag —
  the real UI gate is the `OIDC` entitlement, which flows automatically from
  `lib/modules/modules.go` `defaultModules.Features()` through `GetWebCfgEntitlements`.
  **Decision: in v1, OIDC connectors are managed with `tctl` (`tctl sso configure|test|create`,
  `tctl edit`) and the Terraform/K8s providers — fully supported paths, identical YAML.**
  A follow-up phase may add OIDC cards/editor to the web UI (est. +2–4 days: backend
  `/webapi/oidc` CRUD + UI list/editor + templates). This also removes `config.ts` from the
  files-we-touch churn table.
- **[C2] Web per-session MFA is nearly wired; one page is missing.** The web UI already
  opens the SSO popup and waits on a `BroadcastChannel`
  (`services/auth/auth.ts: getSsoChallengeResponse/openSsoChallengeRedirect/waitForSsoChallengeResponse`),
  and `lib/web/apiserver.go` `ConstructSSHResponse` already turns an SSO-MFA callback into a
  relative redirect to `/web/sso_confirm?response=…&channel_id=…`. Nothing in
  `web/packages/` renders `/web/sso_confirm`, so the flow dead-ends. Fix = one small landing
  page + route (~1 day, Phase 1), not a feature.
- **[C3] Engine must be written against current helpers, not the v11 shape.** Use
  `CreateWebSessionFromReq`, `CreateSessionCerts` (split SSH/TLS keys + attestation
  statements + `Scope`), `ClientOptionsForLogin`, `loginrule` evaluator, slog-based
  `SSODiagContext` (`NewSSODiagContext(kind, a)` / `.Info` / `.WriteToBackend`) — all as
  used by `github.go` today. There is **no** OSS `OIDCClaimsToTraits` (only a test-local
  copy in `lib/services/user_test.go`); the engine must include the claims→traits
  converter. Reuse `lib/oidc.CachingTokenValidator` (zitadel-based, cached JWKS) rather
  than hand-rolling discovery/JWKS.
- **[C4] Effort.** With [C1] deferred and [C2] added: Phase 1 grows by the landing page but
  shrinks by the web-admin work. Totals: 19–24 days hold if v1 uses tctl-managed
  connectors; add 2–4 days if web-UI OIDC admin is pulled in.
- **[C5] CI.** `make -C build.assets release-amd64|arm64` shells into
  `teleport-buildbox-centos7` + `buildbox-node` (webassets) Docker images and enforces
  `REQUIRE_HOST_ARCH`, so matrix-on-native-runners is correct but needs Docker + pre-pulled
  cached buildbox images. Run `go test` on the *whole* `./lib/auth/... ./lib/web/...
  ./lib/modules/...` packages (a `-run 'OIDC|...'` filter misses the tests that break:
  default-features and web-config entitlement tests). Add a web UI unit-test job
  (`yarn test` for `web/packages/teleport`). Upstream `Dockerfile-distroless` installs from
  `.deb` files, so a `Dockerfile-sonrisa` that copies release-tarball binaries is required
  (same distroless base + dumb-init entrypoint).
- **[C6] Misc.**
  - Effective kill-switch: gate the `SetOIDCService` registration call —
    `ServerWithRoles.ValidateOIDCAuthCallback` (`auth_with_roles.go:4971`) has *no*
    entitlement check, so the registration gate is what matters.
  - `lib/msgraph` exists but has no user-groups call and no client-credentials flow;
    Phase 2 adds both (`azidentity` `ClientSecretCredential` is already an indirect dep).
  - Entra negative/parity tests must cover both `iss` shapes
    (`https://sts.windows.net/<tid>/` and `.../v2.0`).
  - Fork-flavored error text for `errOIDCNotImplemented` ("OIDC is only available in
    Teleport Enterprise") to keep troubleshooting docs coherent.
  - The fork's `upstream` remote is a mirror last synced 2026-08-25; merge from
    gravitational `branch/v19` tags directly.

## Where the fork stands (verified)

| Piece | State | Where |
|---|---|---|
| OIDC connector v3 resource (claims_to_roles, PKCE, MFA, `entra_id_groups_provider`, Google fields) | Exists | `api/types/oidc.go` |
| Auth-request storage (`CreateOIDCAuthRequest`, TTL 10 min) | Exists | `lib/services/local/users.go`, `defaults.OIDCAuthRequestTTL` |
| `tctl sso configure oidc` / `tctl sso test` | Exists | `tool/tctl/sso/...` (`--preset google` requires Workspace SA — do not use for Gmail) |
| tsh SSO ceremony (sends `PkceVerifier`, POSTs `webapi/<type>/login/console`) | Exists | `lib/client/sso.go`, `lib/client/sso/` |
| Web config lists OIDC connectors + login buttons + identifier-first | Exists | `lib/web/apiserver.go`, `webclient.WebConfigAuthProviderOIDCURL` |
| Proxy→auth HTTP client `POST oidc/requests/validate` | Exists | `lib/auth/authclient/http_client.go:388` — only the server-side route is missing |
| SSO MFA auth-side (`BeginSSOMFAChallenge` OIDC branch), web popup + BroadcastChannel | Exists | `lib/auth/sso_mfa.go`, web `services/auth` |
| `OIDCService` interface + `SetOIDCService` | Exists | `lib/auth/oidc.go`, `lib/auth/auth.go:1612` |
| OIDC login engine | **Missing** | implement the interface |
| Proxy routes `oidc/login/web`, `oidc/login/console`, `oidc/callback` | **Missing** | `lib/web/apiserver.go` (GitHub twins at :1076-1078) |
| Auth route `POST /:version/oidc/requests/validate` | **Missing** | `lib/auth/apiserver.go:157` twin |
| OIDC entitlement on | **Off** | `lib/modules/modules.go` `defaultModules.Features()`; checked at `auth_with_roles.go` 4804/4825/4845/4919 |
| Web UI OIDC connector admin | **Missing (Enterprise-only)** | see [C1]; v1 = tctl-managed |
| `/web/sso_confirm` landing page | **Missing** | see [C2] |

## File-ownership map (parallel work must not cross)

| Area | Files | Phase |
|---|---|---|
| A. Auth engine | `lib/auth/oidc_login.go` + tests (new); hooks in `lib/auth/init.go` (SetOIDCService, entitlement-gated) and `lib/auth/apiserver.go` (1 route + handler) | 1 |
| B. Proxy routes | `lib/web/oidc.go` + tests (new); 3 route lines in `lib/web/apiserver.go` | 1 |
| C. Web MFA landing page | `web/packages/teleport/src/**` only | 1 |
| D. Entra groups | `lib/auth/oidc_entra.go` + tests (new, self-contained); wired into the engine's claim-merge step during integration | 2 |
| E. Flag, entitlement, CI, ADR | `lib/modules/modules.go` (entitlement + `SONRISA_OIDC` env), `.github/workflows/sonrisa-release.yaml`, `build.assets/charts/Dockerfile-sonrisa`, `docs/sonrisa/adr-001-*.md` | 0/0b |

`lib/service/service.go` is deliberately *not* touched (highest-churn file); registration
happens in `lib/auth/init.go: Init()` where the Server is assembled.

## Phases

### Phase 0 — Groundwork (2 d)
1. Branch `feature/oidc-sso`. ✔
2. `SONRISA_OIDC` env in `defaultModules.Features()`: OIDC entitlement **on** by default,
   `SONRISA_OIDC=0` turns it off. Single source of truth; everything (authz checks, web
   config entitlements) follows automatically.
3. ADR: AGPL position, no Enterprise code, Apache-2.0 ports from v11 with notices.

### Phase 0b — CI/CD (2–3 d)  [C5]
Workflow `sonrisa-release.yaml` per rev. 1 with fixes: full-package Go tests, buildbox
image caching, web UI unit tests, buildx multi-arch image from tarball binaries via
`Dockerfile-sonrisa`, cosign + SBOM + Trivy, GitHub Release on `v*-sonrisa.*` tags.

### Phase 1 — Generic OIDC engine (8–10 d)
1. `lib/auth/oidc_login.go`: `oidcLoginService` implementing `OIDCService` (all three
   methods), registered in `lib/auth/init.go` behind the OIDC entitlement [C6].
   - CreateRequest: connector load (or embedded `ConnectorSpec` when `SSOTestFlow`),
     discovery via zitadel (reuse `lib/oidc` validator), state token, PKCE per
     `pkce_mode`, scope = `openid email` ∪ connector scope, `prompt`/`acr_values`/
     `max_age`/`login_hint`, redirect via `services.GetRedirectURL(conn, ProxyAddress)`,
     store with 10-min TTL.
   - ValidateCallback: error-param path → diag + fail event; state lookup; code exchange
     (+ `code_verifier`); ID-token verification (signature via JWKS, iss/aud/exp/nonce,
     `at_hash`); UserInfo merge (sub equality); `email_verified` unless
     `allow_unverified_email`; acr check (netiq-specific variant); username from
     `username_claim` (default `email`); claims→traits [C3]; `services.TraitsToRoles`,
     deny with the official error wording when empty; loginrule evaluation; user create/
     update mirroring `createGithubUser` (local-user collision error, dry-run for test
     flow); response via `CreateWebSessionFromReq` / `CreateSessionCerts` /
     `ClientOptionsForLogin` [C3] mirroring `makeGithubAuthResponse`; **SSO-MFA branch**:
     when the request was created by `CreateOIDCAuthRequestForMFA`, finish the MFA session
     (`UpsertMFASessionWithToken`) and return `MFAToken` instead of credentials;
     `SSODiagContext` populated at every step; UserLogin success/failure audit events.
   - MFA variant shares the code path, uses connector `mfa` client_id/secret and
     `request_object_mode: signed` (sign the request object with the cluster's
     `OIDCIdPCA`/JWT signer; JWKS already served at `/.well-known/jwks-oidc`).
   - Entra hook seam: a clearly-marked call site in the claim-merge step where Phase 2
     injects the groups lookup.
2. Proxy `lib/web/oidc.go`: `oidcLoginWeb` (GET), `oidcLoginConsole` (POST),
   `oidcCallback` (GET) — copies of the GitHub handlers' CSRF, `ValidateClientRedirect`,
   session cookie, `SSOLoginFailureMessage` behavior; routes registered next to the GitHub
   ones. No auth-side knowledge needed: `ProxyClient` already exposes the OIDC methods.
3. Auth route: `POST /:version/oidc/requests/validate` mirroring
   `validateGithubAuthCallback` (the proxy-side client already exists).
4. Web `/web/sso_confirm` landing page [C2]: parse `response` + `channel_id`, deliver
   `{mfaToken}` on the `BroadcastChannel`, friendly states, then close popup. Wire route in
   the teleport app + `cfg.routes`.
5. Google (personal Gmail) = generic path: no `google_service_account` ⇒ no group lookup;
   verify with an end-to-end test + staging checklist. `max_age` unsupported by Google is a
   config note, not code.
6. Library: `github.com/zitadel/oidc/v3` (direct dep, already used in `lib/oidc`).
   `golang.org/x/oauth2` direct dep. **No new modules.**

### Phase 2 — Entra ID groups (3–4 d)  [C6]
`lib/auth/oidc_entra.go`: read `groups` claim; overage (`_claim_names`/`_claim_sources`)
⇒ app-only token (`client_credentials`, connector client id/secret, scope
`https://graph.microsoft.com/.default`), paged `users/{oid}/getMemberGroups` (+ directory
objects by `group_type`: security-groups default, directory-roles, all-groups),
`graph_endpoint` override + retired `graph.windows.net` rewrite, short timeout, **fail
closed**, `oid claim not found` when profile scope missing, `disabled` skips. Wire into the
Phase 1 seam.

### Phase 3 — Google Workspace groups (deferred, 3–4 d)
Only if Workspace is adopted later: service account + delegation + Cloud Identity
`searchTransitiveGroups`/Directory `groups.list`, official error strings.

### Phase 4 — Hardening & release (4–5 d)
Security review (checklist + line-by-line vs v11 + gosec/govulncheck/CodeQL), wiki docs,
staging → pilot → default-SSO → break-glass lockdown per rev. 1.

### Phase 5 (optional, [C1]) — Web UI OIDC admin (+2–4 d)
`/webapi/oidc` CRUD + Auth Connectors OIDC cards/editor/templates. Not on the v1 path.

## Compatibility rules (unchanged from rev. 1)

Official connector schema only; same commands/screens/callback URL; reuse upstream helpers;
keep documented error messages (`role <name> is not found`, `oid claim not found`,
`No roles mapped from claims...`, local-user collision); parity-test the official example
connectors. Google: exact-email mappings only, `email_verified` enforced by default,
username = `email` claim, never `*@gmail.com`.

## Testing (unchanged, plus)

Rev. 1 list holds (fake IdP unit tests; negative cases incl. wrong state/aud/iss/signature,
replayed code, expired token, missing PKCE verifier, `email_verified:false`, acr mismatch,
no-role match; Entra paged fake Graph + missing oid; Google listed/unlisted Gmail; proxy
CSRF + open-redirect + cookie flags; official-YAML parity through `tctl sso test`). Add:
both Entra `iss` shapes; `/web/sso_confirm` unit test; entitlement on/off matrix tests in
`lib/modules`.

## Effort (rev. 2)

| Phase | Days |
|---|---|
| 0 Groundwork | 2 |
| 0b CI/CD | 2–3 |
| 1 Engine + proxy routes + auth route + web MFA page + Google generic | 8–10 |
| 2 Entra groups | 3–4 |
| 3 Google personal (mostly covered by 1; staging e2e) | 1 |
| 4 Hardening & release | 4–5 |
| **Total v1** | **20–25** |
| 3b Workspace / 5 web-UI OIDC admin | deferred, +3–4 each |

## Risks / upstream sync (unchanged from rev. 1)

Token-check flaws are the top risk (mitigations as rev. 1). Merge-surface shrinks by one
file (`config.ts` no longer touched); measured churn over the last 1,500 upstream commits
(Apr 27→Aug 25 2026): `auth/apiserver.go` 10, `config.ts` 13, `web/apiserver.go` 23,
`service.go` 43, `modules.go` 2, `auth/oidc.go` 0 — all confirmed, and we don't touch
`service.go` at all. Mark every upstream-file edit with `// sonrisa: OIDC`.
