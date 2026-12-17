# ADR-001: OIDC SSO in the AGPL fork without Enterprise code

Date: 2026-12-17
Status: accepted

## Context

The fork (sonrisa-cps/teleport, base `1283425b`, v19.0.0-prealpha.2, AGPL-3.0) needs OIDC
single sign-on (Microsoft Entra ID and Google personal accounts). Upstream Teleport ships
the OIDC login engine only in its closed Enterprise module (`e/` is empty in the fork).
Everything around the engine — the `oidc` v3 connector resource, storage, `tctl sso`
tooling, tsh SSO client flow, web config plumbing, SSO MFA session handling — is already
AGPL open code in this repository.

## Decision

1. Write the missing `OIDCService` implementation, proxy routes, auth HTTP route and
   feature switch ourselves, modeling structure on the open-source GitHub connector
   (`lib/auth/github.go`).
2. Upstream Teleport `branch/v11` (`lib/auth/oidc.go`, `lib/auth/oidc_google.go`) was the
   last release with the OIDC engine under the Apache License 2.0. Files may be used as a
   behavioral reference, and logic ported where still applicable, with the Apache-2.0
   attribution kept in any substantially-ported file. v11's interfaces are outdated
   (coreos/go-oidc v1, old session/cert APIs); the engine targets the current APIs and
   `github.com/zitadel/oidc/v3` (already a direct dependency).
3. No code is copied from Teleport Enterprise (v12+), the Cloud product, or any
   proprietary source. Entra-specific group-overage logic and Google Workspace group
   logic are written from scratch from Microsoft/Google public API documentation and
   Teleport's public documentation.
4. All binaries (teleport, tsh, tctl, agents) are built from this fork. The source of the
   modified work is available to all users of the service through the public fork
   (AGPL-3.0 §13 obligations). Connector YAML, client secrets and role mappings are
   deployment configuration, not source.
5. The feature is gated by the OIDC entitlement in `lib/modules` (env override
   `SONRISA_OIDC=0`), and the engine is only registered when the entitlement is enabled.

## Consequences

- The fork owns security-critical login code: exhaustive negative tests, a documented
  security checklist, and gosec/govulncheck/CodeQL in CI are required before production.
- Upstream merges touch at most a handful of marked lines (`// sonrisa: OIDC`); API drift
  in user/session/cert issuance is caught by the OIDC test suite on every merge.
- Legal review of this position is a release gate item.
