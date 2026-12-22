# Example OIDC connectors for the fork (templates, not live config)
#
# These mirror the output of the official `tctl sso configure oidc` command,
# so the official Teleport OIDC / Entra ID / Google guides apply as written.
# Replace <PLACEHOLDERS> and inject the secret from your vault at apply time —
# never commit real client secrets.
#
# Apply flow (per cluster):
#   1. cat <file> | tctl sso test        # validates + shows [OIDC] Claims
#   2. tctl create -f <file>
#   3. tctl edit cluster_auth_preference # spec.type: oidc, spec.connector_name below
#   4. keep one local break-glass admin per cluster
#
# Each production cluster runs exactly ONE connector: entra-id in one, google
# in the other. Both are managed with tctl (v1 decision, see plan [C1]).
