#!/bin/bash
# RFC 8693 at the standalone Enterprise STS: impersonation, delegation, nested act, may_act enforcement.
TEST_NAME=08-sts-obo; AGW_FLAVOR=ent; . "$(dirname "$0")/lib.sh"
C=$RUN/08.yaml
{ echo "$ADMIN_CFG"; STS_CFG_COMMON "  allowedSubjectClaims: [email, tier]"; } > $C
sts_start $C
log "-- discovery: $(curl -s $STS/.well-known/oauth-authorization-server | jq -c '{issuer, token_endpoint, jwks_uri, grant_types_supported}' | head -c 400)"
check "JWKS published" test "$(curl -s $STS/.well-known/jwks.json | jq '.keys | length')" -ge 1
AGENT1=$(mint '{"iss":"https://authtest.example","sub":"system:serviceaccount:authtest:agent-runtime","aud":"agentgateway-sts"}')
AGENT2=$(mint '{"iss":"https://authtest.example","sub":"spiffe://example/agent-2","aud":"agentgateway-sts"}')
ROGUE=$(mint '{"iss":"https://authtest.example","sub":"spiffe://example/rogue","aud":"agentgateway-sts"}')

# impersonation with a Keycloak user token (remote validator)
KC_ALICE=$(kctoken alice)
R=$(exchange "$KC_ALICE" "" -d audience=mcp-tool-server); AT=$(echo "$R" | jq -r .access_token)
check "impersonation (Keycloak subject, no actor) -> token" test -n "$AT" -a "$AT" != null
CL=$(jwtclaims "$AT" 2>/dev/null); log "-- impersonated: $(echo "$R" | jq -c '{token_type, issued_token_type, expires_in}') claims=$(echo "$CL" | jq -c .)"
check "impersonation: iss = STS, sub preserved, aud = requested, no act" test "$(echo "$CL" | jq -r '[.iss, (.sub==("'$(jwtclaims $KC_ALICE | jq -r .sub)'")), (.aud|tostring), (has("act"))]|@tsv')" = "$(printf '%s\ttrue\t%s\tfalse' $STS mcp-tool-server)"
check "allowedSubjectClaims propagates email/tier only" test "$(echo "$CL" | jq -r '[.email, .tier, has("preferred_username")]|@tsv')" = "$(printf 'alice@example.com\tpaid\tfalse')"
check "/token is an alias of /oauth2/token" test "$(curl -s $STS/token -d grant_type=urn:ietf:params:oauth:grant-type:token-exchange -d subject_token_type=urn:ietf:params:oauth:token-type:jwt --data-urlencode subject_token=$KC_ALICE | jq -r 'has("access_token")')" = true

# delegation: Keycloak alice carries may_act.sub = system:serviceaccount:authtest:agent-runtime
R=$(exchange "$KC_ALICE" "$AGENT1" -d audience=mcp-tool-server); AT=$(echo "$R" | jq -r .access_token)
check "delegation (may_act names the actor) -> token" test -n "$AT" -a "$AT" != null
log "-- delegated: $(echo "$R" | jq -c '{token_type, issued_token_type}') act=$(jwtclaims "$AT" 2>/dev/null | jq -c .act)"
check "delegation: act.sub = agent" test "$(jwtclaims "$AT" | jq -r .act.sub)" = "system:serviceaccount:authtest:agent-runtime"
log "-- token_type on delegation response: $(echo "$R" | jq -r .token_type)"
R=$(exchange "$KC_ALICE" "$ROGUE"); log "-- actor not in may_act: $(echo "$R" | jq -c '{error, error_description}' | head -c 200)"
check "actor not named in may_act -> refused" test "$(echo "$R" | jq -r '.access_token // "none"')" = none
R=$(exchange "$(mint '{"sub":"carol"}')" "$AGENT1"); log "-- subject without may_act: $(echo "$R" | jq -c '{error, error_description}' | head -c 200)"
check "subject without may_act + actor -> refused" test "$(echo "$R" | jq -r '.access_token // "none"')" = none

# two hops: may_act.sub as a list naming both agents
USER=$(mint '{"sub":"dave","may_act":{"sub":["system:serviceaccount:authtest:agent-runtime","spiffe://example/agent-2"]}}')
HOP1=$(exchange "$USER" "$AGENT1" -d audience=agent-2 | jq -r .access_token)
R=$(exchange "$HOP1" "$AGENT2" -d audience=mcp-tool-server); HOP2=$(echo "$R" | jq -r .access_token)
log "-- hop2: $(echo "$R" | jq -c '{error, error_description}' | head -c 200) act=$(jwtclaims "$HOP2" 2>/dev/null | jq -c .act)"
check "second hop nests act.act" test "$(jwtclaims "$HOP2" 2>/dev/null | jq -r '.act.sub + "|" + .act.act.sub')" = "spiffe://example/agent-2|system:serviceaccount:authtest:agent-runtime"
R=$(exchange "$(mint '{"sub":"erin","may_act":{"sub":"system:serviceaccount:authtest:agent-runtime"}}')" "$AGENT1" | jq -r .access_token)
R=$(exchange "$R" "$AGENT2"); log "-- scalar may_act, second hop: $(echo "$R" | jq -c '{error}' )"
check "scalar may_act authorizes exactly one hop" test "$(echo "$R" | jq -r '.access_token // "none"')" = none

# token lifetime is capped at the subject's expiry (since v2026.10.2)
SHORT=$(mint '{"sub":"frank"}' 60)
EXP=$(jwtclaims "$(exchange "$SHORT" "" | jq -r .access_token)" | jq -r '.exp - .iat')
check "issued lifetime capped by subject expiry (<=60s, tokenExpiration is 10m): ${EXP}s" test "$EXP" -le 61
expect "garbage subject -> 4xx" 400 $STS/oauth2/token -d grant_type=urn:ietf:params:oauth:grant-type:token-exchange -d subject_token_type=urn:ietf:params:oauth:token-type:jwt -d subject_token=garbage
summary
