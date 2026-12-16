#!/bin/bash
# Brokered OAuth issuer, standalone, Variant B with upstream DCR: the STS registers its own client at the
# upstream provider (chainedAuth.oauth.registrationUrl) instead of using a static clientId/clientSecret.
# Accepted and working as of v2026.12.1. Generated from 11-brokered.sh; Variant A is re-run unchanged.
TEST_NAME=11b-brokered-upstream-dcr; AGW_FLAVOR=ent; . "$(dirname "$0")/lib.sh"
C=$RUN/11b.yaml; PUB=http://127.0.0.1:13000; UPISS=$KC/realms/upstream
MCPAUTH="mcpAuthentication:
          mode: strict
          issuer: $ISS
          audiences: [authtest-mcp]
          jwks: {url: $ISS/protocol/openid-connect/certs}"
cat > $C <<Y
$ADMIN_CFG
binds:
- port: 13000
  listeners:
  - routes:
    # Variant A: downstream-only. No entElicitations entry for this path.
    - name: mcp-down
      matches:
      - path: {pathPrefix: /mcp/down}
      - path: {exact: /.well-known/oauth-protected-resource/mcp/down}
      - path: {exact: /.well-known/oauth-authorization-server/mcp/down}
      policies:
        $MCPAUTH
          resourceMetadata:
            agentgateway.dev/issuer-proxy: $PUB/oauth-issuer
            authorizationServers: [$PUB/mcp/down]
            resource: $PUB/mcp/down
      backends:
      - mcp: {targets: [{name: echo, mcp: {host: 127.0.0.1, port: 13001, path: /}}]}
    # Variant B: chained. The STS banks the upstream token; oauthTokenExchange fetches and injects it.
    - name: mcp-up
      matches:
      - path: {pathPrefix: /mcp/up}
      - path: {exact: /.well-known/oauth-protected-resource/mcp/up}
      - path: {exact: /.well-known/oauth-authorization-server/mcp/up}
      policies:
        $MCPAUTH
          resourceMetadata:
            agentgateway.dev/issuer-proxy: $PUB/oauth-issuer
            authorizationServers: [$PUB/mcp/up]
            resource: $PUB/mcp/up
      backends:
      - mcp:
          targets:
          - name: echo
            mcp: {host: 127.0.0.1, port: 13001, path: /}
            policies:
              backendAuth:
                oauthTokenExchange:
                  host: 127.0.0.1:17777
                  path: /elicitations/oauth2/token
                  allowSubjectTokenFromClaims: true
                  subjectToken: {tokenType: "urn:ietf:params:oauth:token-type:jwt"}
                  resources: [upstream-saas]          # key under entSts.entElicitations.resources
    # The issuer itself, reached through the proxy. No auth policy on this route.
    - name: oauth-issuer
      matches: [{path: {pathPrefix: /oauth-issuer}}]
      backends: [{host: 127.0.0.1:17777}]
Y
STS_CFG_COMMON "  entElicitations:
    resources:
      upstream-saas:
        brokered:
          mcpResourcePath: /mcp/up
          chainedAuth:
            oauth:
              registrationUrl: $UPISS/clients-registrations/openid-connect
              authorizeUrl: $UPISS/protocol/openid-connect/auth
              accessTokenUrl: $UPISS/protocol/openid-connect/token
              scopes: [openid]
  oauthIssuer:
    gatewayConfig:
      baseUrl: $PUB/oauth-issuer
    downstreamServer:
      name: keycloak
      clientId: agw
      clientSecret: agw-secret
      authorizeUrl: $ISS/protocol/openid-connect/auth
      tokenUrl: $ISS/protocol/openid-connect/token
      scopes: [openid, profile, email]
    incomingClients:
      allowedRedirectUris: [http://localhost:6274/oauth/callback]" >> $C
sts_start $C || { summary; exit 1; }
log "-- STS startup: $(grep -oE '"msg":"(OAuth issuer endpoints|MCP resource paths[^"]*|elicitation resource configured|config cross-reference[^"]*)"[^}]{0,160}' $RUN/sts-$TEST_NAME.log | head -4 | tr '\n' ' ')"
gw_start $C
MCPINIT='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"authtest","version":"1"}}}'
CALL='{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"headers","arguments":{}}}'
H=(-H 'content-type: application/json' -H 'accept: application/json, text/event-stream')
# oauth_flow <resource-path> <upstream-login-too:0|1>: discovery -> register -> authorize (PKCE) -> both Keycloak logins -> token
oauth_flow() {
  local p=$1 JAR=$RUN/jar11; rm -f $JAR
  local prm asm; prm=$(curl -s $GW/.well-known/oauth-protected-resource$p); asm=$(curl -s $GW/.well-known/oauth-authorization-server$p)
  log "-- $p AS metadata: $(echo "$asm" | jq -c '{issuer,authorization_endpoint,token_endpoint,registration_endpoint}')"
  check "$p: authorization_servers points at the gateway resource" test "$(echo "$prm" | jq -r '.authorization_servers[0]')" = "$PUB$p"
  check "$p: authorize/token/register all at /oauth-issuer" test "$(echo "$asm" | jq -r '[.authorization_endpoint,.token_endpoint,.registration_endpoint]|map(startswith("'$PUB'/oauth-issuer/"))|all')" = true
  local reg; reg=$(curl -s -X POST $(echo "$asm" | jq -r .registration_endpoint) -H 'content-type: application/json' -d '{"redirect_uris":["http://localhost:6274/oauth/callback"],"client_name":"inspector"}')
  CID=$(echo "$reg" | jq -r .client_id); log "-- register: $(echo "$reg" | jq -c '{client_id,token_endpoint_auth_method}')"
  check "$p: gateway-brokered DCR returns the shared pre-registered client (agw)" test "$CID" = agw
  local bad; bad=$(curl -s -X POST $(echo "$asm" | jq -r .registration_endpoint) -H 'content-type: application/json' -d '{"redirect_uris":["https://evil.example/cb"]}')
  check "$p: redirect URI outside allowedRedirectUris refused ($(echo "$bad" | jq -r .error))" test "$(echo "$bad" | jq -r '.client_id // "none"')" = none
  local ver ch url body action n=0
  ver=$(openssl rand -base64 48 | tr -d '=+/' | cut -c1-64); ch=$(printf '%s' "$ver" | openssl dgst -sha256 -binary | openssl base64 -A | tr '+/' '-_' | tr -d '=')
  url="$(echo "$asm" | jq -r .authorization_endpoint)?client_id=$CID&response_type=code&redirect_uri=http%3A%2F%2Flocalhost%3A6274%2Foauth%2Fcallback&state=xyz&code_challenge=$ch&code_challenge_method=S256&resource=$PUB$p&scope=openid"
  rm -f $RUN/page; url=$(curl -s -c $JAR -b $JAR -L -o $RUN/page -w '%{url_effective}' "$url")
  while [[ "$url" != http://localhost:6274/* ]] && grep -q 'kc-form-login\|id="kc-form' $RUN/page 2>/dev/null && [ $n -lt 3 ]; do       # a Keycloak login form: downstream, then upstream
    n=$((n+1)); log "-- login form $n at $(echo "$url" | sed -E 's#.*/realms/([^/]+)/.*#realm \1#')"
    action=$(grep -oE 'action="[^"]+"' $RUN/page | head -1 | sed 's/action="//;s/"$//;s/&amp;/\&/g')
    rm -f $RUN/page; url=$(curl -s -c $JAR -b $JAR -L -o $RUN/page -w '%{url_effective}' "$action" --data-urlencode username=alice --data-urlencode password=alice-pw)
  done
  log "-- flow ended at: $(echo "$url" | cut -c1-110)"
  LOGINS=$n
  local code; code=$(echo "$url" | sed -n 's/.*[?&]code=\([^&]*\).*/\1/p')
  check "$p: client redirect carries a code" test -n "$code"
  local tok; tok=$(curl -s -X POST $(echo "$asm" | jq -r .token_endpoint) -d grant_type=authorization_code -d client_id=$CID -d "code=$code" -d code_verifier=$ver --data-urlencode redirect_uri=http://localhost:6274/oauth/callback)
  AT=$(echo "$tok" | jq -r .access_token)
  log "-- token handed to the MCP client: $(jwtclaims "$AT" 2>/dev/null | jq -c '{iss,azp,aud,preferred_username}')"
}
oauth_flow /mcp/down
check "Variant A: one interactive login (downstream only)" test "$LOGINS" = 1
check "Variant A: client receives the IdP-issued JWT (iss = Keycloak authtest, azp = agw)" test "$(jwtclaims "$AT" | jq -r '.iss + "|" + .azp')" = "$ISS|agw"
expect "Variant A: MCP initialize with that token -> 200" 200 -X POST $GW/mcp/down -H "Authorization: Bearer $AT" "${H[@]}" -d "$MCPINIT"
expect "Variant A: no token -> 401" 401 -X POST $GW/mcp/down "${H[@]}" -d "$MCPINIT"

oauth_flow /mcp/up
check "Variant B: two interactive logins (downstream, then upstream)" test "$LOGINS" = 2
UPHDR=$(mcp_tool $GW/mcp/up headers -H "Authorization: Bearer $AT"); R=$UPHDR
UPTOK=$(echo "$UPHDR" | jq -r '.Authorization // .authorization // empty' | sed 's/^Bearer //')
log "-- MCP server received Authorization from: $(jwtclaims "$UPTOK" 2>/dev/null | jq -c '{iss,azp,preferred_username}')  raw=$(echo "$R" | head -c 160 | tr '\n' ' ')"
AZP=$(jwtclaims "$UPTOK" 2>/dev/null | jq -r .azp)
check "Variant B (upstream DCR): MCP server gets the UPSTREAM realm's token, issued to a dynamically registered client" test "$(jwtclaims "$UPTOK" 2>/dev/null | jq -r .iss)" = "$UPISS" -a -n "$AZP" -a "$AZP" != agw
log "-- STS: $(grep -o '"msg":"resolved DCR upstream client id"' $RUN/sts-$TEST_NAME.log | head -1)"
check "Variant B: the MCP client never held the upstream token" test "$(jwtclaims "$AT" | jq -r .iss)" = "$ISS"
# a different user with nothing banked gets the elicitation URL instead
BOB=$(kctoken bob)
R=$(curl -s -o $RUN/body -w '%{http_code}' -X POST $GW/mcp/up -H "Authorization: Bearer $BOB" "${H[@]}" -d "$MCPINIT")
log "-- bob, nothing banked: HTTP $R $(head -c 200 $RUN/body)"
check "Variant B: user with no banked upstream token gets 400 + upstream authorize URL" grep -q "$UPISS/protocol/openid-connect/auth" $RUN/body
summary
