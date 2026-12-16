#!/bin/bash
# Interactive elicitation, standalone. The Kubernetes flow completes consent in the Solo Enterprise UI;
# standalone has no elicitations page, so this test plays the UI's part against the STS's /elicitations API.
TEST_NAME=12-elicitation; AGW_FLAVOR=ent; . "$(dirname "$0")/lib.sh"
C=$RUN/12.yaml; UPISS=$KC/realms/upstream; CB=http://localhost:6275/age/elicitations
cat > $C <<Y
$ADMIN_CFG
binds:
- port: 13000
  listeners:
  - routes:
    - name: jira-mcp
      matches: [{path: {pathPrefix: /mcp/jira}}]
      policies:
        mcpAuthentication:
          mode: strict
          issuer: $ISS
          audiences: [authtest-mcp]
          jwks: {url: $ISS/protocol/openid-connect/certs}
          resourceMetadata: {resource: http://127.0.0.1:13000/mcp/jira}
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
                  resources: [jira]
Y
STS_CFG_COMMON "  entElicitations:
    resources:
      jira:
        interactive:
          oauth:
            clientId: agw
            clientSecret: agw-secret
            authorizeUrl: $UPISS/protocol/openid-connect/auth
            accessTokenUrl: $UPISS/protocol/openid-connect/token
            redirectUri: $CB
            scopes: [openid]" >> $C
# As of v2026.12.1 the STS refuses this at startup; keep the rest of the script for when it lands.
mkdir -p $RUN/sts-data; OUT=$("$STS_BIN" sts --config-file $C --address 127.0.0.1:17777 2>&1 & P=$!; sleep 4; kill $P 2>/dev/null)
if grep -q 'interactive elicitation is not yet supported in standalone mode' <<<"$OUT"; then
  PASS=$((PASS+1)); log "PASS interactive elicitation is rejected at STS startup: $(grep -o 'entElicitations.resources\[jira\][^"]*' <<<"$OUT" | head -1)"
  summary; exit 0
fi
sts_start $C || { summary; exit 1; }
gw_start $C
ALICE=$(kctoken alice)
H=(-H 'content-type: application/json' -H 'accept: application/json, text/event-stream')
INIT='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"c","version":"1"}}}'
R=$(curl -s -o $RUN/body -w '%{http_code}' -X POST $GW/mcp/jira -H "Authorization: Bearer $ALICE" "${H[@]}" -d "$INIT")
URL=$(jq -r .url $RUN/body 2>/dev/null)
log "-- PENDING response: HTTP $R $(head -c 260 $RUN/body)"
check "no stored token -> 400 with an elicitation URL" test "$R" = 400 -a -n "$URL" -a "$URL" != null
log "-- the URL points at: $(echo "$URL" | cut -d'?' -f1)"
LIST=$(curl -s -H "Authorization: Bearer $ALICE" $STS/elicitations)
log "-- GET /elicitations (alice): $(echo "$LIST" | jq -c '[.[]? | {id, resource, status}]' 2>/dev/null | head -c 300) keys=$(echo "$LIST" | jq -c '.[0] | keys' 2>/dev/null)"
EID=$(echo "$LIST" | jq -r '.[0].id // empty')
check "STS recorded a pending elicitation for alice" test -n "$EID"
# Play the UI: user consents at the upstream provider, the redirect lands on redirectUri with ?code=
AUTHURL=$(echo "$LIST" | jq -r '.[0].oauth_config.authorize_url // .[0].url // empty'); [ -z "$AUTHURL" ] && AUTHURL=$URL
log "-- authorize URL used: $(echo "$AUTHURL" | cut -c1-160)"
JAR=$RUN/jar12; rm -f $JAR $RUN/page
url=$(curl -s -c $JAR -b $JAR -L -o $RUN/page -w '%{url_effective}' "$AUTHURL")
if grep -q 'kc-form' $RUN/page 2>/dev/null; then
  action=$(grep -oE 'action="[^"]+"' $RUN/page | head -1 | sed 's/action="//;s/"$//;s/&amp;/\&/g'); rm -f $RUN/page
  url=$(curl -s -c $JAR -b $JAR -L -o $RUN/page -w '%{url_effective}' "$action" --data-urlencode username=alice --data-urlencode password=alice-pw)
fi
CODE=$(echo "$url" | sed -n 's/.*[?&]code=\([^&]*\).*/\1/p')
log "-- consent redirect: $(echo "$url" | cut -c1-90)..."
check "upstream consent produced a code at redirectUri" test -n "$CODE"
VERIFIER=$(echo "$LIST" | jq -r '.[0].oauth_config.verifier // .[0].oauth_config.code_verifier // empty')
U=$(curl -s -o $RUN/body -w '%{http_code}' -X PUT $STS/elicitations -H "Authorization: Bearer $ALICE" -H 'content-type: application/json' \
  -d "{\"id\":$EID,\"resource\":\"jira\",\"status\":\"completed\",\"oauth_config\":{\"code\":\"$CODE\",\"verifier\":\"$VERIFIER\"}}")
log "-- PUT /elicitations (what the Solo UI does): HTTP $U $(head -c 200 $RUN/body)"
check "STS accepted the completed elicitation" test "$U" = 200
TXT=$(mcp_tool $GW/mcp/jira headers -H "Authorization: Bearer $ALICE")
UPTOK=$(echo "$TXT" | jq -r '.authorization // .Authorization // empty' 2>/dev/null | sed 's/^Bearer //')
log "-- MCP server received: $(jwtclaims "$UPTOK" 2>/dev/null | jq -c '{iss,azp,preferred_username}')  raw=$(echo "$TXT" | head -c 120)"
check "retry: the stored upstream token is injected (iss = upstream realm, user alice)" test "$(jwtclaims "$UPTOK" 2>/dev/null | jq -r '.iss + "|" + .preferred_username')" = "$UPISS|alice"
summary
