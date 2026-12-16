#!/bin/bash
TEST_NAME=07-mcp-oauth; . "$(dirname "$0")/lib.sh"
C=$RUN/07.yaml
MCPINIT='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"authtest","version":"1"}}}'
H=(-H 'content-type: application/json' -H 'accept: application/json, text/event-stream')
write_cfg() { # write_cfg <target-yaml>
cat > $C <<Y
$ADMIN_CFG
binds:
- port: 13000
  listeners:
  - routes:
    - matches:
      - path: {exact: /mcp}
      - path: {exact: /.well-known/oauth-protected-resource/mcp}
      - path: {exact: /.well-known/oauth-authorization-server/mcp}
      - path: {exact: /.well-known/oauth-authorization-server/mcp/client-registration}   # DCR proxy
      policies:
        cors:                                   # browser MCP clients (MCP Inspector)
          allowOrigins: ["*"]
          allowHeaders: ["*"]
          exposeHeaders: [Mcp-Session-Id]
        mcpAuthentication:
          mode: strict
          issuer: $ISS
          audiences: [authtest-mcp]
          jwks: {url: $ISS/protocol/openid-connect/certs}
          provider: {keycloak: {}}
          resourceMetadata:
            resource: http://127.0.0.1:13000/mcp
            scopesSupported: [openid, profile, offline_access]
            bearerMethodsSupported: [header]
      backends:
      - mcp:
          targets:
$1
Y
}
run_flow() {
  expect "$1: initialize without token -> 401" 401 -X POST $GW/mcp "${H[@]}" -d "$MCPINIT"
  log "-- 401 WWW-Authenticate: $(curl -s -D - -o /dev/null -X POST $GW/mcp "${H[@]}" -d "$MCPINIT" | grep -i www-auth | tr -d '\r' | head -c 300)"
  PRM=$(curl -s $GW/.well-known/oauth-protected-resource/mcp); log "-- protected-resource: $(echo "$PRM" | jq -c . | head -c 400)"
  ASM=$(curl -s $GW/.well-known/oauth-authorization-server/mcp); log "-- auth-server metadata: $(echo "$ASM" | jq -c '{issuer, authorization_endpoint, token_endpoint, registration_endpoint}' | head -c 500)"
  REG=$(echo "$ASM" | jq -r .registration_endpoint)
  check "$1: registration_endpoint is the gateway's proxy" grep -q '^http://127.0.0.1:13000/' <<<"$REG"
  DCR=$(curl -s -X POST "$REG" -H 'content-type: application/json' -d '{"client_name":"authtest-mcp-client","redirect_uris":["http://localhost:6274/oauth/callback"],"grant_types":["authorization_code"],"response_types":["code"],"token_endpoint_auth_method":"none"}')
  CID=$(echo "$DCR" | jq -r .client_id); log "-- DCR -> client_id=$CID"
  check "$1: anonymous DCR returned a client_id" test -n "$CID" -a "$CID" != null
  AUTHZ=$(echo "$ASM" | jq -r .authorization_endpoint); TOKEN_EP=$(echo "$ASM" | jq -r .token_endpoint)
  VER=$(openssl rand -base64 48 | tr -d '=+/' | cut -c1-64); CH=$(printf '%s' "$VER" | openssl dgst -sha256 -binary | openssl base64 -A | tr '+/' '-_' | tr -d '=')
  JAR=$RUN/jar.$$; rm -f $JAR
  LOGIN=$(curl -s -c $JAR -b $JAR -L "$AUTHZ?client_id=$CID&response_type=code&redirect_uri=http%3A%2F%2Flocalhost%3A6274%2Foauth%2Fcallback&scope=openid&code_challenge=$CH&code_challenge_method=S256&state=xyz")
  ACTION=$(echo "$LOGIN" | grep -oE 'action="[^"]+"' | head -1 | sed 's/action="//;s/"$//;s/&amp;/\&/g')
  LOC=$(curl -s -c $JAR -b $JAR -o /dev/null -w '%{redirect_url}' -X POST "$ACTION" --data-urlencode username=alice --data-urlencode password=alice-pw)
  CODE=$(echo "$LOC" | sed -n 's/.*[?&]code=\([^&]*\).*/\1/p')
  AT=$(curl -s -X POST "$TOKEN_EP" -d grant_type=authorization_code -d "client_id=$CID" -d "code=$CODE" -d code_verifier=$VER --data-urlencode redirect_uri=http://localhost:6274/oauth/callback | jq -r .access_token)
  check "$1: auth-code + PKCE with the DCR client yields a token" test -n "$AT" -a "$AT" != null
  log "-- token claims: $(jwtclaims $AT | jq -c '{iss,aud,azp,preferred_username}')"
  expect "$1: initialize with DCR-client token -> 200" 200 -X POST $GW/mcp -H "Authorization: Bearer $AT" "${H[@]}" -d "$MCPINIT"
  expect "$1: token from another issuer -> 401" 401 -X POST $GW/mcp -H "Authorization: Bearer $(mint '{"sub":"x"}')" "${H[@]}" -d "$MCPINIT"
  rm -f $JAR
}
write_cfg '          - name: everything
            mcp: {host: 127.0.0.1, port: 13002, path: /mcp}'
gw_start $C; run_flow "streamable-HTTP target"
# Without the client-registration match (the shape in README.md's standalone block) DCR has no route
sed '/client-registration/d' $C > $RUN/07-nodcr.yaml; gw_start $RUN/07-nodcr.yaml
expect "without the .../client-registration match, the advertised DCR endpoint 404s" 404 -X POST -H 'content-type: application/json' -d '{}' $GW/.well-known/oauth-authorization-server/mcp/client-registration
expect_body "CORS preflight answered" 'access-control-allow-origin' -s -D - -o /dev/null -X OPTIONS -H 'Origin: http://localhost:6274' -H 'Access-Control-Request-Method: POST' $GW/mcp
# The README's standalone example: stdio target launched by the gateway
write_cfg '          - name: tools
            stdio:
              cmd: npx
              args: ["-y", "@modelcontextprotocol/server-everything"]'
gw_start $C; sleep 3; run_flow "stdio target (README example)"
summary
