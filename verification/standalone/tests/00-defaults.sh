#!/bin/bash
# What each inbound auth policy does when `mode` is omitted.
TEST_NAME=00-defaults; . "$(dirname "$0")/lib.sh"
C=$RUN/00.yaml
cat > $C <<Y
$ADMIN_CFG
binds:
- port: 13000
  listeners:
  - routes:
    - matches: [{path: {pathPrefix: /jwt/}}]
      policies:
        urlRewrite: {path: {prefix: /}}
        jwtAuth: {issuer: https://authtest.example, audiences: [authtest], jwks: {file: $V/keys/jwks.json}}
      backends: [{host: 127.0.0.1:18000}]
    - matches: [{path: {pathPrefix: /apikey/}}]
      policies:
        urlRewrite: {path: {prefix: /}}
        apiKey: {keys: [{key: k-1}]}
      backends: [{host: 127.0.0.1:18000}]
    - matches: [{path: {pathPrefix: /basic/}}]
      policies:
        urlRewrite: {path: {prefix: /}}
        basicAuth: {htpasswd: {file: $RUN/htpasswd}}
      backends: [{host: 127.0.0.1:18000}]
    - matches: [{path: {pathPrefix: /mcp}}]
      policies:
        mcpAuthentication:
          issuer: $ISS
          jwks: {url: $ISS/protocol/openid-connect/certs}
          resourceMetadata: {resource: http://127.0.0.1:13000/mcp}
      backends:
      - mcp: {targets: [{name: everything, mcp: {host: 127.0.0.1, port: 13002, path: /mcp}}]}
Y
[ -f $RUN/htpasswd ] || htpasswd -cbm $RUN/htpasswd alice alice-pw 2>/dev/null
gw_start $C
INIT='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"c","version":"1"}}}'
for p in jwt apikey basic; do
  log "-- $p, no mode, no credential: $(curl -s -o /dev/null -w '%{http_code}' $GW/$p/get)   bad credential: $(curl -s -o /dev/null -w '%{http_code}' -H 'Authorization: Bearer junk' $GW/$p/get)"
done
log "-- mcpAuthentication, no mode, no token: $(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'content-type: application/json' -H 'accept: application/json, text/event-stream' -d "$INIT" $GW/mcp)"
expect "jwtAuth without mode admits a request with no token (default optional)" 200 $GW/jwt/get
expect "apiKey without mode admits a request with no key (default optional)" 200 $GW/apikey/get
expect "basicAuth without mode admits a request with no credentials (default optional)" 200 $GW/basic/get
expect "mcpAuthentication without mode rejects a request with no token" 401 -X POST -H "content-type: application/json" -H "accept: application/json, text/event-stream" -d "$INIT" $GW/mcp
summary
