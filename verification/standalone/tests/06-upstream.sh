#!/bin/bash
TEST_NAME=06-upstream; . "$(dirname "$0")/lib.sh"
C=$RUN/06.yaml
echo -n 'sk-shared-from-file' > $RUN/upstream-key
JW="jwks: {file: $V/keys/jwks.json}"
cat > $C <<Y
$ADMIN_CFG
binds:
- port: 13000
  listeners:
  - routes:
    - name: jwt-only
      matches: [{path: {pathPrefix: /jwtonly/}}]
      policies:
        urlRewrite: {path: {prefix: /}}
        jwtAuth: {issuer: https://authtest.example, audiences: [authtest], $JW}
      backends: [{host: 127.0.0.1:18000}]
    - name: passthrough
      matches: [{path: {pathPrefix: /passthrough/}}]
      policies:
        urlRewrite: {path: {prefix: /}}
        jwtAuth: {mode: strict, issuer: https://authtest.example, audiences: [authtest], $JW}
        backendAuth:
          passthrough: {}
      backends: [{host: 127.0.0.1:18000}]
    - name: static-inline
      matches: [{path: {pathPrefix: /static/}}]
      policies:
        urlRewrite: {path: {prefix: /}}
        jwtAuth: {issuer: https://authtest.example, audiences: [authtest], $JW}
        backendAuth:
          key: sk-shared-inline              # bare value; the gateway adds "Bearer "
      backends: [{host: 127.0.0.1:18000}]
    - name: static-file
      matches: [{path: {pathPrefix: /staticfile/}}]
      policies:
        urlRewrite: {path: {prefix: /}}
        jwtAuth: {issuer: https://authtest.example, audiences: [authtest], $JW}
        backendAuth:
          key:
            value: {file: $RUN/upstream-key}
      backends: [{host: 127.0.0.1:18000}]
    - name: static-header
      matches: [{path: {pathPrefix: /staticheader/}}]
      policies:
        urlRewrite: {path: {prefix: /}}
        backendAuth:
          key:
            value: k-upstream-123
            location: {header: {name: x-api-key}}
      backends: [{host: 127.0.0.1:18000}]
    - name: claim-map
      matches: [{path: {pathPrefix: /claim/}}]
      policies:
        urlRewrite: {path: {prefix: /}}
        jwtAuth: {issuer: https://authtest.example, audiences: [authtest], $JW}
        transformations:
          request:
            set:
              Authorization: |
                "Bearer " + (
                  !has(jwt.tier) ? "free-key" :
                  jwt.tier == "paid" ? "paid-key" :
                  jwt.tier == "internal" ? "internal-key" :
                  "free-key"
                )
      backends: [{host: 127.0.0.1:18000}]
    - name: static-prefixed
      matches: [{path: {pathPrefix: /staticprefixed/}}]
      policies:
        urlRewrite: {path: {prefix: /}}
        backendAuth: {key: "Bearer sk-prefixed"}
      backends: [{host: 127.0.0.1:18000}]
    - name: claim-map-backendauth
      matches: [{path: {pathPrefix: /claimkey/}}]
      policies:
        urlRewrite: {path: {prefix: /}}
        jwtAuth: {issuer: https://authtest.example, audiences: [authtest], $JW}
        backendAuth:
          key:
            expression: 'jwt.tier == "paid" ? "paid-key" : "free-key"'
      backends: [{host: 127.0.0.1:18000}]
Y
gw_start $C
T=$(mint '{"sub":"alice","tier":"paid"}')
check "jwtAuth alone strips the JWT before the backend" test "$(backend_auth -H "Authorization: Bearer $T" $GW/jwtonly/get)" = "<none>"
check "passthrough: backend receives the original JWT" test "$(backend_auth -H "Authorization: Bearer $T" $GW/passthrough/get)" = "Bearer $T"
expect "passthrough (mode: strict): no token -> 401 at the gateway" 401 $GW/passthrough/get
expect "jwtAuth with no mode set: no token -> 200 (standalone default is optional)" 200 $GW/jwtonly/get
P=$(backend_auth $GW/staticprefixed/get); log "-- key: 'Bearer sk-prefixed' reaches the backend as: $P"
check "backendAuth.key adds Bearer itself: a 'Bearer sk-' value double-prefixes" test "$P" = "Bearer Bearer sk-prefixed"
check "static inline key replaces the user JWT" test "$(backend_auth -H "Authorization: Bearer $T" $GW/static/get)" = "Bearer sk-shared-inline"
check "static key from file" test "$(backend_auth -H "Authorization: Bearer $T" $GW/staticfile/get)" = "Bearer sk-shared-from-file"
expect_body "static key in x-api-key header (raw value)" '"X-Api-Key":\s*\[\s*"k-upstream-123"' $GW/staticheader/headers
for tier in paid free internal; do
  check "claim map (transformation): tier=$tier" test "$(backend_auth -H "Authorization: Bearer $(mint "{\"tier\":\"$tier\"}")" $GW/claim/get)" = "Bearer $tier-key"
done
check "claim map (transformation): no tier claim -> free-key via has()" test "$(backend_auth -H "Authorization: Bearer $(mint '{}')" $GW/claim/get)" = "Bearer free-key"
check "claim map (backendAuth.key.expression): tier=paid" test "$(backend_auth -H "Authorization: Bearer $T" $GW/claimkey/get)" = "Bearer paid-key"
check "claim map (backendAuth.key.expression): tier=free" test "$(backend_auth -H "Authorization: Bearer $(mint '{"tier":"free"}')" $GW/claimkey/get)" = "Bearer free-key"
summary
