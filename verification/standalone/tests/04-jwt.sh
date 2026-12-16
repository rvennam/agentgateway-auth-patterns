#!/bin/bash
TEST_NAME=04-jwt; . "$(dirname "$0")/lib.sh"
C=$RUN/04.yaml
JWKS_INLINE=$(cat $V/keys/jwks.json)
cat > $C <<Y
$ADMIN_CFG
binds:
- port: 13000
  listeners:
  - routes:
    - name: single
      matches: [{path: {pathPrefix: /single/}}]
      policies:
        urlRewrite: {path: {prefix: /}}
        jwtAuth:
          mode: strict
          issuer: $ISS
          audiences: [authtest-mcp]
          jwks:
            url: $ISS/protocol/openid-connect/certs
      backends: [{host: 127.0.0.1:18000}]
    - name: multi
      matches: [{path: {pathPrefix: /multi/}}]
      policies:
        urlRewrite: {path: {prefix: /}}
        jwtAuth:
          mode: strict
          providers:
          - issuer: https://authtest.example
            audiences: [authtest]
            jwks: '$JWKS_INLINE'
          - issuer: $ISS
            audiences: [authtest-mcp]
            jwks: {url: $ISS/protocol/openid-connect/certs}
        authorization:
          rules:
          - allow: 'jwt.sub == "agent-service" || jwt.tier == "paid"'
      backends: [{host: 127.0.0.1:18000}]
    - name: preserve
      matches: [{path: {pathPrefix: /preserve/}}]
      policies:
        urlRewrite: {path: {prefix: /}}
        jwtAuth:
          issuer: https://authtest.example
          audiences: [authtest]
          jwks: {file: $V/keys/jwks.json}
          preserveToken: true
      backends: [{host: 127.0.0.1:18000}]
Y
gw_start $C
ALICE=$(kctoken alice); BOB=$(kctoken bob)
expect "remote JWKS: no token -> 401" 401 $GW/single/get
expect "remote JWKS: garbage -> 401" 401 -H 'Authorization: Bearer abc.def.ghi' $GW/single/get
expect "remote JWKS: Keycloak alice -> 200" 200 -H "Authorization: Bearer $ALICE" $GW/single/get
log "-- Authorization at backend (default strips JWT): $(backend_auth -H "Authorization: Bearer $ALICE" $GW/single/get)"
expect "remote JWKS: wrong audience (minted, other issuer) -> 401" 401 -H "Authorization: Bearer $(mint '{"aud":"other"}')" $GW/single/get
expect "multi: inline JWKS, sub=agent-service -> 200" 200 -H "Authorization: Bearer $(mint '{"sub":"agent-service"}')" $GW/multi/get
expect "multi: inline JWKS, sub=someone -> 403 (CEL)" 403 -H "Authorization: Bearer $(mint '{"sub":"someone"}')" $GW/multi/get
expect "multi: inline JWKS, expired -> 401" 401 -H "Authorization: Bearer $(mint '{"sub":"agent-service"}' -120)" $GW/multi/get
expect "multi: Keycloak alice (tier=paid) -> 200" 200 -H "Authorization: Bearer $ALICE" $GW/multi/get
expect "multi: Keycloak bob (tier=free) -> 403 (CEL)" 403 -H "Authorization: Bearer $BOB" $GW/multi/get
T=$(mint '{"sub":"x"}')
expect "file JWKS + preserveToken -> 200" 200 -H "Authorization: Bearer $T" $GW/preserve/get
check "preserveToken forwards the original JWT to the backend" test "$(backend_auth -H "Authorization: Bearer $T" $GW/preserve/get)" = "Bearer $T"
summary
