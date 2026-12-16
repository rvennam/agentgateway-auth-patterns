#!/bin/bash
TEST_NAME=05-tls; . "$(dirname "$0")/lib.sh"
C=$RUN/05.yaml; CT=$S/certs
GWS=https://localhost:13443
cat > $C <<Y
$ADMIN_CFG
binds:
- port: 13443
  listeners:
  - protocol: HTTPS
    tls:
      cert: $CT/gateway.crt
      key: $CT/gateway.key
      root: $CT/client-ca.crt          # setting root turns on client-cert validation (mTLS)
    routes:
    - matches: [{path: {pathPrefix: /}}]
      backends: [{host: 127.0.0.1:18000}]
- port: 13000
  listeners:
  - routes:
    - name: backend-tls
      matches: [{path: {pathPrefix: /tls/}}]
      policies:
        backendTLS:
          root: $CT/upstream-ca.crt
          hostname: api.upstream.example
      backends: [{host: 127.0.0.1:18443}]
    - name: backend-tls-wrong-ca
      matches: [{path: {pathPrefix: /wrongca/}}]
      policies:
        backendTLS:
          root: $CT/client-ca.crt
      backends: [{host: 127.0.0.1:18443}]
    - name: backend-tls-insecure
      matches: [{path: {pathPrefix: /insecure/}}]
      policies:
        backendTLS: {insecure: true}
      backends: [{host: 127.0.0.1:18443}]
    - name: backend-tls-sysroots
      matches: [{path: {pathPrefix: /public/}}]
      policies:
        urlRewrite: {path: {prefix: /}}
        backendTLS: {}                  # empty = system roots, SNI from the host
        requestHeaderModifier: {set: {host: httpbin.org}}
      backends: [{host: httpbin.org:443}]
Y
gw_start $C
expect "mTLS: no client cert -> handshake refused (000)" 000 --cacert $CT/client-ca.crt $GWS/get
expect "mTLS: cert from untrusted CA -> refused (000)" 000 --cacert $CT/client-ca.crt --cert $CT/rogue.crt --key $CT/rogue.key $GWS/get
expect "mTLS: CA-signed client cert -> 200" 200 --cacert $CT/client-ca.crt --cert $CT/client.crt --key $CT/client.key $GWS/get
expect_nobody "client cert identity not forwarded as a header by default" 'client.example|spiffe|x-forwarded-client' --cacert $CT/client-ca.crt --cert $CT/client.crt --key $CT/client.key $GWS/headers
expect "backendTLS root+hostname -> 200" 200 $GW/tls/x
expect_body "backend saw TLS" '"tls":"ok"' $GW/tls/x
expect "backendTLS with wrong CA -> 503" 503 $GW/wrongca/x
log "-- wrong CA body: $(curl -s $GW/wrongca/x | head -c 200)"
expect "backendTLS insecure: true -> 200" 200 $GW/insecure/x
expect "backendTLS {} (system roots) to httpbin.org -> 200" 200 $GW/public/get

# server-only TLS (no root) accepts clients without a cert
cat > $C <<Y
$ADMIN_CFG
binds:
- port: 13443
  listeners:
  - protocol: HTTPS
    tls: {cert: $CT/gateway.crt, key: $CT/gateway.key}
    routes:
    - matches: [{path: {pathPrefix: /}}]
      backends: [{host: 127.0.0.1:18000}]
Y
gw_start $C
expect "one-way TLS (no root): no client cert -> 200" 200 --cacert $CT/client-ca.crt $GWS/get

# client-cert identity in CEL: authorize on the SPIFFE URI SAN and stamp the CN for the backend
cat > $C <<Y
$ADMIN_CFG
binds:
- port: 13443
  listeners:
  - protocol: HTTPS
    tls: {cert: $CT/gateway.crt, key: $CT/gateway.key, root: $CT/client-ca.crt}
    routes:
    - matches: [{path: {pathPrefix: /}}]
      policies:
        authorization:
          rules:
          - allow: 'source.spiffeId == "spiffe://example/client"'
        transformations:
          request:
            set:
              x-client-cn: source.subjectCn
      backends: [{host: 127.0.0.1:18000}]
Y
gw_start $C
expect "mTLS + CEL on source.spiffeId -> 200" 200 --cacert $CT/client-ca.crt --cert $CT/client.crt --key $CT/client.key $GWS/get
expect_body "source.subjectCn stamped into x-client-cn" '"X-Client-Cn":\s*\[\s*"client"' --cacert $CT/client-ca.crt --cert $CT/client.crt --key $CT/client.key $GWS/headers
summary
