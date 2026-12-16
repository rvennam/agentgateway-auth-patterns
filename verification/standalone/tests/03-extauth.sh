#!/bin/bash
TEST_NAME=03-extauth; . "$(dirname "$0")/lib.sh"
C=$RUN/03.yaml
cat > $C <<Y
$ADMIN_CFG
binds:
- port: 13000
  listeners:
  - routes:
    - name: http-authz
      matches: [{path: {pathPrefix: /http/}}]
      policies:
        urlRewrite: {path: {prefix: /}}
        extAuthz:
          host: 127.0.0.1:18001
          protocol:
            http:
              path: '"/check"'               # CEL expression -> quoted string literal
              includeResponseHeaders: [Authorization, x-ext-user]
          includeRequestHeaders: [Authorization, x-ext-token]   # HTTP default is Authorization only
          failureMode: {denyWithStatus: 503}
      backends: [{host: 127.0.0.1:18000}]
    - name: grpc-authz
      matches: [{path: {pathPrefix: /grpc/}}]
      policies:
        urlRewrite: {path: {prefix: /}}
        extAuthz:
          host: 127.0.0.1:19000
          protocol:
            grpc:
              context: {environment: prod}    # sent as CheckRequest context_extensions
      backends: [{host: 127.0.0.1:18000}]
Y
gw_start $C
expect "HTTP: no token -> 403" 403 $GW/http/get
expect "HTTP: x-ext-token letmein -> 200" 200 -H 'x-ext-token: letmein' $GW/http/get
expect "HTTP: Authorization: Bearer letmein -> 200" 200 -H 'Authorization: Bearer letmein' $GW/http/get
expect_body "HTTP: auth-service headers copied onto the backend request" '"Authorization":\s*\[\s*"Bearer from-ext-authz".*"X-Ext-User":\s*\[\s*"alice@ext"' -H 'x-ext-token: letmein' $GW/http/headers
# ably7/grpc-ext-authz allows when the request carries "x-ext-authz: allow" (gRPC sends all headers by default)
expect "gRPC: no header -> 403" 403 $GW/grpc/get
expect "gRPC: x-ext-authz: allow -> 200" 200 -H 'x-ext-authz: allow' $GW/grpc/get
expect "gRPC: x-ext-authz: deny -> 403" 403 -H 'x-ext-authz: deny' $GW/grpc/get
summary
