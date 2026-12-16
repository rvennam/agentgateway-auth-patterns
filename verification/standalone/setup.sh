#!/bin/bash
# Local test infrastructure for the standalone (non-Kubernetes) auth-pattern checks.
# Everything listens on 127.0.0.1; the gateway under test runs on the host.
#
#   :18080  Keycloak 26.5.2 (relative path /keycloak; realms authtest + upstream)
#   :18000  go-httpbin (echoes request headers)
#   :18443  nginx HTTPS backend (cert signed by certs/upstream-ca)
#   :19000  gRPC ext_authz server (ably7/grpc-ext-authz)
#   :18001  HTTP ext_authz server (servers/http_ext_authz.py)
#   :13001  MCP echo server (servers/mcp_echo.py, returns request headers from tools/call)
#   :13002  MCP server-everything (streamable HTTP)
set -euo pipefail
S="$(cd "$(dirname "$0")" && pwd)"
C=$S/certs; mkdir -p "$C" "$S/run"

# --- TLS material: client CA + client certs (inbound mTLS), server cert for the gateway,
#     upstream CA + upstream server cert (BackendTLS)
if [ ! -f "$C/client-ca.crt" ]; then
  cd "$C"
  for ca in client-ca rogue-ca upstream-ca; do
    openssl req -x509 -newkey rsa:2048 -nodes -days 365 -subj "/CN=$ca" -keyout $ca.key -out $ca.crt 2>/dev/null
  done
  sign() { # sign <name> <ca> <san>
    openssl req -newkey rsa:2048 -nodes -subj "/CN=$1" -keyout $1.key -out $1.csr 2>/dev/null
    printf "subjectAltName=%s\n" "$3" > $1.ext
    openssl x509 -req -in $1.csr -CA $2.crt -CAkey $2.key -CAcreateserial -days 365 -extfile $1.ext -out $1.crt 2>/dev/null
  }
  sign gateway client-ca "DNS:localhost,IP:127.0.0.1"           # gateway's own server cert (any CA works)
  sign client client-ca "DNS:client.example,URI:spiffe://example/client"
  sign rogue rogue-ca "DNS:rogue.example"
  sign upstream upstream-ca "DNS:api.upstream.example,DNS:localhost,IP:127.0.0.1"
  cd - >/dev/null
fi

# RSA signing key for the standalone STS (entSts.privateKeyPath)
[ -f "$C/sts-signing.pem" ] || openssl genrsa -out "$C/sts-signing.pem" 2048 2>/dev/null

cat > "$S/run/nginx.conf" <<'N'
server {
  listen 8443 ssl;
  ssl_certificate /tls/upstream.crt;
  ssl_certificate_key /tls/upstream.key;
  location / { default_type application/json; return 200 '{"tls":"ok","host":"$host","authorization":"$http_authorization"}'; }
}
N

run() { # run <name> docker-args...
  local n=$1; shift
  docker rm -f "$n" >/dev/null 2>&1 || true
  docker run -d --name "$n" "$@" >/dev/null && echo "started $n"
}
run agwsa-keycloak -p 127.0.0.1:18080:8080 \
  -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD=authtest-Adm1n-9f3c7b \
  quay.io/keycloak/keycloak:26.5.2 start-dev --http-relative-path=/keycloak --hostname=http://localhost:18080/keycloak
run agwsa-httpbin -p 127.0.0.1:18000:8080 mccutchen/go-httpbin:v2.15.0
run agwsa-grpc-extauthz -p 127.0.0.1:19000:9000 -e PORT=9000 ably7/grpc-ext-authz:latest
run agwsa-nginx-tls -p 127.0.0.1:18443:8443 -v "$S/run/nginx.conf:/etc/nginx/conf.d/default.conf:ro" -v "$C:/tls:ro" nginx:1.27-alpine

# --- host processes
bg() { # bg <name> cmd...
  local n=$1; shift
  [ -f "$S/run/$n.pid" ] && kill "$(cat "$S/run/$n.pid")" 2>/dev/null || true
  nohup "$@" > "$S/run/$n.log" 2>&1 & echo $! > "$S/run/$n.pid"; echo "started $n (pid $!)"
}
bg http-ext-authz python3 -I "$S/servers/http_ext_authz.py" 18001
bg mcp-echo python3 -I "$S/servers/mcp_echo.py" 13001
bg mcp-everything env PORT=13002 npx -y @modelcontextprotocol/server-everything streamableHttp

echo -n "waiting for keycloak"; until curl -sf http://localhost:18080/keycloak/realms/master >/dev/null; do echo -n .; sleep 3; done; echo
if ! curl -sf http://localhost:18080/keycloak/realms/authtest >/dev/null; then
  python3 -I "$S/../tests/keycloak-setup.py"
  python3 -I "$S/servers/keycloak-token-exchange.py"   # client authtest-mcp with standard token exchange
fi
echo "infra ready"
