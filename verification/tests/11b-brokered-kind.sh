#!/bin/bash
# Brokered OAuth issuer (downstream-only) on a disposable kind cluster, following the current Solo docs:
#   https://docs.solo.io/agentgateway/kubernetes/latest/documentation/mcp/elicitation/brokered/setup
# Self-contained: own Keycloak realm, own MCP server, and a client pod that drives the OAuth flow from inside
# the cluster (so the gateway and the IdP have one URL each that the client AND the controller can reach).
#
#   KUBECONFIG=<kind kubeconfig> ./11b-brokered-kind.sh [chart-version]
#
# Checks: issuer route forms (AgentgatewayBackend vs direct Service), no route -> 404,
#         EnterpriseAgentgatewayBackend vs AgentgatewayBackend as the MCP resource,
#         confidential vs public (PKCE-only, no secret) downstream IdP client.
set -u
VERSION=${1:-v2026.12.1}
NS=agentgateway-system
GATEWAY_NAME=${GATEWAY_NAME:-agentgateway-proxy}
GW_PORT=$(kubectl get svc -n $NS $GATEWAY_NAME -o jsonpath='{.spec.ports[0].port}')
GATEWAY_URL=http://$GATEWAY_NAME.$NS.svc.cluster.local:$GW_PORT
KEYCLOAK_URL=http://brokered-keycloak.$NS.svc.cluster.local:8080
KEYCLOAK_ISSUER=$KEYCLOAK_URL/realms/downstream-mcp
KEYCLOAK_JWKS_URI=$KEYCLOAK_ISSUER/protocol/openid-connect/certs
OUT="$(cd "$(dirname "$0")/.." && pwd)/results/11b-brokered-kind.txt"; : > "$OUT"
log() { echo "$*" | tee -a "$OUT"; }
log "chart=$VERSION gateway=$GATEWAY_URL idp=$KEYCLOAK_ISSUER"
log "controller image: $(kubectl get deploy enterprise-agentgateway -n $NS -o jsonpath='{.spec.template.spec.containers[0].image}')"

# ---------------------------------------------------------------- IdP, MCP server, client pod
kubectl apply -f - <<EOF >/dev/null
apiVersion: v1
kind: Service
metadata: {name: brokered-keycloak, namespace: $NS}
spec:
  selector: {app: brokered-keycloak}
  ports: [{name: http, port: 8080, targetPort: 8080}]
---
apiVersion: v1
kind: ConfigMap
metadata: {name: brokered-keycloak-realm, namespace: $NS}
data:
  downstream-mcp-realm.json: |
    {
      "realm": "downstream-mcp", "enabled": true, "sslRequired": "none",
      "clients": [
        {
          "clientId": "agw-issuer", "secret": "local-issuer-secret", "publicClient": false,
          "standardFlowEnabled": true, "directAccessGrantsEnabled": false,
          "redirectUris": ["$GATEWAY_URL/oauth-issuer/callback/downstream"],
          "protocolMappers": [{"name": "gateway-audience", "protocol": "openid-connect", "protocolMapper": "oidc-audience-mapper",
            "config": {"included.custom.audience": "agw-issuer", "access.token.claim": "true", "id.token.claim": "true"}}]
        },
        {
          "clientId": "agw-public", "publicClient": true,
          "standardFlowEnabled": true, "directAccessGrantsEnabled": false,
          "attributes": {"pkce.code.challenge.method": "S256"},
          "redirectUris": ["$GATEWAY_URL/oauth-issuer/callback/downstream"],
          "protocolMappers": [{"name": "gateway-audience", "protocol": "openid-connect", "protocolMapper": "oidc-audience-mapper",
            "config": {"included.custom.audience": "agw-issuer", "access.token.claim": "true", "id.token.claim": "true"}}]
        }
      ],
      "users": [{"username": "alice", "enabled": true, "email": "alice@example.com", "emailVerified": true,
        "firstName": "Alice", "lastName": "Example",
        "credentials": [{"type": "password", "value": "alice-password", "temporary": false}]}]
    }
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: brokered-keycloak, namespace: $NS}
spec:
  replicas: 1
  selector: {matchLabels: {app: brokered-keycloak}}
  template:
    metadata: {labels: {app: brokered-keycloak}}
    spec:
      containers:
        - name: keycloak
          image: ${KEYCLOAK_IMAGE:-quay.io/keycloak/keycloak:26.8.2}
          args: ["start-dev", "--import-realm"]
          env:
            - {name: KC_BOOTSTRAP_ADMIN_USERNAME, value: admin}
            - {name: KC_BOOTSTRAP_ADMIN_PASSWORD, value: admin}
            - {name: KC_HOSTNAME, value: "$KEYCLOAK_URL"}
          ports: [{containerPort: 8080}]
          readinessProbe:
            httpGet: {path: /realms/downstream-mcp/.well-known/openid-configuration, port: 8080}
            initialDelaySeconds: 10
            periodSeconds: 5
          volumeMounts: [{name: realm, mountPath: /opt/keycloak/data/import, readOnly: true}]
      volumes: [{name: realm, configMap: {name: brokered-keycloak-realm}}]
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: downstream-mcp, namespace: $NS}
spec:
  replicas: 1
  selector: {matchLabels: {app: downstream-mcp}}
  template:
    metadata: {labels: {app: downstream-mcp}}
    spec:
      containers:
        - name: everything
          image: node:22-alpine
          command: ["npx"]
          args: ["-y", "@modelcontextprotocol/server-everything", "streamableHttp"]
          env: [{name: HOST, value: "0.0.0.0"}]
          ports: [{containerPort: 3001}]
          readinessProbe: {tcpSocket: {port: 3001}, initialDelaySeconds: 5, periodSeconds: 5}
---
apiVersion: v1
kind: Service
metadata: {name: downstream-mcp, namespace: $NS}
spec:
  selector: {app: downstream-mcp}
  ports: [{name: mcp, port: 3001, targetPort: 3001}]
---
apiVersion: v1
kind: Pod
metadata: {name: oauth-client, namespace: $NS, labels: {app: oauth-client}}
spec:
  containers:
    - name: c
      image: alpine:3.20
      command: ["sh", "-c", "apk add --no-cache bash curl jq openssl >/dev/null 2>&1; touch /ready; sleep 86400"]
      readinessProbe: {exec: {command: ["test", "-f", "/ready"]}, periodSeconds: 3}
EOF
kubectl -n $NS rollout status deploy/brokered-keycloak --timeout=300s >/dev/null && log "keycloak ready"
kubectl -n $NS rollout status deploy/downstream-mcp --timeout=300s >/dev/null && log "mcp server ready"
kubectl -n $NS wait --for=condition=Ready pod/oauth-client --timeout=180s >/dev/null && log "client pod ready"

# ---------------------------------------------------------------- the OAuth client (runs inside the cluster)
kubectl -n $NS exec -i oauth-client -- sh -c 'cat > /flow.sh; chmod +x /flow.sh' <<'FLOW'
#!/bin/bash
# flow.sh <gateway_url> <resource_path>   -> prints one line per step, last line RESULT=PASS|FAIL
GW=$1; RP=$2
H=(-H 'content-type: application/json' -H 'accept: application/json, text/event-stream')
INIT='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}'
echo "  no token            : $(curl -s -o /dev/null -w '%{http_code}' -X POST "$GW$RP" "${H[@]}" -d "$INIT")"
echo "  protected-resource  : $(curl -s "$GW/.well-known/oauth-protected-resource$RP" | jq -c '{resource,authorization_servers}' 2>/dev/null)"
ASM=$(curl -s "$GW/.well-known/oauth-authorization-server$RP")
echo "  AS metadata         : $(echo "$ASM" | jq -c '{issuer,authorization_endpoint,token_endpoint,registration_endpoint}' 2>/dev/null)"
REG=$(echo "$ASM" | jq -r .registration_endpoint); AUTHZ=$(echo "$ASM" | jq -r .authorization_endpoint); TOKEN_EP=$(echo "$ASM" | jq -r .token_endpoint)
DCR=$(curl -s -X POST "$REG" -H 'content-type: application/json' -d '{"client_name":"inspector","redirect_uris":["http://localhost:6274/oauth/callback"],"grant_types":["authorization_code"],"response_types":["code"],"token_endpoint_auth_method":"none"}')
CID=$(echo "$DCR" | jq -r '.client_id // empty'); CSEC=$(echo "$DCR" | jq -r '.client_secret // empty')
echo "  /register           : client_id=$CID client_secret_returned=$([ -n "$CSEC" ] && echo yes || echo no) $(echo "$DCR" | jq -c '{error,error_description}|with_entries(select(.value!=null))' 2>/dev/null)"
VER=$(openssl rand -base64 48 | tr -d '=+/' | cut -c1-64); CH=$(printf '%s' "$VER" | openssl dgst -sha256 -binary | openssl base64 -A | tr '+/' '-_' | tr -d '=')
RES=$(jq -rn --arg v "$GW$RP" '$v|@uri'); JAR=$(mktemp)
L1=$(curl -s -c $JAR -b $JAR -o /tmp/a.body -w '%{http_code} %{redirect_url}' "$AUTHZ?client_id=$CID&response_type=code&redirect_uri=http%3A%2F%2Flocalhost%3A6274%2Foauth%2Fcallback&scope=openid&code_challenge=$CH&code_challenge_method=S256&state=xyz&resource=$RES")
IDP=${L1#* }
echo "  /authorize          : ${L1%% *} -> $(echo "$IDP" | cut -c1-70)  pkce_sent_to_idp=$(echo "$IDP" | grep -q 'code_challenge=' && echo yes || echo no)"
if [ "${L1%% *}" != 302 ]; then echo "  /authorize body     : $(head -c 300 /tmp/a.body | tr '\n' ' ')"; echo "RESULT=FAIL(authorize)"; exit 0; fi
LOGIN=$(curl -s -c $JAR -b $JAR -L "$IDP"); ACTION=$(echo "$LOGIN" | grep -oE 'action="[^"]+"' | head -1 | sed 's/action="//;s/"$//' | sed 's/&amp;/\&/g')
if [ -z "$ACTION" ]; then echo "  IdP login page      : none ($(echo "$LOGIN" | grep -oiE 'Missing parameter[^<]{0,60}|Invalid parameter[^<]{0,60}|error[^<]{0,80}' | head -1))"; echo "RESULT=FAIL(idp)"; exit 0; fi
CB=$(curl -s -c $JAR -b $JAR -o /dev/null -w '%{redirect_url}' -X POST "$ACTION" --data-urlencode username=alice --data-urlencode password=alice-password)
echo "  IdP redirects to    : $(echo "$CB" | cut -c1-110 | sed 's/?.*/?code=.../')"
NEXT=$CB; N=""
for i in 1 2 3 4; do R=$(curl -s -c $JAR -b $JAR -o /tmp/b.body -w '%{http_code} %{redirect_url}' "$NEXT"); C=${R%% *}; N=${R#* }
  echo "  callback hop $i      : $C -> $(echo "$N" | sed 's/?.*//')"
  echo "$N" | grep -q 'localhost:6274' && break
  [ "$C" != 302 ] && { echo "  body                : $(head -c 200 /tmp/b.body | tr '\n' ' ')"; break; }
  NEXT=$N; done
CODE=$(echo "$N" | sed -n 's/.*[?&]code=\([^&]*\).*/\1/p')
TOK=$(curl -s -X POST "$TOKEN_EP" -d grant_type=authorization_code -d "client_id=$CID" ${CSEC:+-d "client_secret=$CSEC"} -d "code=$CODE" -d "code_verifier=$VER" --data-urlencode redirect_uri=http://localhost:6274/oauth/callback)
AT=$(echo "$TOK" | jq -r '.access_token // empty')
echo "  /token              : $(echo "$TOK" | jq -c '{token_type,expires_in,has_refresh:(.refresh_token!=null),error,error_description}|with_entries(select(.value!=null))' 2>/dev/null)"
[ -z "$AT" ] && { echo "RESULT=FAIL(token)"; exit 0; }
P=$(echo "$AT" | cut -d. -f2 | tr '_-' '/+'); while [ $(( ${#P} % 4 )) -ne 0 ]; do P="$P="; done
echo "  token claims        : $(echo "$P" | base64 -d 2>/dev/null | jq -c '{iss,aud,azp,preferred_username}')"
MC=$(curl -s -o /tmp/m.body -w '%{http_code}' -X POST "$GW$RP" "${H[@]}" -H "Authorization: Bearer $AT" -d "$INIT")
echo "  MCP initialize      : $MC $(sed 's/^data: //' /tmp/m.body | grep -o '"serverInfo":{[^}]*}' | head -1)"
[ "$MC" = 200 ] && echo "RESULT=PASS" || echo "RESULT=FAIL(mcp $MC)"
FLOW
PASS=0; FAIL=0
run_flow() { # <label> <resource_path> <expect PASS|FAIL>
  log ""; log "== $1"
  local o; o=$(kubectl -n $NS exec oauth-client -- bash /flow.sh "$GATEWAY_URL" "$2" 2>&1); log "$o"
  local r; r=$(echo "$o" | grep '^RESULT=' | tail -1)
  if { [ "$3" = PASS ] && [ "$r" = "RESULT=PASS" ]; } || { [ "$3" = FAIL ] && [ "$r" != "RESULT=PASS" ]; }; then PASS=$((PASS+1)); log "   -> as expected ($3)"; else FAIL=$((FAIL+1)); log "   -> UNEXPECTED (wanted $3, got $r)"; fi
}

# ---------------------------------------------------------------- issuer on the controller (Helm)
helm_issuer() { # <client_id> <client_secret or empty>
  local secret_line=""; [ -n "$2" ] && secret_line="\"client_secret\": \"$2\","
  helm get values enterprise-agentgateway -n $NS -o yaml > /tmp/agw-values.yaml
  cat > /tmp/agw-brokered-values.yaml <<EOF
tokenExchange:
  enabled: true
  issuer: "$GATEWAY_URL/oauth-issuer"
  subjectValidators:
    - validatorType: remote
      issuer: "$KEYCLOAK_ISSUER"
      remoteConfig: {url: "$KEYCLOAK_JWKS_URI"}
  actorValidators:
    - validatorType: k8s
  apiValidators:
    - validatorType: remote
      issuer: "$KEYCLOAK_ISSUER"
      remoteConfig: {url: "$KEYCLOAK_JWKS_URI"}
  maintenance: {enabled: true}
controller:
  extraEnv:
    KGW_OAUTH_ISSUER_CONFIG: |
      {
        "downstream_server": {
          "name": "keycloak",
          "client_id": "$1",
          $secret_line
          "authorize_url": "$KEYCLOAK_ISSUER/protocol/openid-connect/auth",
          "token_url": "$KEYCLOAK_ISSUER/protocol/openid-connect/token",
          "scopes": ["openid", "profile"]
        },
        "gateway_config": {"base_url": "$GATEWAY_URL/oauth-issuer"},
        "incoming_clients": {"allowed_redirect_uris": ["http://localhost:6274/oauth/callback", "http://localhost:6274/oauth/callback/debug"]}
      }
EOF
  helm upgrade enterprise-agentgateway oci://us-docker.pkg.dev/solo-public/enterprise-agentgateway/charts/enterprise-agentgateway \
    -n $NS --version "$VERSION" -f /tmp/agw-values.yaml -f /tmp/agw-brokered-values.yaml >/dev/null 2>/tmp/helm.err || { log "helm upgrade failed: $(tail -3 /tmp/helm.err)"; }
  kubectl -n $NS rollout status deploy/enterprise-agentgateway --timeout=240s >/dev/null
  sleep 8
  log "issuer configured: downstream client_id=$1 secret=$([ -n "$2" ] && echo yes || echo none)"
}
helm_issuer agw-issuer local-issuer-secret

# ---------------------------------------------------------------- routes and MCP resources
route_issuer() { # backend | service | none
  kubectl -n $NS delete httproute oauth-issuer --ignore-not-found >/dev/null
  case $1 in
    backend) kubectl apply -f - <<EOF >/dev/null
apiVersion: agentgateway.dev/v1alpha1
kind: AgentgatewayBackend
metadata: {name: oauth-issuer-backend, namespace: $NS}
spec:
  static: {host: enterprise-agentgateway.$NS.svc.cluster.local, port: 7777}
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata: {name: oauth-issuer, namespace: $NS}
spec:
  parentRefs: [{name: $GATEWAY_NAME}]
  rules:
    - matches: [{path: {type: PathPrefix, value: /oauth-issuer}}]
      backendRefs: [{group: agentgateway.dev, kind: AgentgatewayBackend, name: oauth-issuer-backend}]
EOF
    ;;
    service) kubectl apply -f - <<EOF >/dev/null
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata: {name: oauth-issuer, namespace: $NS}
spec:
  parentRefs: [{name: $GATEWAY_NAME}]
  rules:
    - matches: [{path: {type: PathPrefix, value: /oauth-issuer}}]
      backendRefs: [{name: enterprise-agentgateway, port: 7777}]
EOF
    ;;
  esac
  sleep 6
}
mcp_resource() { # <name> <path> <kind> <apiGroup>
  kubectl apply -f - <<EOF >/dev/null
apiVersion: $4/v1alpha1
kind: $3
metadata: {name: $1, namespace: $NS}
spec:
  mcp:
    targets:
      - name: everything
        static: {host: downstream-mcp.$NS.svc.cluster.local, port: 3001, path: /mcp, protocol: StreamableHTTP}
  policies:
    mcp:
      authentication:
        mode: Strict
        issuer: "$KEYCLOAK_ISSUER"
        audiences: [agw-issuer]
        jwks:
          backendRef: {group: agentgateway.dev, kind: AgentgatewayBackend, name: keycloak-jwks}
          cacheDuration: 5m
          jwksPath: /realms/downstream-mcp/protocol/openid-connect/certs
        resourceMetadata:
          agentgateway.dev/issuer-proxy: "http://enterprise-agentgateway.$NS.svc.cluster.local:7777/oauth-issuer"
          resource: "$GATEWAY_URL$2"
          authorizationServers: ["$GATEWAY_URL$2"]
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata: {name: $1, namespace: $NS}
spec:
  parentRefs: [{name: $GATEWAY_NAME}]
  rules:
    - matches:
        - {path: {type: PathPrefix, value: $2}}
        - {path: {type: Exact, value: /.well-known/oauth-protected-resource$2}}
        - {path: {type: Exact, value: /.well-known/oauth-authorization-server$2}}
      backendRefs: [{group: $4, kind: $3, name: $1}]
EOF
}
kubectl apply -f - <<EOF >/dev/null
apiVersion: agentgateway.dev/v1alpha1
kind: AgentgatewayBackend
metadata: {name: keycloak-jwks, namespace: $NS}
spec:
  static: {host: brokered-keycloak.$NS.svc.cluster.local, port: 8080}
EOF
mcp_resource downstream-mcp /mcp EnterpriseAgentgatewayBackend enterpriseagentgateway.solo.io
mcp_resource oss-mcp /mcp-oss AgentgatewayBackend agentgateway.dev

# ---------------------------------------------------------------- checks
route_issuer none
log ""; log "== no /oauth-issuer route"
c=$(kubectl -n $NS exec oauth-client -- curl -s -o /dev/null -w '%{http_code}' "$GATEWAY_URL/oauth-issuer/callback/downstream?code=x&state=y")
log "  GET /oauth-issuer/callback/downstream -> $c"; [ "$c" = 404 ] && PASS=$((PASS+1)) || FAIL=$((FAIL+1))

route_issuer backend
log ""; log "== issuer metadata through the gateway (AgentgatewayBackend route)"
log "  $(kubectl -n $NS exec oauth-client -- curl -s "$GATEWAY_URL/oauth-issuer/.well-known/oauth-authorization-server" | jq -c '{authorization_endpoint,token_endpoint,registration_endpoint}')"
run_flow "A. route via AgentgatewayBackend + EnterpriseAgentgatewayBackend resource + confidential IdP client" /mcp PASS
run_flow "B. same issuer, MCP resource declared on a plain AgentgatewayBackend" /mcp-oss FAIL

route_issuer service
run_flow "C. route via direct Service backendRef (same namespace as the controller)" /mcp PASS

route_issuer backend
helm_issuer agw-public ""
run_flow "D. PUBLIC downstream IdP client: no secret, IdP requires PKCE S256" /mcp PASS

log ""; log "== 11b-brokered-kind ($VERSION): PASS=$PASS FAIL=$FAIL"
