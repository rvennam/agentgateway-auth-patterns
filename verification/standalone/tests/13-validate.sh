#!/bin/bash
# Shapes we could not run live (no Entra / Auth0 / Okta tenant), checked with --validate-only,
# plus Kubernetes field names that must NOT be accepted by the standalone schema.
TEST_NAME=13-validate; . "$(dirname "$0")/lib.sh"
F=$RUN/13.yaml; echo -n not-a-real-secret > $RUN/entra-secret
JW="jwks: {file: $V/keys/jwks.json}"     # avoid a network fetch at validation time
route() { cat > $F <<Y
binds:
- port: 13000
  listeners:
  - routes:
    - matches: [{path: {pathPrefix: /}}]
      policies:
$1
      backends: [{host: 127.0.0.1:18000}]
Y
}
route "        jwtAuth: {mode: strict, issuer: https://login.microsoftonline.com/TENANT/v2.0, audiences: [api://GATEWAY-APP], $JW}
        backendAuth:
          oauthTokenExchange:                 # Entra on-behalf-of = RFC 7523 jwt-bearer + requested_token_use
            host: login.microsoftonline.com:443
            path: /TENANT/oauth2/v2.0/token
            policies: {backendTLS: {}}
            grantType: jwtBearer
            subjectToken: {source: {expression: jwt.rawToken.unredacted()}}
            scopes: [https://graph.microsoft.com/.default]
            clientAuth: {clientId: GATEWAY-APP, clientSecret: {file: $RUN/entra-secret}, method: clientSecretPost}
            additionalParams:
              requested_token_use: '\"on_behalf_of\"'"
gw_accepts "Entra OBO via oauthTokenExchange grantType jwtBearer" $F
for p in auth0 okta entra descope authentik; do
  route "        mcpAuthentication:
          mode: strict
          issuer: https://idp.example/
          audiences: [mcp]
          $JW
          provider: {$p: {}}
          $( [ $p = entra -o $p = authentik ] && echo 'clientId: pre-registered-client' )
          resourceMetadata: {resource: http://127.0.0.1:13000/mcp}"
  gw_accepts "mcpAuthentication provider: {$p: {}}" $F
done
route "        mcpAuthentication: {issuer: https://idp.example/, $JW, provider: Keycloak}"
gw_rejects "mcpAuthentication provider as a K8s-style string (Keycloak)" $F
route "        jwtAuthentication: {mode: Strict, providers: [{issuer: x, $JW}]}"
gw_rejects "K8s field name jwtAuthentication (standalone: jwtAuth)" $F
route "        apiKeyAuthentication: {mode: Strict}"
gw_rejects "K8s field name apiKeyAuthentication (standalone: apiKey)" $F
route "        jwtAuth: {mode: Strict, issuer: x, $JW}"
gw_rejects "K8s-cased enum mode: Strict (standalone: strict)" $F
route "        extAuthz: {host: 127.0.0.1:18001, protocol: {grpc: {contextExtensions: {a: b}}}}"
gw_rejects "K8s field grpc.contextExtensions (standalone: grpc.context)" $F
route "        backendAuth: {secretRef: {name: x}}"
gw_rejects "K8s backendAuth.secretRef (standalone: key / key.value.file)" $F
route "        oidc: {issuer: https://idp.example, clientId: a, clientSecret: b, redirectURI: http://127.0.0.1:13000/oauth/callback, discovery: {file: /dev/null}}"
log "-- oidc without OIDC_COOKIE_SECRET: $(env -u OIDC_COOKIE_SECRET "$AGW_BIN" -f $F --validate-only 2>&1 | tail -1 | head -c 200)"
summary
