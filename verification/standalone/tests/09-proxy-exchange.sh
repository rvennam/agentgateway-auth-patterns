#!/bin/bash
# Token exchange through the proxy.
#   OSS + Ent: backendAuth.oauthTokenExchange against an external RFC 8693 STS (Keycloak standard token exchange)
#   Ent:       backendAuth.oauthTokenExchange against the bundled Enterprise STS (impersonation, delegation)
#   Ent:       legacy backendAuth.tokenExchange {mode: exchangeOnly} with STS_URI
TEST_NAME=09-proxy-exchange; . "$(dirname "$0")/lib.sh"
C=$RUN/09.yaml
JWT_KC="jwtAuth: {mode: strict, issuer: $ISS, audiences: [authtest-mcp], jwks: {url: $ISS/protocol/openid-connect/certs}}"
ALLOW=""; [ $AGW_FLAVOR = ent ] && ALLOW="allowSubjectTokenFromClaims: true"
cat > $C <<Y
$ADMIN_CFG
binds:
- port: 13000
  listeners:
  - routes:
    # External STS (Keycloak). jwtAuth strips the bearer, so read the subject from the validated JWT via CEL.
    - name: kc-exchange
      matches: [{path: {pathPrefix: /kc/}}]
      policies:
        urlRewrite: {path: {prefix: /}}
        $JWT_KC
        backendAuth:
          oauthTokenExchange:
            host: localhost:18080
            path: /keycloak/realms/authtest/protocol/openid-connect/token
            subjectToken:
              source: {expression: jwt.rawToken.unredacted()}
              tokenType: urn:ietf:params:oauth:token-type:access_token
            audiences: [mcp-tool-server]
            clientAuth: {clientId: authtest-mcp, clientSecret: mcp-secret}
      backends: [{host: 127.0.0.1:18000}]
    # Same, but keep the bearer on the request (preserveToken) and use the default subject source
    - name: kc-exchange-preserve
      matches: [{path: {pathPrefix: /kcpreserve/}}]
      policies:
        urlRewrite: {path: {prefix: /}}
        jwtAuth: {mode: strict, issuer: $ISS, audiences: [authtest-mcp], jwks: {url: $ISS/protocol/openid-connect/certs}, preserveToken: true}
        backendAuth:
          oauthTokenExchange:
            host: localhost:18080
            path: /keycloak/realms/authtest/protocol/openid-connect/token
            audiences: [mcp-tool-server]
            clientAuth: {clientId: authtest-mcp, clientSecret: mcp-secret}
      backends: [{host: 127.0.0.1:18000}]
    # Default subject source with jwtAuth stripping the bearer (expected to fail: nothing to exchange)
    - name: kc-exchange-stripped
      matches: [{path: {pathPrefix: /kcstripped/}}]
      policies:
        urlRewrite: {path: {prefix: /}}
        $JWT_KC
        backendAuth:
          oauthTokenExchange:
            host: localhost:18080
            path: /keycloak/realms/authtest/protocol/openid-connect/token
            audiences: [mcp-tool-server]
            clientAuth: {clientId: authtest-mcp, clientSecret: mcp-secret}
      backends: [{host: 127.0.0.1:18000}]
    # Enterprise STS: impersonation (re-scope the user token for an agent)
    - name: sts-impersonate
      matches: [{path: {pathPrefix: /sts/}}]
      policies:
        urlRewrite: {path: {prefix: /}}
        $JWT_KC
        backendAuth:
          oauthTokenExchange:
            host: 127.0.0.1:17777
            path: /oauth2/token
            subjectToken:
              source: {expression: jwt.rawToken.unredacted()}
              tokenType: urn:ietf:params:oauth:token-type:jwt
            audiences: [my-agent]
      backends: [{host: 127.0.0.1:18000}]
    # Enterprise-only flag doing the same as the CEL source
    - name: sts-impersonate-flag
      matches: [{path: {pathPrefix: /stsflag/}}]
      policies:
        urlRewrite: {path: {prefix: /}}
        $JWT_KC
        backendAuth:
          oauthTokenExchange:
            host: 127.0.0.1:17777
            path: /oauth2/token
            $ALLOW
            subjectToken: {tokenType: urn:ietf:params:oauth:token-type:jwt}
            audiences: [my-agent]
      backends: [{host: 127.0.0.1:18000}]
    # Enterprise STS: delegation. The agent sends its own identity token in x-agent-token.
    - name: sts-delegate
      matches: [{path: {pathPrefix: /delegate/}}]
      policies:
        urlRewrite: {path: {prefix: /}}
        $JWT_KC
        backendAuth:
          oauthTokenExchange:
            host: 127.0.0.1:17777
            path: /oauth2/token
            subjectToken:
              source: {expression: jwt.rawToken.unredacted()}
              tokenType: urn:ietf:params:oauth:token-type:jwt
            actorToken:
              source: {header: {name: x-agent-token}}
              tokenType: urn:ietf:params:oauth:token-type:jwt
              enforceMayAct: true
            audiences: [mcp-tool-server]
      backends: [{host: 127.0.0.1:18000}]
Y
# The STS reads the entSts section of the same document. The OSS proxy rejects that section
# ("unknown field entSts"), so the OSS run gets the routes alone.
if [ $AGW_FLAVOR = ent ]; then { cat $C; STS_CFG_COMMON "  allowedSubjectClaims: [email]"; } > $RUN/09-full.yaml; else cp $C $RUN/09-full.yaml; fi
[ $AGW_FLAVOR = ent ] && sts_start $RUN/09-full.yaml
gw_start $RUN/09-full.yaml
ALICE=$(kctoken alice)
B=$(backend_auth -H "Authorization: Bearer $ALICE" $GW/kc/get)
log "-- kc-exchange backend got: $(jwtclaims "${B#Bearer }" 2>/dev/null | jq -c '{iss,aud,azp,preferred_username}')"
check "Keycloak exchange: backend gets aud=mcp-tool-server, azp=authtest-mcp" test "$(jwtclaims "${B#Bearer }" 2>/dev/null | jq -r '.aud + "|" + .azp')" = "mcp-tool-server|authtest-mcp"
B=$(backend_auth -H "Authorization: Bearer $ALICE" $GW/kcpreserve/get)
check "Keycloak exchange with preserveToken + default source works" test "$(jwtclaims "${B#Bearer }" 2>/dev/null | jq -r .aud)" = "mcp-tool-server"
expect "default source after jwtAuth stripped the bearer -> error" 400 -H "Authorization: Bearer $ALICE" $GW/kcstripped/get
log "-- kcstripped body: $(head -c 200 $RUN/body)"
expect "Keycloak exchange: no user token -> 401 before any exchange" 401 $GW/kc/get

if [ $AGW_FLAVOR = ent ]; then
  B=$(backend_auth -H "Authorization: Bearer $ALICE" $GW/sts/get); CL=$(jwtclaims "${B#Bearer }" 2>/dev/null)
  log "-- STS impersonation backend got: $(echo "$CL" | jq -c '{iss,aud,sub,email,act}')"
  check "STS impersonation (CEL source): iss=STS, aud=my-agent, no act" test "$(echo "$CL" | jq -r '[.iss,.aud,has("act")]|@tsv')" = "$(printf '%s\tmy-agent\tfalse' $STS)"
  B=$(backend_auth -H "Authorization: Bearer $ALICE" $GW/stsflag/get)
  check "STS impersonation (allowSubjectTokenFromClaims): aud=my-agent" test "$(jwtclaims "${B#Bearer }" 2>/dev/null | jq -r .aud)" = my-agent
  AGENT=$(mint '{"iss":"https://authtest.example","sub":"system:serviceaccount:authtest:agent-runtime","aud":"agentgateway-sts"}')
  ROGUE=$(mint '{"iss":"https://authtest.example","sub":"spiffe://example/rogue","aud":"agentgateway-sts"}')
  R=$(curl -s -o $RUN/body -w '%{http_code}' -H "Authorization: Bearer $ALICE" -H "x-agent-token: $AGENT" $GW/delegate/get)
  B=$(jq -r '.headers.Authorization[0] // "<none>"' $RUN/body 2>/dev/null)
  log "-- delegation via proxy: HTTP $R; act=$(jwtclaims "${B#Bearer }" 2>/dev/null | jq -c .act); body=$(head -c 160 $RUN/body | tr '\n' ' ')"
  # Up to v2026.10.2 this failed with "unsupported token_type: N_A"; fixed by v2026.12.1.
  check "STS delegation through the proxy: backend gets act.sub = the agent, sub = the user" test "$R|$(jwtclaims "${B#Bearer }" 2>/dev/null | jq -r '.act.sub + "|" + .aud')" = "200|system:serviceaccount:authtest:agent-runtime|mcp-tool-server"
  R=$(curl -s -o $RUN/body -w '%{http_code}' -H "Authorization: Bearer $ALICE" -H "x-agent-token: $ROGUE" $GW/delegate/get)
  check "STS delegation via proxy: actor not in may_act -> refused (HTTP $R)" test "$R" != 200

  # Legacy enterprise field: backendAuth.tokenExchange with the STS location in STS_URI
  cat > $RUN/09-legacy.yaml <<Y
$ADMIN_CFG
binds:
- port: 13000
  listeners:
  - routes:
    - matches: [{path: {pathPrefix: /}}]
      policies:
        $JWT_KC
        backendAuth:
          tokenExchange: {mode: exchangeOnly}
      backends: [{host: 127.0.0.1:18000}]
Y
  { cat $RUN/09-legacy.yaml; STS_CFG_COMMON; } > $RUN/09-legacy-full.yaml
  gw_stop; STS_URI=$STS/oauth2/token "$AGW_BIN" -f $RUN/09-legacy-full.yaml > $RUN/gw-09-legacy.log 2>&1 & echo $! > $RUN/gw.pid
  for i in $(seq 1 40); do curl -sf -o /dev/null http://127.0.0.1:25021/healthz/ready && break; sleep 0.5; done
  R=$(curl -s -o $RUN/body -w '%{http_code}' -H "Authorization: Bearer $ALICE" $GW/get)
  check "legacy backendAuth.tokenExchange + STS_URI fails standalone with 503" test "$R" = 503
  log "-- legacy tokenExchange exchangeOnly + STS_URI: HTTP $R $(jq -r '.headers.Authorization[0] // ""' $RUN/body 2>/dev/null | cut -c1-40) $(head -c 200 $RUN/body | tr '\n' ' ' | grep -v headers)"
  log "-- legacy gw log: $(grep -iE 'warn|error' $RUN/gw-09-legacy.log | tail -3 | cut -c1-300)"
fi
summary
