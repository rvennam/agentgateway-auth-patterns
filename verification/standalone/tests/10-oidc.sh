#!/bin/bash
# Gateway-run OIDC login (route policy `oidc`) + token exchange before the backend.
# The callback (/oauth/callback) must be served by the SAME oidc policy that started the login:
# transaction and session cookies are keyed per policy, so a separate callback route answers
# "oidc failure: missing transaction".
TEST_NAME=10-oidc; . "$(dirname "$0")/lib.sh"
export OIDC_COOKIE_SECRET=$(python3 -c 'import os; print(os.urandom(32).hex())')
C=$RUN/10.yaml; JAR=$RUN/oidc-jar
cfg() { # cfg <extra oidc lines> <extra route policy lines> [with-sts]
cat > $C <<Y
$ADMIN_CFG
binds:
- port: 13000
  listeners:
  - routes:
    - name: app
      matches: [{path: {pathPrefix: /}}]       # covers /oauth/callback too
      policies:
        oidc:
          issuer: $ISS
          clientId: agw
          clientSecret: agw-secret
          redirectURI: http://127.0.0.1:13000/oauth/callback
          scopes: [profile, email]
$1
        transformations:
          request:
            set:
              x-user-sub: jwt.sub
              x-user-email: jwt.email
$2
      backends: [{host: 127.0.0.1:18000}]
Y
[ -n "$3" ] && STS_CFG_COMMON "  allowedSubjectClaims: [email]" >> $C
}
login() { # browser login with curl: Keycloak form -> /oauth/callback -> back to the app
  rm -f $JAR
  local form action final
  form=$(curl -s -c $JAR -b $JAR -L -H 'Accept: text/html' $GW/get)
  action=$(echo "$form" | grep -oE 'action="[^"]+"' | head -1 | sed 's/action="//;s/"$//;s/&amp;/\&/g')
  final=$(curl -s -c $JAR -b $JAR -L -H 'Accept: text/html' -o $RUN/body -w '%{url_effective} %{http_code}' "$action" --data-urlencode username=alice --data-urlencode password=alice-pw)
  log "-- after login: $final; gateway cookies: $(awk '!/^#/ && NF && $1 ~ /127.0.0.1/ {print $6}' $JAR | cut -c1-24 | tr '\n' ' ')"
  check "login completes and lands back on the app (expect ${1:-200})" grep -q "13000/get ${1:-200}" <<<"$final"
}

cfg "" ""
gw_start $C
expect "unauthenticated browser navigation -> 302 to the IdP" 302 -H 'Accept: text/html' $GW/get
expect "unauthenticated fetch (Sec-Fetch-Mode: cors) -> 401, not a redirect" 401 -H 'Sec-Fetch-Mode: cors' $GW/get
login
expect_body "login claims available to CEL (jwt.email -> header)" '"X-User-Email":\s*\[\s*"alice@example.com"' -b $JAR $GW/headers
log "-- backend sees: Authorization=$(backend_auth -b $JAR $GW/get | cut -c1-20)  Cookie=$(curl -s -b $JAR $GW/headers | jq -c '.headers.Cookie // "none"' | cut -c1-60)"
expect "default credentials=session: bearer without a session -> redirected to login" 302 -H "Authorization: Bearer $(kctoken alice)" $GW/get

cfg "          credentials: sessionOrBearer" ""
gw_start $C
IDT=$(curl -s "$ISS/protocol/openid-connect/token" -d grant_type=password -d client_id=agw -d client_secret=agw-secret -d username=bob -d password=bob-pw -d scope=openid | jq -r .id_token)
expect "sessionOrBearer: bearer with aud=clientId (ID token) -> 200" 200 -H "Authorization: Bearer $IDT" $GW/get
expect "sessionOrBearer: access token whose aud lacks the clientId -> 401" 401 -H 'Sec-Fetch-Mode: cors' -H "Authorization: Bearer $(kctoken alice)" $GW/get
login

if [ $AGW_FLAVOR = ent ]; then
  cfg "" "        backendAuth:
          oauthTokenExchange:
            host: 127.0.0.1:17777
            path: /oauth2/token
            subjectToken:
              source: {expression: jwt.rawToken.unredacted()}
              tokenType: urn:ietf:params:oauth:token-type:jwt
            audiences: [my-agent]" sts
  sts_start $C; gw_start $C; login
  B=$(backend_auth -b $JAR $GW/get); CL=$(jwtclaims "${B#Bearer }" 2>/dev/null)
  log "-- agent backend got: $(echo "$CL" | jq -c '{iss,aud,sub,email,act}')"
  check "OIDC session -> STS exchange: backend sees iss=STS, aud=my-agent" test "$(echo "$CL" | jq -r '.iss + "|" + .aud')" = "$STS|my-agent"
else
  # OSS: re-scope at Keycloak instead. The session's raw token is the ID token (aud=agw); Keycloak's
  # standard exchange requires the requesting client to be in the subject's aud, so exchange as client agw.
  cfg "" "        backendAuth:
          oauthTokenExchange:
            host: localhost:18080
            path: /keycloak/realms/authtest/protocol/openid-connect/token
            subjectToken:
              source: {expression: jwt.rawToken.unredacted()}
              tokenType: urn:ietf:params:oauth:token-type:id_token
            audiences: [mcp-tool-server]
            clientAuth: {clientId: agw, clientSecret: agw-secret}"
  gw_start $C; login 400
  R=$(curl -s -o $RUN/body -w '%{http_code}' -b $JAR $GW/get); B=$(jq -r '.headers.Authorization[0] // "<none>"' $RUN/body 2>/dev/null)
  check "OSS: OIDC session -> Keycloak exchange fails: session holds only the ID token" test "$R" = 400
  log "-- OSS OIDC -> Keycloak exchange: HTTP $R; backend got $(jwtclaims "${B#Bearer }" 2>/dev/null | jq -c '{iss,aud,azp}'); $(grep -oE 'error="[^"]*"' $RUN/gw-$TEST_NAME-$AGW_FLAVOR.log | tail -1)"
fi
summary
