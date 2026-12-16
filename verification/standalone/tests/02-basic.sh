#!/bin/bash
TEST_NAME=02-basic; . "$(dirname "$0")/lib.sh"
C=$RUN/02.yaml
A=$(htpasswd -nbm alice 'alice-pw'); B=$(htpasswd -nbB bob 'bob-pw')
# htpasswd from a file first. The config file is env-expanded as text, so an inline
# hash's $ signs must be escaped as $$ (tested below).
printf '%s\n%s\n' "$A" "$B" > $RUN/htpasswd
cat > $C <<Y
$ADMIN_CFG
binds:
- port: 13000
  listeners:
  - routes:
    - matches: [{path: {pathPrefix: /}}]
      policies:
        basicAuth:
          mode: strict
          realm: agentgateway
          htpasswd:
            file: $RUN/htpasswd
      backends: [{host: 127.0.0.1:18000}]
Y
gw_start $C
expect "file htpasswd: no creds -> 401" 401 $GW/get
expect_body "401 carries WWW-Authenticate realm" 'realm="agentgateway"' -D - -o /dev/null $GW/get
expect "file htpasswd: wrong password -> 401" 401 -u alice:nope $GW/get
expect "file htpasswd: alice (APR1) -> 200" 200 -u alice:alice-pw $GW/get
expect "file htpasswd: bob (bcrypt) -> 200" 200 -u bob:bob-pw $GW/get
log "-- Authorization seen by backend for alice: $(backend_auth -u alice:alice-pw $GW/get)"

# inline htpasswd value, $ escaped as $$
AE=$(printf '%s' "$A" | sed 's/\$/$$/g'); BE=$(printf '%s' "$B" | sed 's/\$/$$/g')
cat > $C <<Y
$ADMIN_CFG
binds:
- port: 13000
  listeners:
  - routes:
    - matches: [{path: {pathPrefix: /}}]
      policies:
        basicAuth:
          mode: optional
          realm: agentgateway
          htpasswd: |
            $AE
            $BE
      backends: [{host: 127.0.0.1:18000}]
Y
gw_start $C
expect "inline htpasswd (\$\$-escaped) + optional: no creds -> 200" 200 $GW/get
expect "inline htpasswd + optional: wrong password -> 401" 401 -u alice:nope $GW/get
expect "inline htpasswd + optional: alice -> 200" 200 -u alice:alice-pw $GW/get
expect "inline htpasswd + optional: bob -> 200" 200 -u bob:bob-pw $GW/get

# same inline value without escaping the dollar signs
cat > $C <<Y
$ADMIN_CFG
binds:
- port: 13000
  listeners:
  - routes:
    - matches: [{path: {pathPrefix: /}}]
      policies:
        basicAuth:
          htpasswd: |
            $A
      backends: [{host: 127.0.0.1:18000}]
Y
if "$AGW_BIN" -f $C --validate-only >/dev/null 2>&1; then
  gw_start $C; expect "inline htpasswd with raw \$ (no escaping): alice" 200 -u alice:alice-pw $GW/get
else
  PASS=$((PASS+1)); log "PASS [rejected] inline htpasswd with raw \$ is rejected at load: $("$AGW_BIN" -f $C --validate-only 2>&1 | grep -iE 'error|env' | head -1 | head -c 200)"
fi
summary
