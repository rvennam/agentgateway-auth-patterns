# shared helpers for the standalone auth-pattern tests
# AGW_FLAVOR=oss|ent selects the binary (OSS agentgateway or Solo Enterprise agentgateway).
S="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
V="$(cd "$S/.." && pwd)"
AGW_FLAVOR=${AGW_FLAVOR:-oss}
case $AGW_FLAVOR in
  oss) AGW_BIN=${AGW_OSS_BIN:-$HOME/.agentgateway/bin/agentgateway-oss} ;;
  ent) AGW_BIN=${AGW_ENT_BIN:-$HOME/.agentgateway/bin/agentgateway} ;;
esac
STS_BIN=${STS_BIN:-$HOME/.agentgateway/bin/agentgateway-sts}
GW=http://127.0.0.1:13000
KC=http://localhost:18080/keycloak
ISS=$KC/realms/authtest
RUN=$S/run; mkdir -p "$RUN" "$S/results"
PASS=0; FAIL=0
RESULTS=$S/results/${TEST_NAME:-untitled}-$AGW_FLAVOR.txt
: > "$RESULTS"
log() { echo "$*" | tee -a "$RESULTS"; }
log "== $TEST_NAME on $AGW_FLAVOR: $("$AGW_BIN" --version 2>/dev/null | jq -r .version)"

# Every config gets these admin/readiness ports so a gateway already running on the defaults is untouched.
ADMIN_CFG='config:
  adminAddr: 127.0.0.1:25000
  statsAddr: 127.0.0.1:25020
  readinessAddr: 127.0.0.1:25021'

# gw_start <config-file>: (re)start the gateway on a config and wait until ready
gw_start() {
  gw_stop
  cp "$1" "$RUN/current-$TEST_NAME.yaml"
  "$AGW_BIN" -f "$1" > "$RUN/gw-$TEST_NAME-$AGW_FLAVOR.log" 2>&1 & echo $! > "$RUN/gw.pid"
  for i in $(seq 1 60); do
    curl -sf -o /dev/null http://127.0.0.1:25021/healthz/ready && return 0
    kill -0 "$(cat "$RUN/gw.pid")" 2>/dev/null || { log "GATEWAY EXITED: $(tail -5 "$RUN/gw-$TEST_NAME-$AGW_FLAVOR.log" | tr '\n' ' ' | head -c 600)"; FAIL=$((FAIL+1)); return 1; }
    sleep 0.5
  done
  log "GATEWAY NOT READY: $(tail -3 "$RUN/gw-$TEST_NAME-$AGW_FLAVOR.log" | head -c 400)"; FAIL=$((FAIL+1)); return 1
}
gw_stop() { [ -f "$RUN/gw.pid" ] && { kill "$(cat "$RUN/gw.pid")" 2>/dev/null; wait "$(cat "$RUN/gw.pid")" 2>/dev/null; rm -f "$RUN/gw.pid"; }; sleep 0.3; }
# gw_validate <config-file>: expect the config to be rejected (exit != 0) or accepted
gw_rejects() { local d="$1" f="$2" out; out=$("$AGW_BIN" -f "$f" --validate-only 2>&1); if [ $? -ne 0 ]; then PASS=$((PASS+1)); log "PASS [rejected] $d :: $(echo "$out" | grep -iE 'error|invalid|unknown' | head -1 | head -c 220)"; else FAIL=$((FAIL+1)); log "FAIL [accepted] $d"; fi; }
gw_accepts() { local d="$1" f="$2" out; out=$("$AGW_BIN" -f "$f" --validate-only 2>&1); if [ $? -eq 0 ]; then PASS=$((PASS+1)); log "PASS [valid] $d"; else FAIL=$((FAIL+1)); log "FAIL [rejected] $d :: $(echo "$out" | tail -2 | head -c 300)"; fi; }

# expect <desc> <expected_code> curl-args...
expect() { local d="$1" want="$2"; shift 2; local got; got=$(curl -s -o "$RUN/body" -w '%{http_code}' --max-time 20 "$@"); if [ "$got" = "$want" ]; then PASS=$((PASS+1)); log "PASS [$got] $d"; else FAIL=$((FAIL+1)); log "FAIL [got $got want $want] $d :: $(head -c 300 "$RUN/body" | tr '\n' ' ')"; fi; }
# expect_body <desc> <grep -E pattern> curl-args...
expect_body() { local d="$1" pat="$2"; shift 2; local body; body=$(curl -s --max-time 20 "$@" | tr -d "\n"); if echo "$body" | grep -qE -- "$pat"; then PASS=$((PASS+1)); log "PASS [body~/$pat/] $d"; else FAIL=$((FAIL+1)); log "FAIL [body !~ /$pat/] $d :: $(echo "$body" | head -c 300 | tr '\n' ' ')"; fi; }
expect_nobody() { local d="$1" pat="$2"; shift 2; local body; body=$(curl -s --max-time 20 "$@"); if echo "$body" | grep -qiE -- "$pat"; then FAIL=$((FAIL+1)); log "FAIL [body~/$pat/] $d :: $(echo "$body" | head -c 300 | tr '\n' ' ')"; else PASS=$((PASS+1)); log "PASS [body !~ /$pat/] $d"; fi; }
check() { local d="$1"; shift; if "$@"; then PASS=$((PASS+1)); log "PASS $d"; else FAIL=$((FAIL+1)); log "FAIL $d"; fi; }

mint() { python3 "$V/keys/mint.py" "$@"; }
kctoken() { # kctoken <user> [realm] [extra curl -d args...]
  local u=$1 r=${2:-authtest}; shift; shift 2>/dev/null
  curl -s "$KC/realms/$r/protocol/openid-connect/token" -d grant_type=password -d client_id=agw -d client_secret=agw-secret \
    -d username="$u" -d password="$u-pw" -d scope=openid "$@" | jq -r .access_token
}
jwtclaims() { python3 -c 'import sys,base64,json; t=sys.argv[1].split(".")[1]; print(json.dumps(json.loads(base64.urlsafe_b64decode(t+"="*(-len(t)%4)))))' "$1"; }
# backend_auth <curl-args...>: the Authorization header the httpbin backend received
backend_auth() { curl -s --max-time 20 "$@" | jq -r '.headers.Authorization[0] // "<none>"'; }
summary() { gw_stop; sts_stop; log "== $TEST_NAME [$AGW_FLAVOR]: PASS=$PASS FAIL=$FAIL"; }

# --- Enterprise STS (agentgateway-sts sts), reads the entSts section of the same config document
STS=http://127.0.0.1:17777
STS_CFG_COMMON() { # the entSts block shared by every STS test; $1 = extra indented entSts lines
cat <<Y
entSts:
  enabled: true
  issuer: $STS
  privateKeyPath: $S/certs/sts-signing.pem
  tokenExpiration: 10m
  subjectValidators:
  - validatorType: static            # locally minted subject tokens (iss https://authtest.example)
    staticConfig: $(cat $V/keys/jwks.json)
  - validatorType: remote            # Keycloak-issued user tokens
    remoteConfig: {url: $ISS/protocol/openid-connect/certs}
  actorValidators:
  - validatorType: static            # agent identity tokens (no Kubernetes SA tokens off-cluster)
    staticConfig: $(cat $V/keys/jwks.json)
  apiValidators:
  - validatorType: static
    staticConfig: $(cat $V/keys/jwks.json)
  - validatorType: remote
    remoteConfig: {url: $ISS/protocol/openid-connect/certs}
  database:
    type: sqlite
    sqlite: {path: $RUN/sts-data/elicitation.db}
  storage:
    envelope: {provider: file}
$1
Y
}
sts_start() { # sts_start <config-file>
  sts_stop; mkdir -p "$RUN/sts-data"
  "$STS_BIN" sts --config-file "$1" --address 127.0.0.1:17777 > "$RUN/sts-$TEST_NAME.log" 2>&1 & echo $! > "$RUN/sts.pid"
  for i in $(seq 1 40); do curl -sf -o /dev/null $STS/healthz && return 0; kill -0 "$(cat "$RUN/sts.pid")" 2>/dev/null || break; sleep 0.5; done
  log "STS NOT READY: $(grep -iE 'error|fail' "$RUN/sts-$TEST_NAME.log" | tail -3 | head -c 600)"; FAIL=$((FAIL+1)); return 1
}
sts_stop() { [ -f "$RUN/sts.pid" ] && { kill "$(cat "$RUN/sts.pid")" 2>/dev/null; wait "$(cat "$RUN/sts.pid")" 2>/dev/null; rm -f "$RUN/sts.pid"; }; sleep 0.3; }
# exchange <subject> [actor] [extra -d args...]: POST an RFC 8693 exchange to the STS, print the JSON response
exchange() {
  local sub=$1 act=$2; shift 2 2>/dev/null || shift
  local a=(); [ -n "$act" ] && a=(-d actor_token_type=urn:ietf:params:oauth:token-type:jwt --data-urlencode "actor_token=$act")
  curl -s $STS/oauth2/token -d grant_type=urn:ietf:params:oauth:grant-type:token-exchange \
    -d subject_token_type=urn:ietf:params:oauth:token-type:jwt --data-urlencode "subject_token=$sub" "${a[@]}" "$@"
}

# mcp_tool <url> <tool> [curl-args...]: initialize a session, then tools/call; prints the first result text
mcp_tool() {
  local url=$1 tool=$2; shift 2
  local h=(-H 'content-type: application/json' -H 'accept: application/json, text/event-stream')
  local sid; sid=$(curl -s -D - -o /dev/null -X POST "$url" "${h[@]}" "$@" -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"authtest","version":"1"}}}' | tr -d '\r' | awk -F': ' 'tolower($1)=="mcp-session-id"{print $2}')
  curl -s -o /dev/null -X POST "$url" "${h[@]}" -H "mcp-session-id: $sid" "$@" -d '{"jsonrpc":"2.0","method":"notifications/initialized"}'
  curl -s -X POST "$url" "${h[@]}" -H "mcp-session-id: $sid" "$@" -d "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"$tool\",\"arguments\":{}}}" \
    | sed -n 's/^data: //p;/^{/p' | head -1 | jq -r '.result.content[0].text // .error.message // .'
}
