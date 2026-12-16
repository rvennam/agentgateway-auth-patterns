#!/bin/bash
# Re-run the standalone harness on the latest Solo Enterprise for agentgateway standalone build.
# Installs into ~/.agentgateway/latest/bin so an existing ~/.agentgateway/bin is left alone.
#   ENTERPRISE_AGENTGATEWAY_LICENSE_KEY=... ./retest-latest.sh            # latest
#   AGENTGATEWAY_VERSION=v2026.12.1 ./retest-latest.sh                    # pinned
set -uo pipefail
S="$(cd "$(dirname "$0")" && pwd)"
: "${ENTERPRISE_AGENTGATEWAY_LICENSE_KEY:?export ENTERPRISE_AGENTGATEWAY_LICENSE_KEY first}"
BIN=$HOME/.agentgateway/latest/bin
LOG=$S/results/retest-latest.log; mkdir -p "$S/results" "$S/run"; : > "$LOG"
say() { echo "$*" | tee -a "$LOG"; }

say "== install ($(date '+%Y-%m-%d %H:%M'), ${AGENTGATEWAY_VERSION:-latest})"
curl -fsSL https://run.solo.io/agentgateway/install | AGENTGATEWAY_INSTALL_DIR="$BIN" sh >>"$LOG" 2>&1 || { say "INSTALL FAILED (see $LOG)"; exit 1; }
export AGW_ENT_BIN=$BIN/agentgateway STS_BIN=$BIN/agentgateway-sts
say "proxy: $("$AGW_ENT_BIN" --version 2>&1 | tr -d '\n' | head -c 400)"
say "sts:   $("$STS_BIN" --version 2>&1 | tr -d '\n' | head -c 200)"

say "== infra"
"$S/setup.sh" >>"$LOG" 2>&1 || { say "SETUP FAILED (is Docker running? see $LOG)"; exit 1; }

say "== tests (Enterprise)"
cd "$S/tests"
for t in 0*.sh 1*.sh; do AGW_FLAVOR=ent ./"$t" >/dev/null 2>&1; done
grep -h '^== .*PASS=' "$S"/results/*-ent.txt | sort | tee -a "$LOG"
say "-- failures"
grep -H -E '^(FAIL|GATEWAY|STS NOT)' "$S"/results/*-ent.txt | tee -a "$LOG" || say "none"

# Capture the config shape this version generates by default (used for the UI screenshots step).
say "== generated default config"
X=$S/run/xdg; rm -rf "$X"; mkdir -p "$X"
( cd "$X" && XDG_CONFIG_HOME="$X" "$AGW_ENT_BIN" > "$S/run/default-start.log" 2>&1 & p=$!; sleep 6; kill $p 2>/dev/null )
cp "$X/agentgateway/config.yaml" "$S/run/generated-default.yaml" 2>/dev/null && say "saved run/generated-default.yaml" || say "not generated: $(tail -2 "$S/run/default-start.log" | tr '\n' ' ')"
say "== done"
