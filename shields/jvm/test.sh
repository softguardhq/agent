#!/usr/bin/env bash
# Automated end-to-end verification for the JVM shield shim — turns the
# manual verification steps used while building this (see README.md and
# shields/README.md) into a repeatable test
# CI can run on every change, instead of relying on someone re-running
# them by hand. Builds shield-agent.jar (via build.sh) if it isn't
# already present, starts the real TargetApp fixture with the real
# shim attached, and drives it through shields.json like
# softguard-agent's shield-sync mode would, asserting on the shim's own
# log output and shield-fired.jsonl.
#
# Order matters: the not-yet-loaded (LazyGadget) case must run first,
# while LazyGadget is still provably unloaded — TargetApp starts
# calling it from iteration 5 onward (~10s in), so every other test
# here runs after that check completes.
set -euo pipefail
cd "$(dirname "$0")"

[ -f shield-agent.jar ] || ./build.sh

WORKDIR=$(mktemp -d)
PID=""
cleanup() {
  [ -n "$PID" ] && kill "$PID" 2>/dev/null || true
  rm -rf "$WORKDIR"
}
trap cleanup EXIT

JAVA_HOME_BIN="${JAVA_HOME:+$JAVA_HOME/bin/}"
JAVA="${JAVA_HOME_BIN}java"

LOG="$WORKDIR/target.log"
FIRED="$WORKDIR/shield-fired.jsonl"
SHIELDS="$WORKDIR/shields.json"

fail() {
  echo "FAIL: $1" >&2
  echo "--- target.log ---" >&2
  cat "$LOG" >&2 2>/dev/null || true
  exit 1
}

# Polls target.log for a literal substring, up to timeout seconds.
wait_for_log() {
  local pattern="$1" timeout="${2:-15}"
  for _ in $(seq 1 "$timeout"); do
    grep -qF "$pattern" "$LOG" 2>/dev/null && return 0
    sleep 1
  done
  return 1
}

count_log() { grep -cF "$1" "$LOG" 2>/dev/null || true; }

echo '[]' > "$SHIELDS"
SOFTGUARD_SHIELDS_FILE="$SHIELDS" \
  "$JAVA" -javaagent:shield-agent.jar \
       -cp "classes:libs/byte-buddy.jar:libs/byte-buddy-agent.jar:libs/json.jar" \
       com.example.TargetApp > "$LOG" 2>&1 &
PID=$!

echo "== startup =="
wait_for_log "[TargetApp] started" 15 || fail "TargetApp never started"
wait_for_log "[Gadget] lookup() executing" 10 || fail "Gadget never ran unshielded at startup"
echo "ok"

echo "== not-yet-loaded class: block mode applied before LazyGadget ever loads (ClassFileTransformer path) =="
cat > "$SHIELDS" <<'EOF'
[{"id":"t2","rule_key":"t2","source_cve":"CVE-T2","severity":"critical","enforce_mode":"block","target":{"kind":"jvm_method_block","className":"com.example.vulnerable.LazyGadget","methodName":"summon"}}]
EOF
wait_for_log "com.example.vulnerable.LazyGadget not loaded yet" 10 \
  || fail "shim should have reported LazyGadget as not loaded yet (test ran too late, or the pending-registration path is broken)"
wait_for_log "com.example.vulnerable.LazyGadget.summon() <-" 20 \
  || fail "LazyGadget was never auto-instrumented on its first class load"
grep -qF "[LazyGadget] summon() executing" "$LOG" \
  && fail "LazyGadget's real method body ran at least once — it should have been blocked from its very first call, before any caller ever saw it unshielded"
fired_ok=false
for _ in $(seq 1 10); do
  if grep -qF '"rule_id":"t2"' "$FIRED" 2>/dev/null; then fired_ok=true; break; fi
  sleep 1
done
[ "$fired_ok" = true ] || fail "LazyGadget's block-mode firing was never relayed to shield-fired.jsonl"
echo "ok"

echo "== log_only on an already-loaded class: fires, never alters control flow =="
cat > "$SHIELDS" <<'EOF'
[{"id":"t1","rule_key":"t1","source_cve":"CVE-T1","severity":"high","enforce_mode":"log_only","target":{"kind":"jvm_method_block","className":"com.example.vulnerable.Gadget","methodName":"lookup"}}]
EOF
wait_for_log "SHIELD FIRED (log-only" 10 || fail "log_only shield never fired on Gadget"
before=$(count_log "[Gadget] lookup() executing")
sleep 3
after=$(count_log "[Gadget] lookup() executing")
[ "$after" -gt "$before" ] || fail "log_only mode must not stop Gadget's real body from running (before=$before after=$after)"
echo "ok"

echo "== block mode on the same already-loaded class: real body stops running entirely =="
cat > "$SHIELDS" <<'EOF'
[{"id":"t1","rule_key":"t1","source_cve":"CVE-T1","severity":"high","enforce_mode":"block","target":{"kind":"jvm_method_block","className":"com.example.vulnerable.Gadget","methodName":"lookup"}}]
EOF
wait_for_log "SHIELD FIRED (BLOCKED)" 10 || fail "block-mode shield never fired on Gadget"
wait_for_log "lookup BLOCKED by shield" 10 || fail "TargetApp's own catch should have reported the block"
blocked_at=$(count_log "[Gadget] lookup() executing")
sleep 4
blocked_after=$(count_log "[Gadget] lookup() executing")
[ "$blocked_after" -eq "$blocked_at" ] || fail "block mode must stop Gadget's real body from running (count grew from $blocked_at to $blocked_after)"
echo "ok"

echo "== disabling the block-mode shield: reverts to original bytecode, real execution resumes =="
echo '[]' > "$SHIELDS"
wait_for_log "reverting to original bytecode" 10 || fail "shim never reverted the disabled shield"
reverted_at=$(count_log "[Gadget] lookup() executing")
sleep 4
reverted_after=$(count_log "[Gadget] lookup() executing")
[ "$reverted_after" -gt "$reverted_at" ] || fail "Gadget's real body never resumed after its shield was removed (count stayed at $reverted_at)"
echo "ok"

echo "ALL PASSED"
