#!/usr/bin/env bash
# Automated end-to-end verification for the PHP shield research PoC —
# same discipline as shields/jvm/test.sh, turning the manual
# verification steps used to answer shields/README.md
# (PHP live-attach question) into a repeatable
# check. Runs the real TargetApp.php fixture inside a real PHP+uopz
# container and asserts on its log output and shield-fired.jsonl.
set -euo pipefail
cd "$(dirname "$0")"

docker build -q -t php-shield-poc . >/dev/null

WORKDIR=$(mktemp -d)
CID=""
cleanup() {
  [ -n "$CID" ] && docker rm -f "$CID" >/dev/null 2>&1 || true
  rm -rf "$WORKDIR"
}
trap cleanup EXIT

LOG="$WORKDIR/target.log"
FIRED="$WORKDIR/shield-fired.jsonl"
SHIELDS="$WORKDIR/shields.json"

fail() {
  echo "FAIL: $1" >&2
  echo "--- container log ---" >&2
  docker logs "$CID" >"$LOG" 2>&1 || true
  cat "$LOG" >&2 2>/dev/null || true
  exit 1
}

logs() { docker logs "$CID" > "$LOG" 2>&1 || true; }
wait_for_log() {
  local pattern="$1" timeout="${2:-15}"
  for _ in $(seq 1 "$timeout"); do
    logs
    grep -qF "$pattern" "$LOG" 2>/dev/null && return 0
    sleep 1
  done
  return 1
}
count_log() { logs; grep -cF "$1" "$LOG" 2>/dev/null || true; }

echo '[]' > "$SHIELDS"
CID=$(docker run -d \
  -v "$WORKDIR":/data \
  -e SOFTGUARD_SHIELDS_FILE=/data/shields.json \
  php-shield-poc php /app/TargetApp.php)

echo "== startup =="
wait_for_log "[TargetApp] started" 15 || fail "TargetApp never started"
wait_for_log "[Gadget] gadget_lookup() executing" 10 || fail "Gadget never ran unshielded at startup"
echo "ok"

echo "== not-yet-defined function: block mode applied before lazy_gadget_summon is ever defined =="
cat > "$SHIELDS" <<'EOF'
[{"id":"t2","rule_key":"t2","source_cve":"CVE-T2","severity":"critical","enforce_mode":"block","target":{"kind":"php_function_block","functionName":"lazy_gadget_summon"}}]
EOF
wait_for_log "lazy_gadget_summon not defined yet" 10 \
  || fail "shim should have reported lazy_gadget_summon as not defined yet"
wait_for_log "lazy_gadget_summon() <- t2" 20 \
  || fail "lazy_gadget_summon was never applied once it became defined"
# KNOWN, DOCUMENTED LIMITATION (not a test bug): unlike the JVM shim's
# ClassFileTransformer, this has a one-tick lag — the real body runs
# unshielded exactly once, on the same iteration it's first defined,
# because the per-tick check already ran earlier in that iteration.
# See README.md. Assert that lag is exactly one occurrence, not zero
# (that would mean this regressed to the earlier bug where it never
# applied at all) and not unbounded (that would mean the fix is broken).
summon_count=$(count_log "[LazyGadget] lazy_gadget_summon() executing")
[ "$summon_count" -eq 1 ] || fail "expected exactly 1 unshielded lazy_gadget_summon execution (the documented one-tick lag), got $summon_count"
sleep 3
summon_count_after=$(count_log "[LazyGadget] lazy_gadget_summon() executing")
[ "$summon_count_after" -eq 1 ] || fail "lazy_gadget_summon ran unshielded again after being applied (count grew to $summon_count_after)"
echo "ok"

echo "== log_only on an already-defined function: fires, never alters control flow =="
cat > "$SHIELDS" <<'EOF'
[{"id":"t1","rule_key":"t1","source_cve":"CVE-T1","severity":"high","enforce_mode":"log_only","target":{"kind":"php_function_block","functionName":"gadget_lookup"}}]
EOF
wait_for_log "SHIELD FIRED (log-only" 10 || fail "log_only shield never fired on gadget_lookup"
before=$(count_log "[Gadget] gadget_lookup() executing")
sleep 3
after=$(count_log "[Gadget] gadget_lookup() executing")
[ "$after" -gt "$before" ] || fail "log_only mode must not stop gadget_lookup's real body from running (before=$before after=$after)"
echo "ok"

echo "== block mode on the same already-defined function: real body stops running entirely =="
cat > "$SHIELDS" <<'EOF'
[{"id":"t1","rule_key":"t1","source_cve":"CVE-T1","severity":"high","enforce_mode":"block","target":{"kind":"php_function_block","functionName":"gadget_lookup"}}]
EOF
wait_for_log "lookup BLOCKED by shield" 10 || fail "TargetApp's own catch should have reported the block"
blocked_at=$(count_log "[Gadget] gadget_lookup() executing")
sleep 4
blocked_after=$(count_log "[Gadget] gadget_lookup() executing")
[ "$blocked_after" -eq "$blocked_at" ] || fail "block mode must stop gadget_lookup's real body from running (count grew from $blocked_at to $blocked_after)"
echo "ok"

echo "== disabling the block-mode shield: reverts, real execution resumes =="
echo '[]' > "$SHIELDS"
sleep 1
reverted_at=$(count_log "[Gadget] gadget_lookup() executing")
sleep 4
reverted_after=$(count_log "[Gadget] gadget_lookup() executing")
[ "$reverted_after" -gt "$reverted_at" ] || fail "gadget_lookup's real body never resumed after its shield was removed (count stayed at $reverted_at)"
echo "ok"

echo "== firing telemetry file got real lines =="
[ -s "$FIRED" ] || fail "shield-fired.jsonl is empty"
grep -q '"rule_id":"t2"' "$FIRED" || fail "expected rule_id t2 (lazy_gadget_summon's firing) in shield-fired.jsonl"
grep -q '"rule_id":"t1"' "$FIRED" || fail "expected rule_id t1 (gadget_lookup's firing) in shield-fired.jsonl"
echo "ok"

echo "== class-scoped target (className set, e.g. the real CVE-2016-10033 PHPMailer::mailSend shape): block then revert =="
cat > "$SHIELDS" <<'EOF'
[{"id":"m1","rule_key":"m1","source_cve":"CVE-2016-10033","severity":"critical","enforce_mode":"block","target":{"kind":"php_function_block","functionName":"mailSend","className":"Mailer"}}]
EOF
wait_for_log "Mailer::mailSend() <- m1" 10 || fail "class-scoped shield never applied to Mailer::mailSend"
wait_for_log "mailSend BLOCKED by shield" 10 || fail "TargetApp's own catch should have reported the class-scoped block"
mail_blocked_at=$(count_log "[Mailer] mailSend() executing")
sleep 4
mail_blocked_after=$(count_log "[Mailer] mailSend() executing")
[ "$mail_blocked_after" -eq "$mail_blocked_at" ] || fail "block mode must stop Mailer::mailSend's real body from running (count grew from $mail_blocked_at to $mail_blocked_after)"
# Regression test for a real bug: uopz_get_return()/uopz_get_hook()'s
# 3-arg (class-scoped) form unreliably reports "nothing set" even while
# the override is active, so a revert gated on checking that first
# silently skipped the actual uopz_unset_return() call, leaving a
# disabled class-scoped block-mode shield blocking forever. Fixed by
# calling the unset functions unconditionally - this is the test that
# would catch a regression back to the gated version.
echo '[]' > "$SHIELDS"
wait_for_log "Mailer::mailSend() <- m1 no longer present" 10 || fail "shim never attempted to revert the disabled class-scoped shield"
mail_reverted_at=$(count_log "[Mailer] mailSend() executing")
sleep 4
mail_reverted_after=$(count_log "[Mailer] mailSend() executing")
[ "$mail_reverted_after" -gt "$mail_reverted_at" ] \
  || fail "REGRESSION: Mailer::mailSend's real body never resumed after its class-scoped shield was removed (count stayed at $mail_reverted_at) - this is exactly the uopz_get_return() 3-arg unreliability bug"
echo "ok"

echo "ALL PASSED"
