#!/usr/bin/env bash
# Automated verification of the one thing shields/php's CLI-based
# test.sh can't prove: that this actually works under real PHP-FPM,
# loaded the real way (auto_prepend_file), with FPM's per-worker-reuse
# model — not just under PHP CLI's explicit require/loop. Builds
# fpm/Dockerfile (a real php:8.3-fpm-bookworm + nginx stack, pinned to
# exactly one worker so every request provably hits the same process)
# and drives it with real HTTP requests via curl.
set -euo pipefail
cd "$(dirname "$0")/.."

docker build -q -f fpm/Dockerfile -t php-shield-fpm-poc . >/dev/null

WORKDIR=$(mktemp -d)
# mktemp -d defaults to 0700 (owner-only) — the FPM worker inside the
# container runs as www-data (uid 33), a different uid than whatever
# host user created this directory, so on a real Linux Docker host
# (GitHub Actions' runners) www-data can't even traverse into it to
# read the bind-mounted file at all, even though its own file bits
# are world-readable. This was invisible locally: OrbStack's bind-mount
# bridge on macOS apparently doesn't enforce this the same way `docker
# exec` (root, bypasses permission checks) also made it look fine from
# the host/debug side. The actual, confirmed symptom: the container
# could `cat` the right bytes via `docker exec` (root) while the FPM
# worker's own file_get_contents() silently saw nothing new, forever.
#
# 755 covers read+traverse but still denies "other" (www-data) WRITE
# on the directory — fine for reading shields.json, not enough for
# ShieldAgent's reportFired() to CREATE shield-fired.jsonl, which needs
# write on the parent dir, not just the (not-yet-existing) file. Real
# symptom on a GitHub Actions runner: file_put_contents() throws
# "Permission denied", and since that warning prints before index.php's
# own header()/http_response_code() calls, it both corrupts the JSON
# body (PHP's html_errors wraps it, e.g. a bare leading "<br />") AND
# triggers a second "headers already sent" warning right after it —
# this is a throwaway per-run tmpdir, so 777 is fine here.
chmod 777 "$WORKDIR"
CID=""
PORT=18099
cleanup() {
  [ -n "$CID" ] && docker rm -f "$CID" >/dev/null 2>&1 || true
  rm -rf "$WORKDIR"
}
trap cleanup EXIT

SHIELDS="$WORKDIR/shields.json"
FIRED="$WORKDIR/shield-fired.jsonl"

fail() {
  echo "FAIL: $1" >&2
  echo "--- full last response body (REQ_BODY above is head -1'd for the one-line summary; this is everything) ---" >&2
  echo "$REQ_FULL_BODY" >&2
  echo "--- host-side shields.json ---" >&2
  cat "$SHIELDS" >&2 2>&1 || true
  echo "--- container-side /data/shields.json (is the bind mount even visible in there?) ---" >&2
  docker exec "$CID" cat /data/shields.json >&2 2>&1 || true
  echo "--- container log ---" >&2
  docker logs "$CID" >&2 2>&1 || true
  exit 1
}

# One curl call, body + status code both taken from that SAME request
# — not two separate calls, which could in principle observe different
# underlying requests. REQ_BODY stays head -1'd (what the inline checks
# summarize), REQ_FULL_BODY keeps everything so a PHP warning/fatal
# printed ahead of the real JSON (html_errors wraps it starting with a
# bare "<br />" line) isn't silently swallowed by fail()'s message.
req() {
  local out
  out=$(curl -s -w '\n%{http_code}' "http://localhost:${PORT}/")
  REQ_FULL_BODY=$(echo "$out" | sed '$d')
  REQ_BODY=$(echo "$out" | head -1)
  REQ_CODE=$(echo "$out" | tail -1)
}

wait_for_http() {
  for _ in $(seq 1 20); do
    curl -s -o /dev/null "http://localhost:${PORT}/" && return 0
    sleep 1
  done
  return 1
}

# Polls instead of a single fixed-delay request: a one-second sleep was
# enough on a local Docker setup but flaky in CI (a bind-mounted
# volume's change visibility to the container apparently lags more on
# GitHub's runners) — this retries for up to $2 seconds instead of
# assuming any single delay is long enough on every environment.
wait_for_status() {
  local expected="$1" timeout="${2:-15}"
  for _ in $(seq 1 "$timeout"); do
    req
    [ "$REQ_CODE" = "$expected" ] && return 0
    sleep 1
  done
  return 1
}

echo '[]' > "$SHIELDS"
CID=$(docker run -d \
  -p "${PORT}:8080" \
  -v "$WORKDIR":/data \
  -e SOFTGUARD_SHIELDS_FILE=/data/shields.json \
  php-shield-fpm-poc)

echo "== startup: unshielded, clean JSON response =="
wait_for_http || fail "nginx/php-fpm never came up"
req
status1=$(echo "$REQ_BODY" | jq -r '.status' 2>/dev/null) || fail "response wasn't valid JSON — echo likely leaked into the body again: $REQ_BODY"
[ "$status1" = "ok" ] || fail "expected status=ok at startup, got: $REQ_BODY"
pid1=$(echo "$REQ_BODY" | jq -r '.pid')
echo "ok (worker pid=$pid1)"

echo "== same worker across requests (pm.max_children=1 pins this) =="
req
pid2=$(echo "$REQ_BODY" | jq -r '.pid')
[ "$pid1" = "$pid2" ] || fail "expected the same FPM worker pid across requests (pm.max_children=1), got $pid1 then $pid2"
echo "ok"

echo "== block mode: applied before the worker's very next request, no restart =="
cat > "$SHIELDS" <<EOF
[{"id":"f1","rule_key":"f1","source_cve":"CVE-FPM-TEST","severity":"critical","enforce_mode":"block","target":{"kind":"php_function_block","functionName":"gadget_lookup"}}]
EOF
wait_for_status 403 15 || fail "expected HTTP 403 once blocked (within 15s), got $REQ_CODE (body: $REQ_BODY)"
status3=$(echo "$REQ_BODY" | jq -r '.status')
[ "$status3" = "blocked" ] || fail "expected status=blocked, got: $REQ_BODY"
pid3=$(echo "$REQ_BODY" | jq -r '.pid')
[ "$pid1" = "$pid3" ] || fail "block should have applied to the SAME worker (pid=$pid1), got pid=$pid3 — that would mean a restart happened"
echo "ok (same worker pid=$pid3, no restart)"

echo "== disabling the shield: reverts, the same worker resumes real execution =="
echo '[]' > "$SHIELDS"
wait_for_status 200 15 || fail "expected HTTP 200 once reverted (within 15s), got $REQ_CODE (body: $REQ_BODY)"
status4=$(echo "$REQ_BODY" | jq -r '.status')
[ "$status4" = "ok" ] || fail "expected status=ok after revert, got: $REQ_BODY"
pid4=$(echo "$REQ_BODY" | jq -r '.pid')
[ "$pid1" = "$pid4" ] || fail "revert should still be the SAME worker (pid=$pid1), got pid=$pid4"
echo "ok (same worker pid=$pid4)"

echo "== firing telemetry reached shield-fired.jsonl =="
[ -s "$FIRED" ] || fail "shield-fired.jsonl is empty"
grep -q '"rule_id":"f1"' "$FIRED" || fail "expected rule_id f1 in shield-fired.jsonl"
echo "ok"

echo "ALL PASSED"
