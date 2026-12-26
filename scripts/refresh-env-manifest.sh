#!/usr/bin/env bash
# refresh-env-manifest.sh (8.12.6): atomic ctf-doctor brief manifest refresh.
# Unique same-dir temp file; content validated; atomic replace on success;
# old manifest kept + own temp removed on failure. Called by run-ctf.sh;
# testable offline with an explicit target path.
set -u
TARGET="${1:-$HOME/.cache/cairn-env-manifest.txt}"
tdir="$(dirname "$TARGET")"
mkdir -p "$tdir" || exit 1
tmp="$(mktemp "$tdir/.cairn-env-manifest.tmp.XXXXXX")" || exit 1
# r5: trap stays armed until the rename has actually succeeded; every failure
# path below leaves the old manifest untouched and removes our own temp file.
pid=""
cleanup() {
  if [ -n "$pid" ]; then
    kill -TERM -- "-$pid" 2>/dev/null || true
    sleep 0.2
    kill -KILL -- "-$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  fi
  rm -f "$tmp"
}
trap cleanup EXIT
trap 'cleanup; trap - INT; exit 130' INT
trap 'cleanup; trap - TERM; exit 143' TERM

fail() { echo "refresh-env-manifest: $*; keeping existing manifest" >&2; exit 1; }

if ! command -v ctf-doctor >/dev/null 2>&1; then
  fail "ctf-doctor not found"
fi
setsid timeout -k 5 30 ctf-doctor --brief > "$tmp" 2>/dev/null &
pid=$!
rc=0; wait "$pid" || rc=$?
[ "$rc" -eq 0 ] || fail "doctor failed (rc=$rc)"
cleanup_pid="$pid"
kill -TERM -- "-$cleanup_pid" 2>/dev/null || true
kill -KILL -- "-$cleanup_pid" 2>/dev/null || true
pid=""
if ! head -n 1 "$tmp" | grep -q 'WSL2 CTF Runtime Manifest'; then
  fail "doctor output malformed"
fi
[ "$(wc -c < "$tmp")" -le 800 ] || fail 'doctor brief exceeds 800 bytes'
for entry in gdbserver ctf-decompile jdumpspider sage phpggc tsk wasm-decompile onnx fickling pefile; do
  grep -q "$entry" "$tmp" || fail "doctor output missing $entry"
done
# r5: the rename is the commit point. If it fails we must report failure,
# keep the old manifest (it was never touched) and not print "updated".
if ! mv -f "$tmp" "$TARGET"; then
  fail "atomic replace of $TARGET failed"
fi
# rename succeeded: the temp name no longer exists, so nothing to clean up.
trap - EXIT INT TERM
echo "refresh-env-manifest: updated $TARGET ($(wc -c < "$TARGET") bytes)"
