#!/usr/bin/env bash
# Run the demo end to end without a person: stage it in a throw-away directory,
# play the five-minute story (and, with --full, the fifteen-minute extras), check
# every result, prove nothing outside the demo directory was touched, clean up.
# Exit code 0 only if every check passed. This is what CI runs. It starts with guards-test.sh
# (the guards that stop stage.sh and teardown.sh from touching a directory they did not create).
#
#   ./run-all.sh            five-minute story (live.sh --auto)
#   ./run-all.sh --full     five- and fifteen-minute stories
#   DEMO=/some/dir ./run-all.sh --keep    keep the directory (and the processes' logs) afterwards
set -euo pipefail
umask 077
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=lib.sh
. "$HERE/lib.sh"

FULL=""; KEEP=""
for a in "$@"; do
  case $a in
    --full) FULL=yes ;;
    --keep) KEEP=yes ;;
    -h|--help) sed -n '2,11p' "$0"; exit 0 ;;
    *) die "unknown argument: $a" ;;
  esac
done

REAL_HOME=${HOME:?}
OWN_TMP=""
if [ -z "${DEMO:-}" ]; then
  DEMO=$(mktemp -d "${TMPDIR:-/tmp}/rgt-demo.XXXXXX")
  OWN_TMP=yes
fi
guard_demo_dir   # before this script creates or chmods anything in it
# The kit's own safety rails (fake HOME, nothing is staged). guards-test.sh calls run-all.sh itself,
# so it marks its children: no recursion.
if [ -z "${RGT_DEMO_GUARDS_RUNNING:-}" ] && ! "$HERE/guards-test.sh"; then
  [ -z "$OWN_TMP" ] || rmdir "$DEMO" 2>/dev/null || true
  exit 1
fi
export DEMO
mkdir -p "$DEMO"
guard_demo_dir   # again, now that it exists
chmod 700 "$DEMO"
START=$(date +%s)
export RGT_DEMO_T0=$START   # step headers show the seconds since the start

# The real state must come out of this run exactly as it went in.
WATCHED=("$REAL_HOME/.secure-vault" "$REAL_HOME/.config/rgt-vault")
touch "$DEMO/.stamp"
sleep 1   # whole-second file times: anything written after this is "newer"
touched_outside() {
  local d
  for d in "${WATCHED[@]}"; do
    [ ! -e "$d" ] || find "$d" -newer "$DEMO/.stamp" 2>/dev/null
  done
}

cleanup() {
  local rc=$?
  trap - EXIT
  "$HERE/teardown.sh" >/dev/null 2>&1 || true
  if [ $rc -ne 0 ] && [ -f "$DEMO/serve.log" ]; then
    echo "--- last lines of serve.log" >&2; tail -15 "$DEMO/serve.log" >&2 || true
  fi
  if [ -z "$KEEP" ] && [ -n "$OWN_TMP" ]; then rm -rf "$DEMO"; fi
  exit $rc
}
trap cleanup EXIT

LOG=$DEMO/transcript.log
exec 3>&1; export RGT_DEMO_MASK_FD=3   # ::add-mask:: lines go straight to the CI runner
{
  "$HERE/stage.sh"
  "$HERE/live.sh" --auto
  if [ -n "$FULL" ]; then "$HERE/fifteen-minute.sh"; fi
} 2>&1 | tee "$LOG"
[ "${PIPESTATUS[0]}" -eq 0 ] || die "a step failed (see above)"

step "checks that apply to the whole run"
# 1. no secret or token value anywhere in what was printed or logged
for f in upstream.token operator.token coder.token intern-bot.token lead-dev.token totp.secret harness.key master.key; do
  [ -f "$DEMO/$f" ] || continue
  value=$(tr -d '\n' < "$DEMO/$f")
  for log in transcript.log serve.log upstream.log; do
    if grep -qF -- "$value" "$DEMO/$log" 2>/dev/null; then die "$f's value appears in $log"; fi
  done
done
ok "no token, key or credential value appears in the transcript, the server log or the mock's log"
# 2. nothing written outside $DEMO
OUTSIDE=$(touched_outside || true)
[ -z "$OUTSIDE" ] || die "files under the real vault/config were touched: $OUTSIDE"
ok "the real ~/.secure-vault and ~/.config/rgt-vault are untouched"
STRAY=$(find "$DEMO/home" -type f 2>/dev/null | sed -n '1,3p')
[ -z "$STRAY" ] || die "something wrote to a default location under HOME (sandboxed at $DEMO/home): $STRAY"
ok "nothing fell back to a default path under \$HOME"
# 3. permissions
LOOSE=$(find "$DEMO" -type f \( -name '*.token' -o -name 'master.key' -o -name 'totp.secret' -o -name 'harness.key' \) -perm /077)
[ -z "$LOOSE" ] || die "a secret file is readable by group/other"
ok "token and key files are mode 0600"

END=$(date +%s)
step "PASS in $((END - START)) s ($([ -n "$FULL" ] && echo 'five- and fifteen-minute stories' || echo 'five-minute story'))"
