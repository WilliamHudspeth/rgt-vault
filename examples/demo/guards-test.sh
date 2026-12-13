#!/usr/bin/env bash
# Checks of the kit's own safety rails (RGT-529 review): stage.sh, teardown.sh --purge and run-all.sh
# must never touch a directory they did not create, the home/vault guard must hold when $HOME is a
# symlink or DEMO has . / .. components, a forged .kit marker proves nothing, assert_lacks must not
# print a credential, and a failed stage must not leave the mock or the server running.
# Everything happens under a throw-away fake HOME; the real ~/.secure-vault is never touched.
# run-all.sh runs this first.   Usage: ./guards-test.sh
set -euo pipefail
export RGT_DEMO_GUARDS_RUNNING=1   # run-all.sh (called below) must not start this script again
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=lib.sh
. "$HERE/lib.sh"

# The Go caches belong to the real HOME; resolve them before HOME is faked.
if command -v go >/dev/null; then
  GOCACHE=$(go env GOCACHE); GOMODCACHE=$(go env GOMODCACHE); export GOCACHE GOMODCACHE
fi
T=$(mktemp -d "${TMPDIR:-/tmp}/rgt-guards.XXXXXX")
T=$(cd "$T" && pwd -P)
trap 'chmod -R u+rwx "$T" 2>/dev/null || true; rm -rf "$T"' EXIT
mkdir -p "$T/real/.secure-vault" "$T/real/.config/rgt-vault"
ln -s "$T/real" "$T/link"          # HOME is a symlink
echo precious > "$T/real/.secure-vault/vault.db"

# expect_refused LABEL PATTERN CMD...: CMD must fail within 60 s, and its output must contain PATTERN
# (so it was refused for the reason under test, not by accident).
expect_refused() {
  local label=$1 pattern=$2; shift 2
  local out rc=0
  out=$(timeout 60 "$@" 2>&1) || rc=$?
  [ "$rc" -ne 0 ] || die "$label: expected a refusal, got success: $out"
  [ "$rc" -ne 124 ] || die "$label: timed out (an endless loop?)"
  case $out in *"$pattern"*) ok "$label" ;; *) die "$label: refused, but not for the expected reason (wanted: $pattern): $out" ;; esac
}
mode_of() { stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1"; }
listing() { find "$1" 2>/dev/null | sort | tr '\n' ' '; }
# kit_line DIR: the marker line stage.sh writes for DIR
kit_line() { printf '%s %s\n' "$KIT_MAGIC" "$1"; }

step "MED-1: a directory the kit did not create is never chmod'ed, filled or deleted"
mkdir -p "$T/mine"; chmod 755 "$T/mine"; echo "my notes" > "$T/mine/notes.txt"
expect_refused "stage.sh refuses an existing directory with user files" "was not staged by this kit" \
  env HOME="$T/real" DEMO="$T/mine" "$HERE/stage.sh"
[ "$(mode_of "$T/mine")" = 755 ] || die "stage.sh changed the mode of the user's directory"
[ ! -e "$T/mine/.kit" ] || die "stage.sh planted .kit in the user's directory"
[ "$(cat "$T/mine/notes.txt")" = "my notes" ] || die "the user's file changed"
ok "mode, marker and contents of the directory are unchanged"
expect_refused "teardown.sh --purge refuses it" "was not staged by this kit" env HOME="$T/real" DEMO="$T/mine" "$HERE/teardown.sh" --purge
[ -f "$T/mine/notes.txt" ] || die "teardown --purge deleted the user's directory"
# the two files run-all.sh creates before it calls stage.sh are allowed
mkdir -p "$T/runall"; : > "$T/runall/.stamp"; : > "$T/runall/transcript.log"
( HOME="$T/real"; DEMO="$T/runall"; guard_demo_dir ) || die "the guard refused a directory holding only .stamp and transcript.log"
ok ".stamp and transcript.log alone are accepted"
mkdir -p "$T/empty"
( HOME="$T/real"; DEMO="$T/empty"; guard_demo_dir ) || die "the guard refused an empty directory"
( HOME="$T/real"; DEMO="$T/does/not/exist/yet"; guard_demo_dir ) || die "the guard refused a new directory"
ok "an empty and a new directory are accepted"

step "M1: a .kit marker is proof only when it is a regular file with this directory's exact line"
for kind in empty wrong-content other-dir; do
  d=$T/forged-$kind; mkdir -p "$d"; echo "my notes" > "$d/notes.txt"
  case $kind in
    empty) : > "$d/.kit" ;;
    wrong-content) echo "something else" > "$d/.kit" ;;
    other-dir) kit_line "$T/some-other-dir" > "$d/.kit" ;;   # a marker copied from another stage
  esac
  expect_refused "teardown.sh --purge refuses a $kind .kit" "was not staged by this kit" env HOME="$T/real" DEMO="$d" "$HERE/teardown.sh" --purge
  expect_refused "stage.sh refuses a $kind .kit" "was not staged by this kit" env HOME="$T/real" DEMO="$d" "$HERE/stage.sh"
  [ "$(cat "$d/notes.txt")" = "my notes" ] || die "$kind .kit: the user's file changed"
done
mkdir -p "$T/linked"; echo "my notes" > "$T/linked/notes.txt"; echo "not a marker" > "$T/hostname"
ln -s "$T/hostname" "$T/linked/.kit"
expect_refused "teardown.sh --purge refuses a .kit symlink" "was not staged by this kit" env HOME="$T/real" DEMO="$T/linked" "$HERE/teardown.sh" --purge
expect_refused "stage.sh refuses a .kit symlink" "was not staged by this kit" env HOME="$T/real" DEMO="$T/linked" "$HERE/stage.sh"
if [ ! -f "$T/linked/notes.txt" ] || [ "$(cat "$T/hostname")" != "not a marker" ]; then die "a .kit symlink let the script touch files"; fi
# a marker with the right line makes the directory ours: teardown --purge deletes it (and only it)
mkdir -p "$T/ours"; echo x > "$T/ours/leftover"; kit_line "$T/ours" > "$T/ours/.kit"
env HOME="$T/real" DEMO="$T/ours" "$HERE/teardown.sh" --purge >/dev/null 2>&1 || die "teardown.sh --purge refused a directory with a valid marker"
[ ! -e "$T/ours" ] || die "teardown.sh --purge left a directory with a valid marker"
ok "a valid marker is accepted and purged"
# even a valid marker cannot turn the home or the vault into a purge target
for d in "$T/real" "$T/real/.secure-vault"; do
  kit_line "$d" > "$d/.kit"
  expect_refused "teardown.sh --purge refuses $d even with a valid .kit" "refusing to use" env HOME="$T/real" DEMO="$d" "$HERE/teardown.sh" --purge
  expect_refused "stage.sh refuses $d even with a valid .kit" "refusing to use" env HOME="$T/real" DEMO="$d" "$HERE/stage.sh"
  rm -f "$d/.kit"
done
[ "$(cat "$T/real/.secure-vault/vault.db")" = precious ] || die "the vault file changed"

step "an unreadable directory is refused, not taken for an empty one (fail closed)"
if [ "$(id -u)" -ne 0 ]; then
  mkdir -p "$T/unreadable"; echo "my notes" > "$T/unreadable/notes.txt"; chmod 000 "$T/unreadable"
  expect_refused "stage.sh refuses a directory it cannot read" "cannot read" env HOME="$T/real" DEMO="$T/unreadable" "$HERE/stage.sh"
  chmod 755 "$T/unreadable"
  [ "$(cat "$T/unreadable/notes.txt")" = "my notes" ] || die "the unreadable directory's file changed"
else
  note "running as root: unreadable-directory check skipped"
fi

step "L3: .stamp and transcript.log count only as regular files"
for f in .stamp transcript.log; do
  d=$T/link-$f; mkdir -p "$d"; echo "my file" > "$T/target-$f"; ln -s "$T/target-$f" "$d/$f"
  expect_refused "stage.sh refuses a $f symlink" "is not a regular file" env HOME="$T/real" DEMO="$d" "$HERE/stage.sh"
  [ "$(cat "$T/target-$f")" = "my file" ] || die "the $f symlink target was written"
done

step "MED-2: the home / vault guard holds when \$HOME is a symlink"
for d in "$T/real" "$T/real/.secure-vault" "$T/real/.config/rgt-vault" "$T/real/.config/rgt-vault/sub" "$T/real/.secure-vault/new"; do
  expect_refused "HOME=symlink, DEMO=$d (the real path)" "refusing to use" env HOME="$T/link" DEMO="$d" "$HERE/stage.sh"
done
for d in "$T/link" "$T/link/.secure-vault" "$T/link/.config/rgt-vault/x"; do
  expect_refused "HOME=symlink, DEMO=$d (the symlink spelling)" "refusing to use" env HOME="$T/real" DEMO="$d" "$HERE/stage.sh"
done
[ "$(cat "$T/real/.secure-vault/vault.db")" = precious ] || die "the vault file changed"
if [ -e "$T/real/.kit" ] || [ -e "$T/real/.secure-vault/.kit" ]; then die "a .kit marker was planted"; fi
ok "nothing under the fake home was touched"

step "H1: . and .. components cannot walk to the home or the vault (mkdir -p would create them)"
before=$(listing "$T/real")
for d in "$T/real/a/.." "$T/real/nonexistent/../.secure-vault" "$T/real/nonexistent/../.config/rgt-vault/x" \
    "$T/real/./x" "$T/real/x/." "$T/link/b/../.." "$T/real/.secure-vault/../.."; do
  expect_refused "DEMO=$d" "components" env HOME="$T/real" DEMO="$d" "$HERE/stage.sh"
  expect_refused "teardown DEMO=$d" "components" env HOME="$T/real" DEMO="$d" "$HERE/teardown.sh" --purge
done
[ "$(listing "$T/real")" = "$before" ] || die "the fake home changed: $(listing "$T/real")"
ok "no directory was created and nothing planted under the fake home"

step "L1/L2: a relative HOME does not loop; // is /"
expect_refused "relative HOME" "absolute" env HOME=relative/home DEMO="$T/x1" "$HERE/stage.sh"
expect_refused "relative RGT_DEMO_REAL_HOME" "absolute" env HOME="$T/real" RGT_DEMO_REAL_HOME=rel DEMO="$T/x2" "$HERE/stage.sh"
expect_refused "relative DEMO" "absolute" env HOME="$T/real" DEMO=rel/demo "$HERE/stage.sh"
expect_refused "DEMO=//" "refusing to use" env HOME="$T/real" DEMO=// "$HERE/teardown.sh" --purge
expect_refused "DEMO=///" "refusing to use" env HOME="$T/real" DEMO=/// "$HERE/stage.sh"
expect_refused "DEMO=\$HOME//" "refusing to use" env HOME="$T/real" DEMO="$T/real//" "$HERE/stage.sh"
expect_refused "DEMO=\$HOME//.secure-vault" "refusing to use" env HOME="$T/real" DEMO="$T/real//.secure-vault" "$HERE/stage.sh"
if [ -e "$T/x1" ] || [ -e "$T/x2" ]; then die "a refused stage created its directory"; fi

step "LOW-3: assert_lacks never prints the forbidden value"
out=$( ( OUT="the key is s3cr3t-value here"; assert_lacks "no credential" "s3cr3t-value" "$OUT" ) 2>&1 ) && die "assert_lacks passed on a leak"
case $out in *s3cr3t-value*) die "assert_lacks printed the credential: $out" ;; esac
case $out in *"value withheld"*) ok "assert_lacks fails without printing the value" ;; *) die "unexpected message: $out" ;; esac

step "LOW-4: run-all.sh checks the directory before it changes anything"
before=$(listing "$T/mine")
expect_refused "run-all.sh refuses an existing directory with user files" "was not staged by this kit" env HOME="$T/real" DEMO="$T/mine" "$HERE/run-all.sh"
[ "$(mode_of "$T/mine")" = 755 ] || die "run-all.sh changed the mode first"
[ "$(listing "$T/mine")" = "$before" ] || die "run-all.sh added files (.stamp, transcript.log) first"
ok "mode and contents unchanged"

step "LOW-5 / L4: a failed stage stops the mock upstream AND the server it started"
if command -v go >/dev/null; then
  # (a) fails right after the mock starts (rgt-vault init fails)
  printf '#!/bin/sh\nexit 1\n' > "$T/failing-rgt-vault"; chmod 755 "$T/failing-rgt-vault"
  expect_refused "stage.sh fails when rgt-vault init fails" "stage.sh failed" env HOME="$T/real" DEMO="$T/failed" RGT_VAULT_BIN="$T/failing-rgt-vault" "$HERE/stage.sh"
  [ -s "$T/failed/upstream/ports" ] || die "the mock upstream never came up (no ports file): the check proves nothing"
  [ ! -s "$T/failed/upstream.pid" ] || die "upstream.pid is still there after a failed stage"
  if command -v pgrep >/dev/null && pgrep -f "$T/failed/bin/mockupstream" >/dev/null; then die "the mock upstream is still running after a failed stage"; fi
  ok "no mock upstream left running"
  # (b) fails after the server is up: a wrapper that is the real binary except for `set`
  ( cd "$REPO_DIR/go" && go build -o "$T/real-rgt-vault" ./cmd/rgt-vault )
  cat > "$T/wrapper-rgt-vault" <<WRAP
#!/bin/bash
case " \$* " in *" set "*) echo "wrapper: set refused" >&2; exit 1 ;; esac
exec -a "\$0" "$T/real-rgt-vault" "\$@"
WRAP
  chmod 755 "$T/wrapper-rgt-vault"
  expect_refused "stage.sh fails after the server is up" "stage.sh failed" env HOME="$T/real" DEMO="$T/failed2" RGT_VAULT_BIN="$T/wrapper-rgt-vault" "$HERE/stage.sh"
  [ -s "$T/failed2/serve.log" ] || die "the server never started: the check proves nothing"
  [ ! -s "$T/failed2/serve.pid" ] || die "serve.pid is still there after a failed stage"
  if command -v pgrep >/dev/null; then
    if pgrep -f "$T/failed2/bin/rgt-vault" >/dev/null; then die "the server is still running after a failed stage"; fi
    if pgrep -f "$T/failed2/bin/mockupstream" >/dev/null; then die "the mock upstream is still running after a failed stage"; fi
  fi
  ok "no server and no mock left running"
else
  note "go is not installed: skipped"
fi
step "RGT-512: no early-exit consumer on a live pipe (SIGPIPE under pipefail)"
# `producer | awk '... exit'`, `| head`, `| grep -q` stop reading at the first hit; the producer then gets
# SIGPIPE and, with pipefail, the pipeline fails with 141 whenever it is still writing. That is a race: it
# passed locally and died on CI at "4:10 The operator revokes the bot". Capture the output first.
# early_exit_pipes FILE...: file:line:text of every command that pipes into a consumer that stops reading
# early (head, grep -q/-m/--quiet/--max-count, sed ...q, an awk that exits, a `{ read; }` group). Lines
# continued after a trailing `|` or `\` are joined first; comment lines are skipped.
EARLY_EXIT_RE='(^|[^|])\|[[:space:]]*(\{[[:space:]]*)?(head\b|grep[^|]*([[:space:]]-[A-Za-z]*[qm]|--quiet|--silent|--max-count)|awk[^|]*\bexit\b|sed[^|]*[0-9/;[:space:]]q\b|read\b)'
early_exit_pipes() {
  local f
  for f in "$@"; do
    awk -v f="$f" '
      /^[[:space:]]*#/ { next }
      { cur = $0; cont = (cur ~ /\|[[:space:]]*$/ || cur ~ /\\$/); sub(/\\$/, "", cur) }
      { if (buf == "") start = NR; buf = (buf == "" ? cur : buf " " cur) }
      !cont { print f ":" start ":" buf; buf = "" }
      END { if (buf != "") print f ":" start ":" buf }' "$f" | grep -E -- "$EARLY_EXIT_RE" || true
  done
}
KIT_SCRIPTS=()
for f in "$HERE"/*.sh; do
  [ "$f" = "$HERE/guards-test.sh" ] || KIT_SCRIPTS+=("$f")   # this file holds the patterns as text
done
BAD=$(early_exit_pipes "${KIT_SCRIPTS[@]}")
[ -z "$BAD" ] || die "pipe into an early-exit consumer (capture the output first): $BAD"
ok "no demo script pipes into head, grep -q/-m, sed q, an awk that exits or a read group"
# The detector itself: every early-exit form is caught, the harmless ones are not.
CTL=$(mktemp "$T/ctl.XXXXXX")
while IFS= read -r form; do
  printf '%b\n' "$form" > "$CTL"
  [ -n "$(early_exit_pipes "$CTL")" ] || die "(control) not detected as an early-exit pipe: $form"
done <<'FORMS'
produce | head -1
produce | grep -qF x
produce | grep -E -q x
produce | grep --quiet x
produce | grep -m1 x
produce | grep --max-count=1 x
produce | sed 1q
produce | sed -n "/x/{p;q}"
produce | awk '$1 == "x" { print; exit }'
produce | { read -r x; }
produce |\n   head -1
produce \\\n   | head -1
FORMS
while IFS= read -r form; do
  printf '%b\n' "$form" > "$CTL"
  [ -z "$(early_exit_pipes "$CTL")" ] || die "(control) a harmless form was flagged: $form"
done <<'FORMS'
produce | sed -n '1,3p'
produce | grep -c x
produce | grep -v x
produce | while read -r l; do :; done
produce | awk '{ print }'
cmd || head -1
# produce | head -1
FORMS
ok "(control) the detector catches 12 early-exit forms and none of the harmless ones"
# The pattern really fails: a producer that outlives the consumer dies of SIGPIPE under pipefail.
if ( set -o pipefail; yes | head -1 >/dev/null ) 2>/dev/null; then
  die "test setup: expected the early-exit pipe to fail under pipefail"
else
  ok "(control) an early-exit pipe does fail under pipefail"
fi

step "guards-test: PASS"
