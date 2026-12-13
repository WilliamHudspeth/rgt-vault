#!/usr/bin/env bash
# Checks of the kit's own safety rails (RGT-529 review): stage.sh, teardown.sh --purge and run-all.sh
# must never touch a directory they did not create, the home/vault guard must hold when $HOME is a
# symlink, assert_lacks must not print a credential, a failed stage must not leave the mock running.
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
trap 'chmod -R u+rwx "$T" 2>/dev/null || true; rm -rf "$T"' EXIT
mkdir -p "$T/real/.secure-vault" "$T/real/.config/rgt-vault"
ln -s "$T/real" "$T/link"          # HOME is a symlink
echo precious > "$T/real/.secure-vault/vault.db"

# expect_refused LABEL CMD...: CMD must fail, and must not print the word "PASSED"
expect_refused() {
  local label=$1; shift
  local out rc=0
  out=$("$@" 2>&1) || rc=$?
  [ "$rc" -ne 0 ] || die "$label: expected a refusal, got success: $out"
  ok "$label"
}
mode_of() { stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1"; }

step "MED-1: a directory the kit did not create is never chmod'ed, filled or deleted"
mkdir -p "$T/mine"; chmod 755 "$T/mine"; echo "my notes" > "$T/mine/notes.txt"
expect_refused "stage.sh refuses an existing directory with user files" env HOME="$T/real" DEMO="$T/mine" "$HERE/stage.sh"
[ "$(mode_of "$T/mine")" = 755 ] || die "stage.sh changed the mode of the user's directory"
[ ! -e "$T/mine/.kit" ] || die "stage.sh planted .kit in the user's directory"
[ "$(cat "$T/mine/notes.txt")" = "my notes" ] || die "the user's file changed"
ok "mode, marker and contents of the directory are unchanged"
expect_refused "teardown.sh --purge refuses it" env HOME="$T/real" DEMO="$T/mine" "$HERE/teardown.sh" --purge
[ -f "$T/mine/notes.txt" ] || die "teardown --purge deleted the user's directory"
# a leftover marker planted by an older kit version is not enough to delete the home or the vault
expect_refused "teardown.sh --purge refuses the home directory even with a .kit marker" \
  env HOME="$T/real" DEMO="$T/real" "$HERE/teardown.sh" --purge
# the two files run-all.sh creates before it calls stage.sh are allowed
mkdir -p "$T/runall"; : > "$T/runall/.stamp"; : > "$T/runall/transcript.log"
( HOME="$T/real"; DEMO="$T/runall"; guard_demo_dir ) || die "the guard refused a directory holding only .stamp and transcript.log"
ok ".stamp and transcript.log alone are accepted"
mkdir -p "$T/empty"
( HOME="$T/real"; DEMO="$T/empty"; guard_demo_dir ) || die "the guard refused an empty directory"
( HOME="$T/real"; DEMO="$T/does/not/exist/yet"; guard_demo_dir ) || die "the guard refused a new directory"
ok "an empty and a new directory are accepted"

step "MED-2: the home / vault guard holds when \$HOME is a symlink"
for d in "$T/real" "$T/real/.secure-vault" "$T/real/.config/rgt-vault" "$T/real/.config/rgt-vault/sub" "$T/real/.secure-vault/new"; do
  expect_refused "HOME=symlink, DEMO=$d (the real path)" env HOME="$T/link" DEMO="$d" "$HERE/stage.sh"
done
for d in "$T/link" "$T/link/.secure-vault" "$T/link/.config/rgt-vault/x"; do
  expect_refused "HOME=symlink, DEMO=$d (the symlink spelling)" env HOME="$T/real" DEMO="$d" "$HERE/stage.sh"
done
[ "$(cat "$T/real/.secure-vault/vault.db")" = precious ] || die "the vault file changed"
if [ -e "$T/real/.kit" ] || [ -e "$T/real/.secure-vault/.kit" ]; then die "a .kit marker was planted"; fi
ok "nothing under the fake home was touched"

step "LOW-3: assert_lacks never prints the forbidden value"
out=$( ( OUT="the key is s3cr3t-value here"; assert_lacks "no credential" "s3cr3t-value" "$OUT" ) 2>&1 ) && die "assert_lacks passed on a leak"
case $out in *s3cr3t-value*) die "assert_lacks printed the credential: $out" ;; esac
case $out in *"value withheld"*) ok "assert_lacks fails without printing the value" ;; *) die "unexpected message: $out" ;; esac

step "LOW-4: run-all.sh checks the directory before it changes anything"
before=$(find "$T/mine" | sort | tr '\n' ' ')
expect_refused "run-all.sh refuses an existing directory with user files" env HOME="$T/real" DEMO="$T/mine" "$HERE/run-all.sh"
[ "$(mode_of "$T/mine")" = 755 ] || die "run-all.sh changed the mode first"
[ "$(find "$T/mine" | sort | tr '\n' ' ')" = "$before" ] || die "run-all.sh added files (.stamp, transcript.log) first"
ok "mode and contents unchanged"

step "LOW-5: a failed stage stops the mock upstream"
if command -v go >/dev/null; then
  printf '#!/bin/sh\nexit 1\n' > "$T/failing-rgt-vault"; chmod 755 "$T/failing-rgt-vault"
  expect_refused "stage.sh fails when rgt-vault init fails" env HOME="$T/real" DEMO="$T/failed" RGT_VAULT_BIN="$T/failing-rgt-vault" "$HERE/stage.sh"
  [ -s "$T/failed/upstream.log" ] || [ -d "$T/failed/upstream" ] || die "the mock upstream never started: the check proves nothing"
  [ ! -s "$T/failed/upstream.pid" ] || die "upstream.pid is still there after a failed stage"
  if command -v pgrep >/dev/null && pgrep -f "$T/failed/bin/mockupstream" >/dev/null; then die "the mock upstream is still running after a failed stage"; fi
  ok "no mock upstream left running"
else
  note "go is not installed: skipped"
fi
step "guards-test: PASS"
