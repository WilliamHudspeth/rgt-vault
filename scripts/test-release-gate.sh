#!/usr/bin/env bash
# test-release-gate.sh: every gate case of scripts/release-gate.sh, run against a scratch
# repository with a local bare remote (RGT-532). Nothing here touches a real remote or tag.
#
# Usage: scripts/test-release-gate.sh
# shellcheck disable=SC2001,SC2015  # sed for indenting output; `A && B || C` as a counter
set -uo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
GATE=$ROOT/scripts/release-gate.sh
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
pass=0
failed=0

# expect_ok NAME CMD...      the command must succeed
# expect_fail NAME PATTERN CMD...   the command must fail and its output must match PATTERN
expect_ok() {
  local name=$1; shift
  if out=$("$@" 2>&1); then pass=$((pass + 1)); echo "ok    $name"
  else failed=$((failed + 1)); echo "FAIL  $name (expected success)"; echo "$out" | sed 's/^/        /'; fi
}
expect_fail() {
  local name=$1 pat=$2; shift 2
  if out=$("$@" 2>&1); then failed=$((failed + 1)); echo "FAIL  $name (expected failure)"; echo "$out" | sed 's/^/        /'
  elif ! grep -q -E -- "$pat" <<<"$out"; then failed=$((failed + 1)); echo "FAIL  $name (failed, but not with /$pat/)"; echo "$out" | sed 's/^/        /'
  else pass=$((pass + 1)); echo "ok    $name"; fi
}

# --- a scratch repository: bare remote + working clone -------------------------------------------
git init -q --bare -b master "$T/remote.git"
git clone -q "$T/remote.git" "$T/w" 2>/dev/null
cd "$T/w" || exit 1
git config user.email t@example.invalid; git config user.name t
git checkout -q -b master 2>/dev/null || true
commit() { echo "$1" >>f; git add f; git commit -q -m "$1"; }
commit one; git push -q origin master
M1=$(git rev-parse HEAD)
commit two; git push -q origin master
M2=$(git rev-parse HEAD)
git checkout -q -b side "$M2"; commit side-only
SIDE=$(git rev-parse HEAD)          # a commit that is NOT on master
git checkout -q master

tag_env() { # TAG SHA [REF_TYPE]  -> runs `release-gate.sh tag`
  REF_TYPE=${3:-tag} TAG=$1 GITHUB_SHA=$2 GITHUB_OUTPUT=$T/out "$GATE" tag
}
rm -f "$T/out"

echo "== tag: shape, branch, go/ tag"
git tag -a v0.4.0-rc1 -m rc1 "$M2"
expect_ok   "rc1 on master, no go/ tag yet (the normal start)" tag_env v0.4.0-rc1 "$M2"
grep -q '^tag=v0.4.0-rc1$' "$T/out" && { pass=$((pass + 1)); echo "ok    the tag is exported to later jobs"; } || { failed=$((failed + 1)); echo "FAIL  the tag is not exported"; }
git tag -a go/v0.4.0-rc1 -m rc1 "$M2"
expect_ok   "go/ tag already on the same commit" tag_env v0.4.0-rc1 "$M2"
git tag -a v0.4.1 -m x "$M2"; git tag -a go/v0.4.1 -m x "$M1"
expect_fail "go/ tag on a different commit" "different commits" tag_env v0.4.1 "$M2"
git tag -a v0.4.2 -m x "$SIDE"
expect_fail "tag not on master" "not on master" tag_env v0.4.2 "$SIDE"
expect_fail "the run is for another commit than the tag" "the run is for" tag_env v0.4.0-rc1 "$M1"
expect_fail "a branch ref, not a tag" "releases a tag" tag_env v0.4.0-rc1 "$M2" branch
for bad in v0.4 v00.4.0 v0.04.0 v0.4.0-rc10 v0.4.0-rc0 v0.4.0-beta1 v0.4.0-rc v1.0.0+build main; do
  git tag -f "$bad" "$M2" >/dev/null 2>&1 || true
  expect_fail "refuses '$bad'" "is not vX.Y.Z" tag_env "$bad" "$M2"
done
expect_fail "an unknown tag" "not in this clone" tag_env v9.9.9 "$M2"

echo "== tag-moved: the remote tags still point at the commit that was built"
git push -q origin v0.4.0-rc1
export TAG=v0.4.0-rc1 GITHUB_SHA=$M2
expect_ok   "annotated vX pushed, no go/ tag on the remote" "$GATE" tag-moved
git push -q origin go/v0.4.0-rc1
expect_ok   "both tags pushed" "$GATE" tag-moved
git tag -a -f v0.4.0-rc1 -m moved "$M1" >/dev/null; git push -q -f origin v0.4.0-rc1
expect_fail "vX moved on the remote after the run started" "the tag moved" "$GATE" tag-moved
git tag -a -f v0.4.0-rc1 -m rc1 "$M2" >/dev/null; git push -q -f origin v0.4.0-rc1
git tag -a -f go/v0.4.0-rc1 -m moved "$M1" >/dev/null; git push -q -f origin go/v0.4.0-rc1
expect_fail "go/vX moved on the remote" "the tag moved" "$GATE" tag-moved
git push -q origin :refs/tags/v0.4.0-rc1
expect_fail "vX deleted from the remote" "is gone" "$GATE" tag-moved
git push -q origin "$M2:refs/tags/v0.4.0-rc1"      # lightweight tags (no tag object) on the remote
git push -q -f origin "$M2:refs/tags/go/v0.4.0-rc1"
expect_ok   "lightweight tags are compared too" "$GATE" tag-moved
git push -q origin "$M1:refs/tags/v0.4.0-rc1" -f
expect_fail "a lightweight tag moved" "the tag moved" "$GATE" tag-moved
unset TAG GITHUB_SHA

echo "== checks: the latest run of every workflow, required workflows present"
run() { # PATH STATUS CONCLUSION CREATED ID
  printf '{"path":".github/workflows/%s","name":"%s","status":"%s","conclusion":%s,"created_at":"%s","id":%s}\n' \
    "$1" "$1" "$2" "$( [ "$3" = null ] && echo null || echo "\"$3\"")" "$4" "$5"
}
good_runs() {
  run ci.yml completed success 2026-12-13T01:00:00Z 1
  run review-gate.yml completed success 2026-12-13T01:00:01Z 2
  run quickstart.yml completed success 2026-12-13T01:00:02Z 3
  run codeql.yml completed success 2026-12-13T01:00:03Z 4
}
st_ok='{"state":"success","total_count":1}'
st_none='{"state":"pending","total_count":0}'
checks() { # RUNS-FILE STATUS-JSON
  printf '%s\n' "$2" >"$T/status.json"
  GATE_RUNS=$1 GATE_STATUS=$T/status.json GITHUB_SHA=$M2 "$GATE" checks
}
good_runs >"$T/runs-good"
expect_ok   "all required workflows green" checks "$T/runs-good" "$st_none"
expect_ok   "green, with a green legacy status" checks "$T/runs-good" "$st_ok"
{ good_runs; run release.yml in_progress null 2026-12-13T02:00:00Z 9; } >"$T/r"
expect_ok   "the release workflow's own run is ignored" checks "$T/r" "$st_none"
{ good_runs; run demo.yml completed skipped 2026-12-13T01:00:00Z 7; run scorecard.yml completed neutral 2026-12-13T01:00:00Z 8; } >"$T/r"
expect_ok   "skipped and neutral runs are fine" checks "$T/r" "$st_none"
{ good_runs; run ci.yml completed failure 2026-12-13T00:00:00Z 11; } >"$T/r"
expect_ok   "an OLD failed ci.yml run is superseded by the newer green one (re-run recovery)" checks "$T/r" "$st_none"
{ good_runs; run ci.yml completed failure 2026-12-13T03:00:00Z 12; } >"$T/r"
expect_fail "a NEWER failed ci.yml run beats the older green one (stale pass)" "ci.yml: failure" checks "$T/r" "$st_none"
{ good_runs; run codeql.yml in_progress null 2026-12-13T03:00:00Z 13; } >"$T/r"
expect_fail "a run still in progress" "codeql.yml: still in_progress" checks "$T/r" "$st_none"
{ good_runs; run quickstart.yml queued null 2026-12-13T03:00:00Z 14; } >"$T/r"
expect_fail "a queued run" "quickstart.yml: still queued" checks "$T/r" "$st_none"
for c in cancelled timed_out action_required startup_failure stale; do
  { good_runs; run review-gate.yml completed "$c" 2026-12-13T03:00:00Z 15; } >"$T/r"
  expect_fail "conclusion '$c'" "review-gate.yml: $c" checks "$T/r" "$st_none"
done
for w in ci.yml review-gate.yml quickstart.yml codeql.yml; do
  good_runs | grep -v "/$w" >"$T/r"
  expect_fail "required workflow $w has no run" "$w: no run on this commit" checks "$T/r" "$st_none"
done
: >"$T/r"
expect_fail "no workflow run at all" "no workflow run on this commit" checks "$T/r" "$st_none"
{ good_runs; run unrelated.yml completed failure 2026-12-13T03:00:00Z 16; } >"$T/r"
expect_fail "any other workflow that failed" "unrelated.yml: failure" checks "$T/r" "$st_none"
expect_fail "a failed legacy commit status" "commit status is failure" checks "$T/runs-good" '{"state":"failure","total_count":2}'
expect_fail "an errored legacy commit status" "commit status is error" checks "$T/runs-good" '{"state":"error","total_count":2}'
expect_fail "a pending legacy commit status" "commit status is pending" checks "$T/runs-good" '{"state":"pending","total_count":1}'
# Same workflow name in several suites (CodeQL-style duplicates): only the latest run per workflow counts.
{ good_runs; for i in 21 22 23; do run codeql.yml completed failure "2026-12-12T0$((i - 20)):00:00Z" $i; done; } >"$T/r"
expect_ok   "duplicate old failed runs of one workflow do not block a newer green run" checks "$T/r" "$st_none"

echo "== previous-tag: where the changelog starts"
prev() { TAG=$1 "$GATE" previous-tag; }
git tag -f v0.3.0 "$M1" >/dev/null; git tag -f v0.4.0-rc1 "$M2" >/dev/null; git tag -f v0.4.0-rc2 "$M2" >/dev/null
git tag -f v0.4.0 "$M2" >/dev/null; git tag -f v0.4.1-rc1 "$M2" >/dev/null; git tag -f v0.4.1 "$M2" >/dev/null
git tag -f go/v0.4.0 "$M2" >/dev/null
check_prev() { local got; got=$(prev "$1" 2>&1); if [ "$got" = "$2" ]; then pass=$((pass + 1)); echo "ok    previous of $1 is '${2:-<none>}'"; else failed=$((failed + 1)); echo "FAIL  previous of $1: got '$got', want '$2'"; fi; }
check_prev v0.4.0-rc1 v0.3.0
check_prev v0.4.0-rc2 v0.4.0-rc1
check_prev v0.4.0 v0.3.0
check_prev v0.4.1-rc1 v0.4.0
check_prev v0.4.1 v0.4.0
check_prev v0.3.0 ""

echo "== pinned: the install page pins the version being released"
expect_ok   "v0.4.0-rc1 leads to the pinned 0.4.0" bash -c "cd '$ROOT' && TAG=v0.4.0-rc1 '$GATE' pinned"
expect_ok   "v0.4.0 is the pinned version"        bash -c "cd '$ROOT' && TAG=v0.4.0 '$GATE' pinned"
expect_fail "v0.4.1 is not what the page pins"    "pins v0.4.0 but v0.4.1" bash -c "cd '$ROOT' && TAG=v0.4.1 '$GATE' pinned"

echo
echo "release-gate tests: ${pass} passed, ${failed} failed"
[ "$failed" -eq 0 ]
