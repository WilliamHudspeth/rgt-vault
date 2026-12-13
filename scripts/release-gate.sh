#!/usr/bin/env bash
# release-gate.sh: the checks release.yml makes before it builds a release (RGT-532).
# Kept in a script so scripts/test-release-gate.sh can run every case against a scratch
# repository with a local bare remote.
#
#   tag            TAG is a release tag (vX.Y.Z or vX.Y.Z-rcN), the run is for it, it is on
#                  master, and go/TAG is either absent or on the same commit.
#                  env: REF_TYPE TAG GITHUB_SHA [GITHUB_OUTPUT]
#   tag-moved      the tags on the remote still point at GITHUB_SHA (run right before building).
#                  env: TAG GITHUB_SHA
#   checks         every workflow that ran on GITHUB_SHA finished green, in its LATEST run, and
#                  the required workflows ran at all.
#                  env: GITHUB_SHA GITHUB_REPOSITORY GH_TOKEN, optional RELEASE_REQUIRED_WORKFLOWS
#                  (test seam: GATE_RUNS=<json lines of workflow runs>, GATE_STATUS=<combined status json>)
#   previous-tag   print the tag the changelog starts at (see below).   env: TAG
#   pinned         docs/getting-started/installation.md pins the version being released.   env: TAG
#
# Tags: the Go module lives in go/, so `go install ...@vX.Y.Z` needs the tag go/vX.Y.Z. Pushing it
# makes that Go version public and permanent (the module proxy never forgets it; `@latest` resolves
# to the newest go/ tag, a release candidate included). So the workflow is triggered by vX.Y.Z
# ALONE, and go/vX.Y.Z is pushed by a person after reading the draft (docs/development/releasing.md).
# Here go/<tag> may therefore be absent; if it exists it must be on the same commit.
#
# Tag shape: no leading zeros, and release candidates are -rc1 to -rc9 only: semver compares
# "rc10" before "rc9" (alphanumeric identifiers compare as text).
set -euo pipefail

TAG_RE='^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-rc[1-9])?$'
fail() { echo "::error::$*"; exit 1; }

cmd_tag() {
  : "${TAG:?}" "${GITHUB_SHA:?}"
  [ "${REF_TYPE:-}" = tag ] || fail "this workflow releases a tag; run it with a tag (v0.4.0), not '$TAG'"
  [[ $TAG =~ $TAG_RE ]] || fail "'$TAG' is not vX.Y.Z or vX.Y.Z-rcN (N is 1 to 9, no leading zeros)"
  local commit
  commit=$(git rev-parse --verify --quiet "refs/tags/${TAG}^{commit}") || fail "tag $TAG is not in this clone"
  [ "$commit" = "$GITHUB_SHA" ] || fail "tag $TAG is ${commit}, the run is for ${GITHUB_SHA}"
  local gotag
  if gotag=$(git rev-parse --verify --quiet "refs/tags/go/${TAG}^{commit}"); then
    [ "$gotag" = "$commit" ] || fail "go/${TAG} (${gotag}) and ${TAG} (${commit}) point at different commits"
    echo "go/${TAG} exists and is on the same commit."
  else
    echo "go/${TAG} does not exist yet: push it after you have read the draft, before you publish it."
  fi
  # Releases come from master only.
  git fetch --no-tags origin master:refs/remotes/origin/master
  git merge-base --is-ancestor "$commit" origin/master || fail "${TAG} (${commit}) is not on master"
  [ -z "${GITHUB_OUTPUT:-}" ] || echo "tag=${TAG}" >>"$GITHUB_OUTPUT"
  echo "Releasing ${TAG} at ${commit}."
}

# remote_commit REF: the commit the remote REF (a tag, annotated or not) points at, or empty.
remote_commit() {
  local out c
  out=$(git ls-remote origin "refs/tags/$1" "refs/tags/$1^{}")
  # An annotated tag lists "refs/tags/X" (the tag object) and "refs/tags/X^{}" (the commit).
  c=$(awk -v r="refs/tags/$1" '$2 == r "^{}" { print $1 }' <<<"$out")
  [ -n "$c" ] || c=$(awk -v r="refs/tags/$1" '$2 == r { print $1 }' <<<"$out")
  printf '%s\n' "$c"
}

cmd_tag_moved() {
  : "${TAG:?}" "${GITHUB_SHA:?}"
  local t c
  for t in "$TAG" "go/$TAG"; do
    c=$(remote_commit "$t" || true)
    if [ -z "$c" ]; then
      [ "$t" = "go/$TAG" ] && continue   # not pushed yet: allowed
      fail "tag $t is gone from the remote"
    fi
    [ "$c" = "$GITHUB_SHA" ] || fail "tag $t on the remote is ${c}, the run built ${GITHUB_SHA}: the tag moved"
  done
  echo "the tags on the remote still point at ${GITHUB_SHA}"
}

cmd_checks() {
  : "${GITHUB_SHA:?}"
  local work runs status
  work=$(mktemp -d)
  trap 'rm -rf "$work"' RETURN
  runs=$work/runs.jsonl
  status=$work/status.json
  if [ -n "${GATE_RUNS:-}" ]; then
    cp "$GATE_RUNS" "$runs"; cp "${GATE_STATUS:?}" "$status"
  else
    : "${GITHUB_REPOSITORY:?}"
    gh api --paginate "repos/${GITHUB_REPOSITORY}/actions/runs?head_sha=${GITHUB_SHA}&per_page=100" --jq '.workflow_runs[]' >"$runs"
    gh api "repos/${GITHUB_REPOSITORY}/commits/${GITHUB_SHA}/status" >"$status"
  fi
  RELEASE_REQUIRED_WORKFLOWS=${RELEASE_REQUIRED_WORKFLOWS:-"ci.yml review-gate.yml quickstart.yml codeql.yml"} \
    python3 -I - "$runs" "$status" <<'PY' || fail "the commit is not green (see above). Wait for its checks, or fix it, then re-run this workflow on the tag: Actions > Release > Run workflow, 'Use workflow from' the tag."
import json, os, sys

runs = [json.loads(line) for line in open(sys.argv[1]) if line.strip()]
status = json.load(open(sys.argv[2]))
required = os.environ["RELEASE_REQUIRED_WORKFLOWS"].split()
GOOD = {"success", "skipped", "neutral"}

latest = {}
for r in runs:
    path = r.get("path") or r.get("name") or ""
    if path.endswith("/release.yml") or path == "release.yml":
        continue  # this very workflow
    key = (r.get("created_at") or "", r.get("id") or 0)
    if path not in latest or key > latest[path][0]:
        latest[path] = (key, r)

problems = []
for path, (_, r) in sorted(latest.items()):
    if r.get("status") != "completed":
        problems.append(f"{path}: still {r.get('status')} (run {r.get('id')})")
    elif r.get("conclusion") not in GOOD:
        problems.append(f"{path}: {r.get('conclusion')} (run {r.get('id')})")
have = {p.rsplit("/", 1)[-1] for p in latest}
for w in required:
    if w not in have:
        problems.append(f"{w}: no run on this commit (a required workflow)")
if status.get("state") in ("failure", "error"):
    problems.append(f"commit status is {status['state']}")
elif status.get("state") == "pending" and status.get("total_count", 0) > 0:
    problems.append("commit status is pending")
if not latest:
    problems.append("no workflow run on this commit at all")

for path, (_, r) in sorted(latest.items()):
    print(f"  {path}: {r.get('status')}/{r.get('conclusion')}")
if problems:
    for p in problems:
        print(f"::error::{p}")
    sys.exit(1)
print("all workflows on the commit are green")
PY
}

# The changelog of a release candidate starts at the newest older tag; the changelog of a final
# release starts at the newest older FINAL tag, so v0.4.0 lists everything since v0.3.0, not
# only what changed after v0.4.0-rc1. (For v0.4.0-rc1, the first Go release, that is the old
# v0.3.0 tag, so the generated changelog is long: the notes' Highlights are the summary.)
cmd_previous_tag() {
  : "${TAG:?}"
  [[ $TAG =~ $TAG_RE ]] || fail "'$TAG' is not a release tag"
  local final=1 t seen=0
  [[ $TAG == *-rc* ]] && final=0
  while IFS= read -r t; do
    if [ "$t" = "$TAG" ]; then seen=1; continue; fi
    [ "$seen" -eq 1 ] || continue
    [[ $t =~ $TAG_RE ]] || continue
    if [ "$final" -eq 1 ] && [[ $t == *-rc* ]]; then continue; fi
    echo "$t"; return 0
  done < <(git -c versionsort.suffix=-rc tag --list 'v*' --sort=-version:refname)
  return 0   # no earlier tag: print nothing
}

cmd_pinned() {
  : "${TAG:?}"
  local pinned base
  pinned=$("$(dirname "${BASH_SOURCE[0]}")/install-check.sh" --print-tag)
  base=${TAG%%-rc*}
  echo "installation.md pins ${pinned}; releasing ${TAG}"
  [ "$pinned" = "$base" ] || fail "installation.md pins ${pinned} but ${base} is being released: update the page first"
}

case "${1:-}" in
  tag) cmd_tag ;;
  tag-moved) cmd_tag_moved ;;
  checks) cmd_checks ;;
  previous-tag) cmd_previous_tag ;;
  pinned) cmd_pinned ;;
  *) echo "usage: $0 tag|tag-moved|checks|previous-tag|pinned" >&2; exit 2 ;;
esac
