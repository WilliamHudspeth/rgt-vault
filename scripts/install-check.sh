#!/usr/bin/env bash
# install-check.sh: run the documented install commands literally (RGT-532).
#
# docs/getting-started/installation.md is the source of truth. From it this script extracts
# every fenced block whose info string is
#     bash install-check          download, verify the checksum, install, print the version
#     bash install-check-go       `go install ...@vX.Y.Z`
#     powershell install-check    the Windows version of the first block
# and runs them in a throwaway directory. Nothing is re-typed here. The script changes only
# the lines that hold a place or a version, and each substitution must match a line in the
# block, or the script fails: that is the drift check.
#
# Modes (exactly one):
#   --dist DIR [--tag vX.Y.Z[-rcN]]
#                         DIR is a GoReleaser output directory (a --snapshot build, or the
#                         real one in the release workflow). Serves it on http://127.0.0.1:PORT
#                         and points the documented download base at it. `go install` is run
#                         against a local clone of this checkout that carries the two tags the
#                         release will carry (vX.Y.Z and go/vX.Y.Z), so the module path and
#                         the subdirectory-module tag convention are tested too. --tag says
#                         which version the artifacts were built as when that is not the one
#                         the page pins (a release candidate); default: the page's.
#   --release vX.Y.Z[-rcN]  Run the documented commands against the real, published GitHub
#                         release of that tag (and the real Go module proxy). The version in
#                         the doc is replaced by the tag's, so a release candidate can be
#                         checked while the page pins the final version.
#   --print-tag           Print the tag the installation page pins (e.g. v0.4.0) and exit.
#
# Options:
#   --platform unix|windows   unix (default): the bash blocks. windows: the PowerShell block
#                             (needs pwsh; run it from Git Bash on a Windows runner).
#   --skip-go                 do not run the `go install` block.
#
# Environment:
#   INSTALL_DOC   check another copy of installation.md
#   INSTALL_CHECK_REQUIRE_CLEAN=1   fail if `rgt-vault version` says "dirty" (CI and the release set it)
#
# Needs: bash, curl, awk, sed, grep, sha256sum or shasum, python3 (--dist: a static file server),
# git and go (go install). Run it from a checkout (the go install check clones it).
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
DOC=${INSTALL_DOC:-$ROOT/docs/getting-started/installation.md}
MODE=
ARG=
TAG=
PLATFORM=unix
SKIP_GO=0
OWNER_REPO=WilliamHudspeth/rgt-vault

die() { echo "install-check: FAIL: $*" >&2; exit 1; }
note() { echo "install-check: $*"; }

while [ "$#" -gt 0 ]; do
  case "$1" in
    --dist) MODE=dist; ARG=${2:?--dist needs a directory}; shift ;;
    --tag) TAG=${2:?--tag needs a tag}; shift ;;
    --release) MODE=release; ARG=${2:?--release needs a tag}; shift ;;
    --print-tag) MODE=print-tag ;;
    --platform) PLATFORM=${2:?--platform needs unix or windows}; shift ;;
    --skip-go) SKIP_GO=1 ;;
    *) echo "usage: $0 (--dist DIR | --release TAG | --print-tag) [--platform unix|windows] [--skip-go]" >&2; exit 2 ;;
  esac
  shift
done
[ -n "$MODE" ] || { echo "usage: $0 (--dist DIR | --release TAG | --print-tag) [--platform unix|windows] [--skip-go]" >&2; exit 2; }
case "$PLATFORM" in unix | windows) ;; *) die "--platform must be unix or windows" ;; esac
[ -f "$DOC" ] || die "no such file: $DOC"

# block INFO: the body of every fenced block whose info string is exactly INFO, in order.
block() {
  awk -v want="$1" '
    /^```/ {
      if (inb) { inb = 0; next }
      info = substr($0, 4); sub(/[ \t]+$/, "", info)
      if (info == want) { inb = 1 }
      next
    }
    inb { print }
  ' "$DOC"
}

# subst FILE PREFIX NEWLINE: replace every line that STARTS with PREFIX; fail if no line does
# (a reworded doc line, with the prefix mid-line, must not pass unsubstituted).
subst() {
  local file=$1 prefix=$2 newline=$3
  NEWLINE=$newline PREFIX=$prefix awk '
    index($0, ENVIRON["PREFIX"]) == 1 { print ENVIRON["NEWLINE"]; n++; next }
    { print }
    END { if (n == 0) exit 3 }
  ' "$file" >"$file.new" || { rm -f "$file.new"; die "the documented block has no line starting with '$prefix'"; }
  mv "$file.new" "$file"
}

# --- what the page documents ---------------------------------------------------------------

grep -q '/releases/latest' "$DOC" && die "$DOC mentions /releases/latest: a pre-release has no 'latest'; pin the tag"

unix_block=$(block "bash install-check")
go_block=$(block "bash install-check-go")
ps_block=$(block "powershell install-check")
[ -n "$unix_block" ] || die "$DOC has no 'bash install-check' block"
[ -n "$go_block" ] || die "$DOC has no 'bash install-check-go' block"
[ -n "$ps_block" ] || die "$DOC has no 'powershell install-check' block"

DOC_VERSION=$(printf '%s\n' "$unix_block" | sed -n 's/^VERSION=//p' | head -n1 | tr -d '"')
version_re='^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-rc[1-9])?$'
[[ $DOC_VERSION =~ $version_re ]] || die "the VERSION= line of the bash block is not a version: '$DOC_VERSION'"
# The three blocks must pin the same version.
printf '%s\n' "$go_block" | grep -q -F "/go/cmd/rgt-vault@v${DOC_VERSION}" ||
  die "the go install block does not pin @v${DOC_VERSION} (the bash block's VERSION)"
printf '%s\n' "$ps_block" | grep -q -F "\$Version = \"${DOC_VERSION}\"" ||
  die "the PowerShell block does not pin \$Version = \"${DOC_VERSION}\""
# The download base must be the tag-pinned release URL of this repository.
printf '%s\n' "$unix_block" | grep -q -F "https://github.com/${OWNER_REPO}/releases/download/v\${VERSION}" ||
  die "the bash block's BASE is not https://github.com/${OWNER_REPO}/releases/download/v\${VERSION}"
printf '%s\n' "$ps_block" | grep -q -F "https://github.com/${OWNER_REPO}/releases/download/v\$Version" ||
  die "the PowerShell block's \$Base is not https://github.com/${OWNER_REPO}/releases/download/v\$Version"

if [ "$MODE" = print-tag ]; then
  echo "v${DOC_VERSION}"
  exit 0
fi

VERSION=$DOC_VERSION
[ "$MODE" != release ] || TAG=$ARG
if [ -n "$TAG" ]; then
  [[ $TAG == v* ]] || die "a tag looks like v0.4.0-rc1, got '$TAG'"
  VERSION=${TAG#v}
  [[ $VERSION =~ $version_re ]] || die "'$TAG' is not vX.Y.Z or vX.Y.Z-rcN (N is 1 to 9)"
fi
note "checking the installation page's commands for v${VERSION} (page pins v${DOC_VERSION}), mode ${MODE}, platform ${PLATFORM}"

WORK=$(mktemp -d)
SERVER_PIDS=()
SERVER_STOPS=()

# stop_servers: ask every dist server to shut down (it exits when its stop file appears), wait
# for it to be gone, and only then force it. On Windows a running server (or a process whose
# working directory is inside WORK) keeps a handle that makes `rm -r` fail with "Device or
# resource busy", so nothing is removed before the servers have exited.
stop_servers() {
  local i pid n
  for ((i = 0; i < ${#SERVER_PIDS[@]}; i++)); do : >"${SERVER_STOPS[$i]}"; done
  for ((i = 0; i < ${#SERVER_PIDS[@]}; i++)); do
    pid=${SERVER_PIDS[$i]}
    for n in $(seq 1 50); do kill -0 "$pid" 2>/dev/null || break; sleep 0.1; done
    if kill -0 "$pid" 2>/dev/null; then kill "$pid" 2>/dev/null || true; sleep 0.5; fi
    if kill -0 "$pid" 2>/dev/null; then kill -9 "$pid" 2>/dev/null || true; fi
    wait "$pid" 2>/dev/null || true
  done
  SERVER_PIDS=()
}

# cleanup runs on every exit. It never changes the exit status: the assertions have already
# decided that. Removing the temporary directory is best effort (bounded retries: a virus
# scanner or a just-exited process can hold a file for a moment on Windows).
cleanup() {
  local rc=$? n
  trap - EXIT
  set +e
  stop_servers
  chmod -R u+w "$WORK" 2>/dev/null
  for n in 1 2 3 4 5; do
    rm -rf "$WORK" 2>/dev/null
    [ ! -e "$WORK" ] && break
    sleep 1
  done
  [ ! -e "$WORK" ] || echo "install-check: warning: could not remove $WORK (ignored)" >&2
  exit "$rc"
}
trap cleanup EXIT

# serve DIR: serve DIR on a free loopback port; the URL is left in SERVED_URL. The server is a
# few lines of Python (not `http.server` run inside DIR): it takes DIR as an argument, so its
# working directory is not inside anything we delete, it picks its own port, and it exits
# cleanly when its stop file appears (see stop_servers).
SERVED_URL=
serve() {
  local dir=$1 py n port stop portfile
  py=$(command -v python3 || command -v python) || die "python3 is needed to serve a dist directory"
  n=${#SERVER_PIDS[@]}
  stop=$WORK/stop-$n
  portfile=$WORK/port-$n
  "$py" -I -c '
import functools, http.server, os, socketserver, sys, threading, time
directory, stop, portfile = sys.argv[1:4]
handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=directory)
class Server(socketserver.ThreadingMixIn, socketserver.TCPServer):
    # Not http.server.HTTPServer: its server_bind() does a reverse-DNS lookup (getfqdn), which
    # takes many seconds on some hosted macOS runners.
    daemon_threads = True
httpd = Server(("127.0.0.1", 0), handler)
with open(portfile + ".tmp", "w") as f:
    f.write(str(httpd.server_address[1]))
os.replace(portfile + ".tmp", portfile)
def watch():
    while not os.path.exists(stop):
        time.sleep(0.1)
    httpd.shutdown()
threading.Thread(target=watch, daemon=True).start()
httpd.serve_forever()
httpd.server_close()
' "$dir" "$stop" "$portfile" >"$WORK/http-$n.log" 2>&1 &
  SERVER_PIDS+=("$!")
  SERVER_STOPS+=("$stop")
  for _ in $(seq 1 300); do [ -s "$portfile" ] && break; sleep 0.1; done
  [ -s "$portfile" ] || die "the local file server did not start: $(cat "$WORK/http-$n.log" 2>/dev/null)"
  port=$(cat "$portfile")
  for _ in $(seq 1 50); do
    curl -fsS -o /dev/null "http://127.0.0.1:${port}/checksums.txt" 2>/dev/null && break
    sleep 0.2
  done
  curl -fsS -o /dev/null "http://127.0.0.1:${port}/checksums.txt" || die "the local file server did not answer"
  SERVED_URL="http://127.0.0.1:${port}"
}

# --- dist mode: check the artifacts, then serve them ---------------------------------------

BASE_URL=
if [ "$MODE" = dist ]; then
  DIST=$(cd "$ARG" && pwd) || die "no such directory: $ARG"
  [ -f "$DIST/checksums.txt" ] || die "$DIST/checksums.txt is missing"
  n=0
  for os in Linux Darwin; do
    for arch in x86_64 arm64; do
      a="rgt-vault-go_${os}_${arch}.tar.gz"
      [ -f "$DIST/$a" ] || die "$DIST/$a is missing"
      [ -f "$DIST/$a.sbom.json" ] || die "$DIST/$a.sbom.json (SBOM) is missing"
      grep -q " ${a}\$" "$DIST/checksums.txt" || die "checksums.txt does not list $a"
      n=$((n + 1))
    done
  done
  for arch in x86_64 arm64; do
    a="rgt-vault-go_Windows_${arch}.zip"
    [ -f "$DIST/$a" ] || die "$DIST/$a is missing"
    [ -f "$DIST/$a.sbom.json" ] || die "$DIST/$a.sbom.json (SBOM) is missing"
    grep -q " ${a}\$" "$DIST/checksums.txt" || die "checksums.txt does not list $a"
    n=$((n + 1))
  done
  [ "$n" -eq 6 ] || die "expected six archives, found $n"
  note "dist ok: six archives, six SBOMs, checksums.txt"

  serve "$DIST"
  BASE_URL=$SERVED_URL
fi

# tampered_serve: serve a copy of the dist directory in which every archive has an extra byte, and
# leave its URL in SERVED_URL. checksums.txt is the original, so every checksum check must fail.
tampered_serve() {
  mkdir -p "$WORK/dist-tampered"
  cp "$DIST"/checksums.txt "$DIST"/*.tar.gz "$DIST"/*.zip "$WORK/dist-tampered/"
  for f in "$WORK"/dist-tampered/*.tar.gz "$WORK"/dist-tampered/*.zip; do printf x >>"$f"; done
  serve "$WORK/dist-tampered"
}

check_version_output() { # OUTPUT-FILE LABEL
  if [ -n "${INSTALL_CHECK_REQUIRE_CLEAN:-}" ] && grep -q -E ", dirty\)" "$1"; then
    echo "--- output ---" >&2; cat "$1" >&2
    die "$2: the binary says 'dirty': it was built from a modified tree"
  fi
  grep -q -E "^rgt-vault version ${VERSION//./\\.} \(commit " "$1" || {
    echo "--- output ---" >&2; cat "$1" >&2
    die "$2: 'rgt-vault version' did not print 'rgt-vault version ${VERSION} (commit ...'"
  }
}

# --- the release archive -------------------------------------------------------------------

mkdir -p "$WORK/run" "$WORK/bin"
if [ "$PLATFORM" = unix ]; then
  printf '%s\n' "$unix_block" >"$WORK/archive.sh"
  subst "$WORK/archive.sh" "VERSION=" "VERSION=\"${VERSION}\""
  subst "$WORK/archive.sh" "INSTALL_DIR=" "INSTALL_DIR=\"${WORK}/bin\""
  [ -z "$BASE_URL" ] || subst "$WORK/archive.sh" "BASE=" "BASE=\"${BASE_URL}\""
  note "running the documented 'bash install-check' block"
  (cd "$WORK/run" && HOME="$WORK/home" bash -euo pipefail "$WORK/archive.sh") >"$WORK/archive.out" 2>&1 ||
    { cat "$WORK/archive.out" >&2; die "the documented archive install failed"; }
  cat "$WORK/archive.out"
  check_version_output "$WORK/archive.out" "archive install"
  note "archive install ok"
  if [ "$MODE" = dist ]; then
    # Negative test: every archive is corrupted; the documented block, pasted into a plain shell
    # (NO set -e, NO pipefail), must install nothing and say so.
    tampered_serve
    printf '%s\n' "$unix_block" >"$WORK/tampered.sh"
    subst "$WORK/tampered.sh" "VERSION=" "VERSION=\"${VERSION}\""
    subst "$WORK/tampered.sh" "INSTALL_DIR=" "INSTALL_DIR=\"${WORK}/bin-tampered\""
    subst "$WORK/tampered.sh" "BASE=" "BASE=\"${SERVED_URL}\""
    mkdir -p "$WORK/run-tampered"
    (cd "$WORK/run-tampered" && HOME="$WORK/home" bash "$WORK/tampered.sh") >"$WORK/tampered.out" 2>&1 || true
    cat "$WORK/tampered.out"
    grep -q "nothing was installed" "$WORK/tampered.out" || die "tampered archive: the block did not say 'nothing was installed'"
    [ ! -e "$WORK/bin-tampered/rgt-vault" ] || die "tampered archive: the binary was installed"
    [ ! -e "$WORK/run-tampered/rgt-vault" ] || die "tampered archive: the block unpacked it"
    note "a tampered archive is refused by the documented block, run without set -e"
  fi
else
  command -v pwsh >/dev/null 2>&1 || die "--platform windows needs pwsh"
  printf '%s\n' "$ps_block" >"$WORK/archive.ps1"
  # shellcheck disable=SC2016  # PowerShell variables, not shell ones
  subst "$WORK/archive.ps1" '$Version = ' "\$Version = \"${VERSION}\""
  WINWORK=$(cygpath -m "$WORK" 2>/dev/null || echo "$WORK")   # pwsh does not read /tmp/... paths
  # shellcheck disable=SC2016
  subst "$WORK/archive.ps1" '$InstallDir = ' "\$InstallDir = \"${WINWORK}/bin\""
  # shellcheck disable=SC2016
  [ -z "$BASE_URL" ] || subst "$WORK/archive.ps1" '$Base = ' "\$Base = \"${BASE_URL}\""
  note "running the documented 'powershell install-check' block"
  (cd "$WORK/run" && pwsh -NoProfile -NonInteractive -File "$(cygpath -m "$WORK/archive.ps1" 2>/dev/null || echo "$WORK/archive.ps1")") >"$WORK/archive.out" 2>&1 ||
    { cat "$WORK/archive.out" >&2; die "the documented PowerShell install failed"; }
  cat "$WORK/archive.out"
  check_version_output "$WORK/archive.out" "PowerShell install"
  note "PowerShell install ok"
  if [ "$MODE" = dist ]; then
    tampered_serve
    cp "$WORK/archive.ps1" "$WORK/tampered.ps1"
    # shellcheck disable=SC2016
    subst "$WORK/tampered.ps1" '$InstallDir = ' "\$InstallDir = \"${WINWORK}/bin-tampered\""
    # shellcheck disable=SC2016
    subst "$WORK/tampered.ps1" '$Base = ' "\$Base = \"${SERVED_URL}\""
    mkdir -p "$WORK/run-tampered"
    (cd "$WORK/run-tampered" && pwsh -NoProfile -NonInteractive -File "$(cygpath -m "$WORK/tampered.ps1" 2>/dev/null || echo "$WORK/tampered.ps1")") >"$WORK/tampered.out" 2>&1 || true
    cat "$WORK/tampered.out"
    grep -q "nothing was installed" "$WORK/tampered.out" || die "tampered archive: the PowerShell block did not say 'nothing was installed'"
    [ ! -e "$WORK/bin-tampered/rgt-vault.exe" ] || die "tampered archive: the binary was installed"
    [ ! -d "$WORK/run-tampered/rgt-vault-unpacked" ] || die "tampered archive: the block unpacked it"
    note "a tampered archive is refused by the documented PowerShell block"
  fi
fi

# --- go install ----------------------------------------------------------------------------

if [ "$SKIP_GO" -eq 0 ] && [ "$PLATFORM" = unix ]; then
  command -v go >/dev/null 2>&1 || die "go is not installed (use --skip-go to skip the go install block)"
  printf '%s\n' "$go_block" >"$WORK/go.sh"
  subst "$WORK/go.sh" "go install " "$(grep '^go install ' "$WORK/go.sh" | head -n1 | sed -E "s|@v[0-9][^ ]*\$|@v${VERSION}|")"
  GOWORK=$WORK/gopath
  mkdir -p "$GOWORK"
  gofail() { echo "--- output ---" >&2; cat "$WORK/go.out" >&2; die "$1"; }
  if [ "$MODE" = dist ]; then
    # The module is fetched straight from git (no proxy), from a clone of this checkout that
    # has the tags a release has. insteadOf points the GitHub URL at the clone.
    # The tags go on the exact commit under test (a detached HEAD in CI, a merge commit, a tag
    # checkout), pushed from the checkout itself; the checkout must not be shallow.
    head_sha=$(git -C "$ROOT" rev-parse HEAD)
    git init -q --bare "$WORK/repo.git"
    git -C "$ROOT" push -q "$WORK/repo.git" "${head_sha}:refs/tags/v${VERSION}" "${head_sha}:refs/tags/go/v${VERSION}" ||
      die "could not copy ${head_sha} into the test repository (a shallow checkout? use fetch-depth: 0)"
    git config --file "$WORK/gitconfig" "url.file://$WORK/repo.git.insteadOf" "https://github.com/${OWNER_REPO}"
    export GIT_CONFIG_GLOBAL="$WORK/gitconfig" GIT_CONFIG_NOSYSTEM=1
    export GOPROXY=direct GOPRIVATE="github.com/WilliamHudspeth/*" GOFLAGS=-modcacherw
  fi
  export GOPATH="$GOWORK" GOBIN="$GOWORK/bin"
  note "running the documented 'bash install-check-go' block"
  tries=1
  [ "$MODE" = release ] && tries=5   # the module proxy can lag a new tag by a minute
  ok=0
  for i in $(seq 1 "$tries"); do
    if (cd "$WORK/run" && PATH="$GOBIN:$PATH" bash -euo pipefail "$WORK/go.sh") >"$WORK/go.out" 2>&1; then ok=1; break; fi
    if [ "$i" -lt "$tries" ]; then
      note "go install attempt $i of $tries failed; retrying in 30 s"
      sleep 30
    fi
  done
  [ "$ok" -eq 1 ] || gofail "the documented go install failed"
  cat "$WORK/go.out"
  check_version_output "$WORK/go.out" "go install"
  note "go install ok"
fi

note "OK"
