# shellcheck shell=bash
# shellcheck disable=SC2034  # variables are read by the scripts that source this file
# Shared helpers of the rgt-vault demo kit. Sourced by stage.sh, run-all.sh and
# the scenario scripts. They only set environment variables, print, and check
# results; every vault action is a plain `rgt-vault` command.

DEMO_KIT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO_DIR=$(cd "$DEMO_KIT_DIR/../.." && pwd)

if [ -t 1 ]; then _B=$'\033[1m'; _G=$'\033[32m'; _R=$'\033[31m'; _Y=$'\033[33m'; _0=$'\033[0m'; else _B=; _G=; _R=; _Y=; _0=; fi

say()  { printf '%s\n' "$*"; }
step() {
  local t=""
  [ -z "${RGT_DEMO_T0:-}" ] || t="  [+$(( $(date +%s) - RGT_DEMO_T0 )) s]"
  printf '\n%s== %s%s%s\n' "$_B" "$*" "$_0" "$t"
}
note() { printf '%s   %s%s\n' "$_Y" "$*" "$_0"; }
ok()   { printf '%s   ok%s  %s\n' "$_G" "$_0" "$*"; }
die()  { printf '%s   FAIL%s %s\n' "$_R" "$_0" "$*" >&2; exit 1; }

# mask <value>: keep a value out of GitHub Actions logs. The command goes to the
# runner directly (fd RGT_DEMO_MASK_FD, set by run-all.sh), not through the
# transcript, so the value never lands in transcript.log either.
mask() {
  if [ "${GITHUB_ACTIONS:-}" = "true" ] && [ -n "${1:-}" ]; then
    printf '::add-mask::%s\n' "$1" >&"${RGT_DEMO_MASK_FD:-1}"
  fi
}

# rv: run the product's CLI against the demo server.
# (TERM=dumb: bubbletea, linked into the binary, asks the terminal for its background colour at start-up and
# waits 5 s if the terminal never answers.)
rv() { TERM=dumb command rgt-vault --host "$RGT_DEMO_HOST" "$@"; }
# as WHO ARGS...: the same, with that identity's token file ($DEMO/WHO.token).
as() { local who=$1; shift; RGT_VAULT_TOKEN_FILE="$DEMO/$who.token" rv "$@"; }
as_operator() { as operator "$@"; }
as_agent() { as "$@"; }

# capture VAR CMD...: run CMD, store stdout+stderr in VAR and the exit code in RC.
capture() {
  local __var=$1; shift
  local __out
  set +e; __out=$("$@" 2>&1); RC=$?; set -e
  printf -v "$__var" '%s' "$__out"
}

# fit: shorten lines to RGT_DEMO_COLS (default 118) columns so they do not wrap on a projector.
fit() { awk -v w="${RGT_DEMO_COLS:-118}" '{ if (length($0) > w) print substr($0, 1, w - 1) ">"; else print }'; }

# show_out: print $OUT indented; the JSON answer of an HTTP action as "HTTP <status>  <body>"
# (demotool body drops the header block), everything else shortened to fit.
show_out() {
  [ -n "${OUT:-}" ] || return 0
  case $OUT in
    *'"body_text"'*) printf '%s\n' "$OUT" | "$DEMO/bin/demotool" body | fit | sed 's/^/   /' ;;
    *) printf '%s\n' "$OUT" | fit | sed 's/^/   /' ;;
  esac
}

# cmd WHO ok|fail LABEL ARGS...: print `rgt-vault ARGS` as WHO would type it, run it,
# show the output, and check that it succeeded (ok) or was refused (fail).
cmd() {
  local who=$1 expect=$2 label=$3; shift 3
  printf '%s[%s] $ rgt-vault %s%s\n' "$_B" "$who" "$*" "$_0"
  capture OUT as "$who" "$@"
  show_out
  case $expect in
    ok)   [ "$RC" -eq 0 ] || die "$label: expected success, got exit $RC" ;;
    fail) [ "$RC" -ne 0 ] || die "$label: expected a refusal, but the command succeeded" ;;
    *)    die "cmd: bad expectation $expect" ;;
  esac
}

# assert_has "label" "needle" [text]: fixed-string search in $OUT (or text).
assert_has() {
  local label=$1 needle=$2 text=${3-$OUT}
  case $text in *"$needle"*) ok "$label" ;; *) die "$label: expected to find: $needle" ;; esac
}
assert_lacks() {
  local label=$1 needle=$2 text=${3-$OUT}
  # The needle is often a credential: never print it.
  case $text in *"$needle"*) die "$label: forbidden text found (value withheld)" ;; *) ok "$label" ;; esac
}

# count_lines FILE PATTERN: number of lines matching a fixed string (0 if no file).
count_lines() { if [ -f "$1" ]; then grep -cF -- "$2" "$1" || true; else echo 0; fi; }

# wait_for "label" SECONDS CMD...: poll until CMD succeeds.
wait_for() {
  local label=$1 secs=$2; shift 2
  local i=0 max=$((secs * 10))
  until "$@" >/dev/null 2>&1; do
    i=$((i + 1)); [ "$i" -le "$max" ] || die "timed out waiting for $label"
    sleep 0.1
  done
}

# ---- the demo directory guard ----------------------------------------------------

# squash_slashes PATH: collapse runs of / into one and drop a trailing / (the root stays /).
squash_slashes() {
  local p=$1
  while case $p in *//*) true ;; *) false ;; esac; do p=${p//\/\//\/}; done
  [ "$p" = / ] || p=${p%/}
  printf '%s' "${p:-/}"
}

# physical_path PATH: the physical (symlink-free) absolute path of an ABSOLUTE path that need not exist
# yet: the nearest existing ancestor is resolved, the missing rest is appended unchanged (guard_demo_dir
# has already refused . and .. in DEMO, so the rest cannot climb out). Dies on a relative path.
physical_path() {
  local p rest="" base up
  p=$(squash_slashes "$1")
  case $p in /*) ;; *) die "not an absolute path: $1" ;; esac
  while [ ! -d "$p" ]; do
    base=${p##*/}; rest="/$base$rest"; up=${p%/*}
    [ -n "$up" ] || up=/
    [ "$up" != "$p" ] || die "cannot resolve $1"
    p=$up
  done
  p=$(cd "$p" && pwd -P) || die "cannot read $p (cannot enter it): not touching it"
  if [ "$p" = / ] && [ -z "$rest" ]; then printf '/'; return 0; fi
  if [ "$p" = / ]; then p=""; fi
  printf '%s%s' "$p" "$rest"
}

# kit_marker_ok DIR: DIR/.kit is a regular file (not a symlink) holding exactly the line stage.sh
# writes for THIS physical path. An empty file, a symlink, or a marker copied from another directory
# does not make a directory ours.
KIT_MAGIC="rgt-vault-demo-kit v1"
kit_marker_ok() {
  local f=$1/.kit
  [ -f "$f" ] && [ ! -L "$f" ] && [ "$(head -c 4096 "$f")" = "$KIT_MAGIC $1" ]
}

# guard_demo_dir: check $DEMO before anything creates, chmods or deletes in it, and set DEMO to
# its physical path. Dies when
#   - DEMO, HOME or RGT_DEMO_REAL_HOME is not absolute, or DEMO has a . or .. component (a path that
#     does not exist yet cannot be resolved, and mkdir -p would then create what .. points at);
#   - DEMO is /, the home directory, ~/.config, ~/.secure-vault, ~/.config/rgt-vault or anything
#     inside the last two (home directories are resolved, so a symlinked $HOME does not get around
#     this; the raw and the resolved spellings are both checked);
#   - .stamp or transcript.log exists and is not a regular file (tee would write through a symlink);
#   - DEMO exists and was not staged by this kit (kit_marker_ok) and holds anything but the two files
#     run-all.sh creates before it calls stage.sh (.stamp, transcript.log): stage.sh and
#     teardown.sh --purge delete what is in a directory they staged, never in one a person owns.
# stage.sh calls it again after mkdir -p.
guard_demo_dir() {
  case ${DEMO:-} in /*) ;; *) die "DEMO must be an absolute path (got: ${DEMO:-<unset>})" ;; esac
  DEMO=$(squash_slashes "$DEMO")
  case "$DEMO/" in */../*|*/./*) die "DEMO must not contain . or .. components (got: $DEMO)" ;; esac
  DEMO=$(physical_path "$DEMO") || exit 1
  [ "$DEMO" != / ] || die "refusing to use / as DEMO"
  local h home forbidden
  for h in "${HOME:?HOME is not set}" "${RGT_DEMO_REAL_HOME:-$HOME}"; do
    case $h in /*) ;; *) die "HOME must be an absolute path (got: $h)" ;; esac
    h=$(squash_slashes "$h")
    home=$(physical_path "$h") || exit 1
    for forbidden in "$h" "$home" "$h/.secure-vault" "$home/.secure-vault" "$h/.config" "$home/.config" \
        "$h/.config/rgt-vault" "$home/.config/rgt-vault"; do
      [ "$DEMO" != "$(physical_path "$forbidden")" ] || die "refusing to use $DEMO (the home directory or the real vault/config)"
    done
    case $DEMO in
      "$home/.secure-vault"/*|"$home/.config/rgt-vault"/*|"$(physical_path "$h/.secure-vault")"/*|"$(physical_path "$h/.config/rgt-vault")"/*)
        die "refusing to use $DEMO (inside the real vault or config)" ;;
    esac
  done
  local f
  for f in .stamp transcript.log; do
    if [ -e "$DEMO/$f" ] || [ -L "$DEMO/$f" ]; then
      { [ -f "$DEMO/$f" ] && [ ! -L "$DEMO/$f" ]; } || die "$DEMO/$f is not a regular file"
    fi
  done
  if [ -d "$DEMO" ] && ! kit_marker_ok "$DEMO"; then
    local stray frc=0
    # fail closed: a find that cannot read the directory says nothing, which is not "empty"
    stray=$(find "$DEMO" -mindepth 1 -maxdepth 1 ! \( -type f -name .stamp \) ! \( -type f -name transcript.log \) -print -quit 2>/dev/null) || frc=$?
    [ "$frc" -eq 0 ] || die "cannot read $DEMO (find failed): not touching it"
    [ -z "$stray" ] || die "$DEMO was not staged by this kit and is not empty (found $stray): pick an empty or new directory for DEMO"
  fi
}

# ---- the server and the approval flow ------------------------------------------

# detach LOG PIDFILE CMD...: run CMD in the background, immune to the terminal closing
# (nohup, and its own session where setsid exists), output appended to LOG.
detach() {
  local log=$1 pidf=$2; shift 2
  if command -v setsid >/dev/null; then nohup setsid "$@" >> "$log" 2>&1 & else nohup "$@" >> "$log" 2>&1 & fi
  echo $! > "$pidf"
}

# proc_alive PIDFILE: is the process the file names still running?
proc_alive() { [ -s "$1" ] && kill -0 "$(cat "$1")" 2>/dev/null; }

# demo_alive: stop with a clear message when the server or the mock upstream is gone.
demo_alive() {
  proc_alive "$DEMO/serve.pid" || die "the vault server is not running (see $DEMO/serve.log). Run ./teardown.sh and ./stage.sh again."
  if [ "${MODE:-offline}" = offline ]; then
    proc_alive "$DEMO/upstream.pid" || die "the mock upstream is not running (see $DEMO/upstream.log). It stops when the machine reboots or something kills it: run ./teardown.sh and ./stage.sh again."
  fi
}

# server_start: start `rgt-vault serve` for the staged demo ($DEMO, $PORT, $MODE).
# Offline, the mock upstream is on loopback: --allow-private-network lets the
# SSRF guard through and SSL_CERT_FILE makes the server (this process only) trust
# the mock's CA. Online, neither is set.
server_start() {
  local env_args=() flags=()
  if [ "$MODE" = offline ]; then
    env_args=(SSL_CERT_FILE="$DEMO/ca.pem")
    flags=(--allow-private-network)
  fi
  detach "$DEMO/serve.log" "$DEMO/serve.pid" env ${env_args[@]+"${env_args[@]}"} "$DEMO/bin/rgt-vault" serve \
      --policy "$DEMO/policy.yaml" --port "$PORT" \
      --require-approval --approval-timeout "${APPROVAL_TIMEOUT:-90s}" --totp-secret-file "$DEMO/totp.secret" \
      --harness-key-file "$DEMO/harness.key" ${flags[@]+"${flags[@]}"}
  local i
  for i in $(seq 100); do
    if "$DEMO/bin/rgt-vault" --host "$RGT_DEMO_HOST" status >/dev/null 2>&1; then return 0; fi
    kill -0 "$(cat "$DEMO/serve.pid")" 2>/dev/null || break
    sleep 0.1
  done
  tail -20 "$DEMO/serve.log" >&2
  die "the server did not start"
}

# stop_pidfile FILE NAME: stop a process this kit started (checked by its command line).
stop_pidfile() {
  local f=$1 pid
  [ -s "$f" ] || return 0
  pid=$(cat "$f")
  local args
  args=$(ps -p "$pid" -o args= 2>/dev/null || true)
  if kill -0 "$pid" 2>/dev/null && [[ "$args" == *"$DEMO/bin/"* ]]; then
    kill "$pid" 2>/dev/null || true
    local i
    for i in $(seq 50); do kill -0 "$pid" 2>/dev/null || break; sleep 0.1; done
    kill -9 "$pid" 2>/dev/null || true
  fi
  rm -f "$f"
}
server_stop() { stop_pidfile "$DEMO/serve.pid"; }

# pending_id AGENT NAMESPACE/SECRET: the id of the open approval request, if any.
pending_id() {
  local list
  list=$(as_operator requests list 2>/dev/null) || return 0   # captured first: no early-exit consumer on a live pipe (SIGPIPE under pipefail)
  awk -F'\t' -v a="$1" -v s="$2" '$2 == a && $3 == s { print $1; exit }' <<<"$list"
}

# totp_code [SECONDS_AHEAD]: the 6-digit code for the enrolled secret (a person uses an
# authenticator app). A code is single use, and a story that needs a second code inside
# the same 30-second step asks for the next step's code (SECONDS_AHEAD=30): the server
# accepts one step either side of the clock.
totp_code() { "$DEMO/bin/demotool" totp --secret-file "$DEMO/totp.secret" --at "$(( $(date +%s) + ${1:-0} ))"; }

# agent_use_start AGENT SECRET PURPOSE URL: the agent's `use`, in the background (it waits for
# the human). agent_use_wait collects it: $OUT and $RC.
agent_use_start() {
  local agent=$1 secret=$2 purpose=$3 url=$4
  USE_OUT=$DEMO/.use.$$.$RANDOM
  printf '%s[%s] $ rgt-vault use %s --namespace github --action http_get_with_auth --purpose %s --param url=%s%s\n' \
    "$_B" "$agent" "$secret" "$purpose" "$url" "$_0"
  ( set +e; as "$agent" use "$secret" --namespace github --action http_get_with_auth \
        --purpose "$purpose" --param "url=$url" > "$USE_OUT" 2>&1; echo $? > "$USE_OUT.rc" ) &
  USE_PID=$!
}
agent_use_wait() {
  wait "$USE_PID" || true
  OUT=$(cat "$USE_OUT"); RC=$(cat "$USE_OUT.rc"); rm -f "$USE_OUT" "$USE_OUT.rc"
}
# wait_pending AGENT NAMESPACE/SECRET: the id of the agent's open request (empty if none appears).
wait_pending() {
  local i id=""
  for i in $(seq 100); do
    id=$(pending_id "$1" "$2")
    [ -z "$id" ] || break
    kill -0 "$USE_PID" 2>/dev/null || break
    sleep 0.1
  done
  printf '%s' "$id"
}

# use_approved AGENT SECRET PURPOSE URL [2fa]
# The agent asks the vault to call URL with SECRET; the operator approves with
# `requests approve ID` (with a TOTP code when the 5th argument is "2fa").
# Result: $OUT (the agent's output) and $RC. For the live demo the human does this
# in a second pane; this is the same thing.
use_approved() {
  local agent=$1 secret=$2 purpose=$3 url=$4 tfa=${5:-} id
  agent_use_start "$agent" "$secret" "$purpose" "$url"
  id=$(wait_pending "$agent" "github/$secret")
  if [ -n "$id" ]; then
    note "the request waits for the human: $agent / github/$secret / $purpose$([ "$tfa" = 2fa ] && echo ' / needs a TOTP code')"
    if [ "$tfa" = 2fa ]; then
      printf '%s[operator] $ rgt-vault requests approve %s --totp-code <code from the authenticator>%s\n' "$_B" "$id" "$_0"
      as_operator requests approve "$id" --totp-code "$(totp_code 0)" 2>&1 | fit | sed 's/^/   /'
    else
      printf '%s[operator] $ rgt-vault requests approve %s%s\n' "$_B" "$id" "$_0"
      as_operator requests approve "$id" 2>&1 | fit | sed 's/^/   /'
    fi
  fi
  agent_use_wait
  show_out
  [ -n "$id" ] || [ "${ALLOW_NO_REQUEST:-}" = 1 ] || die "no approval request appeared for $agent / $secret"
}

# sql SQLITE-STATEMENT: run it on the demo vault database (sqlite3, or python3 if absent).
sql() {
  if command -v sqlite3 >/dev/null; then sqlite3 "$DEMO/vault/vault.db" "$1"
  else python3 -I - "$DEMO/vault/vault.db" "$1" <<'PY'
import sqlite3, sys
con = sqlite3.connect(sys.argv[1]); cur = con.execute(sys.argv[2])
for row in cur.fetchall(): print("|".join("" if c is None else str(c) for c in row))
con.commit()
PY
  fi
}

# load_env: the environment a pane gets from `source $DEMO/env.sh`, for a script. The
# interactive functions (rgt-vault, use-github, ...) are removed: scripts call rv/as.
load_env() {
  DEMO=${DEMO:?set DEMO to the staged directory}
  # shellcheck disable=SC1091
  . "$DEMO/env.sh"
  unset -f rgt-vault use-github approve-next deny-next claude-demo
  MODE=""; PORT=""; API_NAME=""; API_PORT=""; EVIL_PORT=""   # set by stage.conf
  # shellcheck disable=SC1091
  . "$DEMO/stage.conf"
}

# not_stopped: the honest closing slide.
not_stopped() {
  step "What this does NOT stop"
  cat <<'TXT'
   - Same OS user, same files. The agent pane here is not isolated from the vault's key and database
     files: a process that runs as the same user can read $DEMO/master.key and decrypt (the "soft posture").
     Real isolation = the vault under another account, a container, or a TPM-sealed key.
   - `get` / `lease_secret` hand plaintext to a token that has the lease scope. Only `use` keeps it inside.
   - The destination list limits WHERE the vault sends a credential, not what the receiver does with it.
   - The approval screen shows who, which secret and why. It does not show the URL.
   - An allowed agent, allowed purpose, allowed host: all allowed. The vault limits blast radius; it does not
     judge intent (prompt injection that stays inside the policy is still inside the policy).
   - The file provider keeps the master key in a file next to the vault: right for CI and demos,
     weaker than a TPM or the OS keyring.
TXT
}
