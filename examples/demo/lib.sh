# shellcheck shell=bash
# Shared helpers of the rgt-vault demo kit. Sourced by stage.sh, run-all.sh and
# the scenario scripts. They only set environment variables, print, and check
# results; every vault action is a plain `rgt-vault` command.

DEMO_KIT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck disable=SC2034  # used by the scripts that source this file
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
rv() { command rgt-vault --host "$RGT_DEMO_HOST" "$@"; }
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

# cmd WHO ok|fail LABEL ARGS...: print `rgt-vault ARGS` as WHO would type it, run it,
# show the output, and check that it succeeded (ok) or was refused (fail).
cmd() {
  local who=$1 expect=$2 label=$3; shift 3
  printf '%s[%s] $ rgt-vault %s%s\n' "$_B" "$who" "$*" "$_0"
  capture OUT as "$who" "$@"
  [ -z "$OUT" ] || printf '%s\n' "$OUT" | cut -c1-260 | sed 's/^/   /'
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
  case $text in *"$needle"*) die "$label: must not contain: $needle" ;; *) ok "$label" ;; esac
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

# ---- the server and the approval flow ------------------------------------------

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
  env ${env_args[@]+"${env_args[@]}"} nohup "$DEMO/bin/rgt-vault" serve \
      --policy "$DEMO/policy.yaml" --port "$PORT" \
      --require-approval --approval-timeout "${APPROVAL_TIMEOUT:-90s}" --totp-secret-file "$DEMO/totp.secret" \
      --harness-key-file "$DEMO/harness.key" ${flags[@]+"${flags[@]}"} >> "$DEMO/serve.log" 2>&1 &
  echo $! > "$DEMO/serve.pid"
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
  if kill -0 "$pid" 2>/dev/null && ps -p "$pid" -o args= 2>/dev/null | grep -qF "$DEMO/bin/"; then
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
  as_operator requests list 2>/dev/null | awk -F'\t' -v a="$1" -v s="$2" '$2 == a && $3 == s { print $1; exit }'
}

# totp_code [SECONDS_AHEAD]: the 6-digit code for the enrolled secret (a person uses an
# authenticator app). A code is single use, and a story that needs a second code inside
# the same 30-second step asks for the next step's code (SECONDS_AHEAD=30): the server
# accepts one step either side of the clock.
totp_code() { "$DEMO/bin/demotool" totp --secret-file "$DEMO/totp.secret" --at "$(( $(date +%s) + ${1:-0} ))"; }

# use_approved AGENT SECRET PURPOSE URL [2fa]
# The agent asks the vault to call URL with SECRET; the operator approves (with a
# TOTP code when the 5th argument is "2fa"). Result: $OUT (agent's output) and $RC.
# For the live demo the human does this in a second pane; this is the same thing.
use_approved() {
  local agent=$1 secret=$2 purpose=$3 url=$4 tfa=${5:-} out id="" i
  out=$DEMO/.use.$$
  printf '%s[%s] $ rgt-vault use %s --namespace github --action http_get_with_auth --purpose %s --param url=%s%s\n' \
    "$_B" "$agent" "$secret" "$purpose" "$url" "$_0"
  ( set +e; as_agent "$agent" use "$secret" --namespace github --action http_get_with_auth \
        --purpose "$purpose" --param "url=$url" > "$out" 2>&1; echo $? > "$out.rc" ) &
  local pid=$!
  for i in $(seq 100); do
    id=$(pending_id "$agent" "github/$secret")
    [ -z "$id" ] || break
    kill -0 "$pid" 2>/dev/null || break
    sleep 0.1
  done
  if [ -n "$id" ]; then
    note "the request waits for the human: $agent / github/$secret / $purpose$([ "$tfa" = 2fa ] && echo ' / needs a TOTP code')"
    if [ "$tfa" = 2fa ]; then
      printf '%s[operator] $ rgt-vault requests approve %s --totp-code <code from the authenticator>%s\n' "$_B" "$id" "$_0"
      as_operator requests approve "$id" --totp-code "$(totp_code 0)" | sed 's/^/   /'
    else
      printf '%s[operator] $ rgt-vault requests approve %s%s\n' "$_B" "$id" "$_0"
      as_operator requests approve "$id" | sed 's/^/   /'
    fi
  fi
  wait "$pid" || true
  OUT=$(cat "$out"); RC=$(cat "$out.rc"); rm -f "$out" "$out.rc"
  printf '%s\n' "$OUT" | cut -c1-260 | sed 's/^/   /'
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
