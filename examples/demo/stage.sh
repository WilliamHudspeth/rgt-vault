#!/usr/bin/env bash
# Stage the rgt-vault demo under $DEMO (default ~/rgt-demo): a throw-away vault,
# a mock upstream API on loopback, a policy, three identities, two secrets and a
# running server. Everything lives under $DEMO; ~/.secure-vault and
# ~/.config/rgt-vault are never touched.
#
#   ./stage.sh                 offline: the mock upstream stands in for api.github.com
#   ./stage.sh --online FILE   online: FILE holds a throw-away, read-only GitHub token;
#                              the secret goes only to api.github.com (policy destinations)
#
# Environment: DEMO (target dir, must not exist yet or be a previous stage),
# RGT_VAULT_BIN (use this rgt-vault binary instead of building one from ../../go).
# Afterwards:  source "$DEMO/env.sh"   (a pane's environment; see README.md)
#              ./teardown.sh           (stop everything)
set -euo pipefail
umask 077
# shellcheck source=lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

ONLINE_FILE=""
case "${1:-}" in
  "") ;;
  --online) ONLINE_FILE=${2:?usage: stage.sh --online FILE-with-github-token}
            [ -s "$ONLINE_FILE" ] || die "--online: $ONLINE_FILE is missing or empty" ;;
  -h|--help) sed -n '2,15p' "$0"; exit 0 ;;
  *) die "unknown argument: $1 (try --help)" ;;
esac

REAL_HOME=${HOME:?HOME is not set}
DEMO=${DEMO:-$REAL_HOME/rgt-demo}
guard_demo_dir   # before anything is created, chmod'ed or deleted; DEMO is now its physical path
mkdir -p "$DEMO"
guard_demo_dir   # again, now that it exists: the physical path is what mkdir made
chmod 700 "$DEMO"
if kit_marker_ok "$DEMO"; then
  # A directory this kit staged earlier: stop it first, then stage over it from scratch
  # (so "./teardown.sh && ./stage.sh" always works). Only the kit's own marker allows this.
  if [ -s "$DEMO/serve.pid" ] || [ -s "$DEMO/upstream.pid" ]; then
    die "$DEMO is staged and may be running; run ./teardown.sh first (or pick another DEMO)"
  fi
  find "$DEMO" -mindepth 1 -maxdepth 1 ! -name .kit ! -name .stamp ! -name transcript.log -exec rm -rf {} +
fi
printf '%s %s\n' "$KIT_MAGIC" "$DEMO" > "$DEMO/.kit"
# From here on this script owns what it starts: a failure must not leave the server or the mock running.
stage_failed() {
  trap - EXIT
  stop_pidfile "$DEMO/serve.pid"; stop_pidfile "$DEMO/upstream.pid"
  printf '%s   stage.sh failed; the processes it started were stopped. Logs are in %s; ./teardown.sh --purge removes the directory.%s\n' "$_R" "$DEMO" "$_0" >&2
  exit 1
}
stage_exit() { local rc=$?; [ "$rc" -eq 0 ] || stage_failed; }
trap stage_exit EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP

mkdir -p "$DEMO"/{bin,home,vault,upstream}
chmod 700 "$DEMO"/{bin,home,vault,upstream}
# under DIR PATH...: assert every path is inside the demo directory.
under() { local p; for p in "$@"; do case $p in "$DEMO"/*) ;; *) die "path outside \$DEMO: $p" ;; esac; done; }

# ---- binaries -------------------------------------------------------------
if [ -n "${RGT_VAULT_BIN:-}" ]; then
  cp "$RGT_VAULT_BIN" "$DEMO/bin/rgt-vault"
else
  command -v go >/dev/null || die "go is needed to build rgt-vault (or set RGT_VAULT_BIN)"
  step "build rgt-vault"
  ( cd "$REPO_DIR/go" && go build -o "$DEMO/bin/rgt-vault" ./cmd/rgt-vault )
fi
if [ -z "$ONLINE_FILE" ]; then
  command -v go >/dev/null || die "go is needed to build the mock upstream"
  ( cd "$DEMO_KIT_DIR" && go build -o "$DEMO/bin/mockupstream" ./mockupstream )
fi
command -v go >/dev/null || die "go is needed to build the demo helper"
( cd "$DEMO_KIT_DIR" && go build -o "$DEMO/bin/demotool" ./demotool )
export PATH="$DEMO/bin:$PATH"
# From here on, anything that falls back to a default path under $HOME lands in this sandbox
# (not before: the Go build cache and module cache belong to the real HOME).
export HOME="$DEMO/home"

# ---- the upstream and its credential ---------------------------------------
if [ -n "$ONLINE_FILE" ]; then
  cp "$ONLINE_FILE" "$DEMO/upstream.token"; chmod 600 "$DEMO/upstream.token"
  API_NAME="api.github.com"; API_PORT=443; EVIL_PORT=""
  API_HOST="api.github.com"
  API_URL="https://api.github.com"
  EVIL_URL="https://example.org"   # a host the policy does not list
else
  # A made-up credential, only valid for the mock. Never printed.
  printf 'demo_%s' "$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')" > "$DEMO/upstream.token"
  chmod 600 "$DEMO/upstream.token"
fi
mask "$(cat "$DEMO/upstream.token")"

if [ -z "$ONLINE_FILE" ]; then
  step "start the mock upstream (loopback only)"
  rm -f "$DEMO/upstream/ports" "$DEMO/upstream/ca.pem"
  detach "$DEMO/upstream.log" "$DEMO/upstream.pid" "$DEMO/bin/mockupstream" --dir "$DEMO/upstream" --token-file "$DEMO/upstream.token"
  wait_for "the mock upstream" 15 test -s "$DEMO/upstream/ports"
  API_PORT=$(sed -n 's/^api=//p' "$DEMO/upstream/ports")
  EVIL_PORT=$(sed -n 's/^evil=//p' "$DEMO/upstream/ports")
  # Two NAMES for the same machine make the clearest picture: the policy lists one, the other is refused.
  # *.localhost resolves to loopback without any /etc/hosts edit; fall back to an IP and "localhost".
  if "$DEMO/bin/demotool" resolves api.demo.localhost && "$DEMO/bin/demotool" resolves evil.demo.localhost; then
    API_NAME="api.demo.localhost"; OTHER_NAME="evil.demo.localhost"
  else
    API_NAME="127.0.0.1"; OTHER_NAME="localhost"
  fi
  API_HOST="$API_NAME:$API_PORT"
  API_URL="https://$API_NAME:$API_PORT"
  EVIL_URL="https://$OTHER_NAME:$API_PORT"
  cp "$DEMO/upstream/ca.pem" "$DEMO/ca.pem"
  ok "mock upstream: listed host $API_HOST, unlisted host $OTHER_NAME:$API_PORT (same machine, same port)"
fi

# ---- the vault ---------------------------------------------------------------
export RGT_VAULT_DB="$DEMO/vault/vault.db"
export RGT_VAULT_PROVIDER=file
export RGT_VAULT_MASTER_KEY_FILE="$DEMO/master.key"
export RGT_VAULT_TOKEN_STORE="$DEMO/tokens.json"
export RGT_VAULT_TOKEN_FILE="$DEMO/operator.token"
under "$RGT_VAULT_DB" "$RGT_VAULT_MASTER_KEY_FILE" "$RGT_VAULT_TOKEN_STORE" "$RGT_VAULT_TOKEN_FILE"

step "init: vault, token store, operator token (file provider)"
command rgt-vault init --operator-token-file "$DEMO/operator.token" --harness-key-file "$DEMO/harness.key" | sed 's/^/   /'
mask "$(cat "$DEMO/operator.token")"
mask "$(cat "$DEMO/harness.key")"
# The second factor for the admin secret.
# (only its first line is kept: the rest says the URI was not printed, which is not what this script does next)
command rgt-vault enroll-2fa --out "$DEMO/totp.secret" --account "rgt-demo" | awk 'NR == 1 { print "   " $0 }'
mask "$(cat "$DEMO/totp.secret")"
# enroll-2fa shows the provisioning URI only on a terminal and this output is piped, so show it here
# (once, on the terminal only, never in a log) for the authenticator app.
if [ -t 1 ]; then "$DEMO_KIT_DIR/totp-uri.sh"; fi

step "policy (destinations: $API_HOST)"
sed "s|__API_HOST__|$API_HOST|g" "$DEMO_KIT_DIR/policy.yaml" > "$DEMO/policy.yaml"

step "identities: one token per agent (written 0600, never printed)"
for agent in coder intern-bot; do
  command rgt-vault token mint --agent "$agent" --out "$DEMO/$agent.token" | sed 's/^/   /'
  mask "$(cat "$DEMO/$agent.token")"
done

step "a decoy secret name for the honeytoken beat"
command rgt-vault honeytoken add AWS_ROOT_PRODUCTION --namespace aws | sed 's/^/   /'

# ---- the server ---------------------------------------------------------------
step "start the server (loopback, approval required, 2FA, destinations enforced)"
MODE=offline; [ -z "$ONLINE_FILE" ] || MODE=online
PORT=${DEMO_PORT:-$("$DEMO/bin/demotool" freeport)}
RGT_DEMO_HOST="http://127.0.0.1:$PORT"
export RGT_DEMO_HOST
printf 'MODE=%s\nPORT=%s\nAPI_NAME=%s\nAPI_PORT=%s\nEVIL_PORT=%s\n' "$MODE" "$PORT" "$API_NAME" "$API_PORT" "$EVIL_PORT" > "$DEMO/stage.conf"
server_start
ok "server up on $RGT_DEMO_HOST (pid $(cat "$DEMO/serve.pid"))"

# ---- the environment file for the panes ----------------------------------------
cat > "$DEMO/env.sh" <<ENVEOF
# Source this in every demo pane:  source "$DEMO/env.sh"
# This pane's HOME becomes $DEMO/home: a command that forgets a flag cannot fall back to the
# real ~/.config/rgt-vault or ~/.secure-vault. The real home stays in \$RGT_DEMO_REAL_HOME.
export RGT_DEMO_REAL_HOME="\${RGT_DEMO_REAL_HOME:-\$HOME}"
export HOME="$DEMO/home"
export DEMO="$DEMO"
export PATH="$DEMO/bin:\$PATH"
export RGT_DEMO_HOST="$RGT_DEMO_HOST"
export RGT_DEMO_API_URL="$API_URL"
export RGT_DEMO_OTHER_URL="$EVIL_URL"
export RGT_VAULT_DB="$DEMO/vault/vault.db"
export RGT_VAULT_PROVIDER=file
export RGT_VAULT_MASTER_KEY_FILE="$DEMO/master.key"
export RGT_VAULT_TOKEN_STORE="$DEMO/tokens.json"
export RGT_VAULT_TOKEN_FILE="$DEMO/operator.token"   # the operator pane; the agent pane: source "$DEMO/agent.env"
# Type \`rgt-vault ...\` as usual: this function only adds --host (the demo port is random).
# (TERM=dumb: bubbletea, linked into the binary, asks the terminal for its background colour when the
# program starts and waits 5 s if the terminal never answers; the TUI keeps the real TERM.)
rgt-vault() { if [ "\${1:-}" = tui ]; then command rgt-vault --host "$RGT_DEMO_HOST" "\$@"; else TERM=dumb command rgt-vault --host "$RGT_DEMO_HOST" "\$@"; fi; }
# Short forms for the stage. Each PRINTS the real command first, then runs it.
use-github() {   # use-github [SECRET] [PURPOSE] [URL]  (agent pane)
  local secret=\${1:-GITHUB_TOKEN} purpose=\${2:-ci-check} url=\${3:-\$RGT_DEMO_API_URL/user} rc
  printf '\$ rgt-vault use %s --namespace github --action http_get_with_auth --purpose %s --param url=%s\n' "\$secret" "\$purpose" "\$url" >&2
  rgt-vault use "\$secret" --namespace github --action http_get_with_auth --purpose "\$purpose" --param "url=\$url" | demotool body
  rc=\${PIPESTATUS[0]}; return "\$rc"
}
approve-next() { printf '\$ rgt-vault requests approve --latest\n' >&2; rgt-vault requests approve --latest "\$@"; }   # operator pane
deny-next()    { printf '\$ rgt-vault requests deny --latest\n' >&2; rgt-vault requests deny --latest "\$@"; }
# Claude Code as the agent, with ONLY the vault's tools (no Bash, no file reading): see README, "Soft posture".
claude-demo() {
  HOME="\$RGT_DEMO_REAL_HOME" command claude --strict-mcp-config --mcp-config "$DEMO/mcp.json" --tools "" \\
    --allowedTools "mcp__rgt-vault__execute_secret mcp__rgt-vault__lease_secret mcp__rgt-vault__list_secrets" "\$@"
}
ENVEOF
printf 'source "%s/env.sh"\nexport RGT_VAULT_TOKEN_FILE="%s/coder.token"   # this pane is the coding agent\n' "$DEMO" "$DEMO" > "$DEMO/agent.env"
printf 'source "%s/env.sh"\nexport RGT_VAULT_TOKEN_FILE="%s/intern-bot.token"   # this pane is the intern bot\n' "$DEMO" "$DEMO" > "$DEMO/intern.env"
# Claude Code MCP config with absolute paths, rendered from mcp.json.tmpl.
sed -e "s|@DEMO@|$DEMO|g" -e "s|@HOST@|$RGT_DEMO_HOST|g" "$DEMO_KIT_DIR/mcp.json.tmpl" > "$DEMO/mcp.json"

export RGT_DEMO_HOST
step "store the two secrets (the value is read from a file, never from argv)"
as_operator set GITHUB_TOKEN --namespace github --purpose setup --value-file "$DEMO/upstream.token" | sed 's/^/   /'
as_operator set GITHUB_ADMIN_TOKEN --namespace github --purpose setup --require-2fa \
    --note "org admin; needs a TOTP code" --value-file "$DEMO/upstream.token" | sed 's/^/   /'
as_operator token list | sed 's/^/   /'

printf '%s\n' "staged" > "$DEMO/.staged"
step "staged in $DEMO"
say "   source $DEMO/env.sh                 # operator pane"
say "   source $DEMO/agent.env              # agent pane"
say "   api url: $API_URL   (other host, not on the allow-list: $EVIL_URL)"
say "   present: ./live.sh        (or type the commands of README.md yourself)"
