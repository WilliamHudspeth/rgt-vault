#!/usr/bin/env bash
# Join the vault of a running browser demo from another terminal, as the operator.
#   ./attach.sh FILE audit    the live audit log
#   ./attach.sh FILE tui      the operator console
#   ./attach.sh FILE <any other rgt-vault command>
# FILE is what the demo was started with: ./run.sh --attach FILE.
# The first two reconnect by themselves after "Start over".
set -uo pipefail
FILE=${1:?usage: attach.sh FILE audit|tui|COMMAND...}; shift
[ $# -gt 0 ] || set -- audit
vault() {   # only what the demo published: nothing of the caller's own vault settings
  local -a e; mapfile -t e <"$FILE" || return 1
  # shellcheck disable=SC2016  # expanded by the inner shell, from the published environment
  env -i TERM="${TERM:-xterm-256color}" LANG="${LANG:-C.UTF-8}" COLORTERM="${COLORTERM:-}" "${e[@]}" \
    bash -c 'exec "$RGT_DEMO_BIN" --host "$RGT_DEMO_HOST" "$@"' rgt-vault "$@"
}
case $1 in
  audit) args=(audit --table --no-noise --follow --limit 200) ;;
  tui) args=(tui --namespace workspace --requests) ;;
  *) vault "$@"; exit ;;
esac
watcher=
trap '[ -z "$watcher" ] || kill "$watcher" 2>/dev/null' EXIT
trap 'exit 0' INT TERM HUP
while :; do
  if [ -s "$FILE" ]; then
    joined=$(cat "$FILE" 2>/dev/null)
    # "Start over" makes a new vault: stop following the old one. Keep trying, the command may still be starting.
    ( while [ "$(cat "$FILE" 2>/dev/null)" = "$joined" ]; do sleep 0.5; done
      while :; do pkill -TERM -P $$ -x rgt-vault; sleep 0.5; done ) &
    watcher=$!
    clear
    vault "${args[@]}"
    kill "$watcher" 2>/dev/null; wait "$watcher" 2>/dev/null
    watcher=
  fi
  clear; printf '\n  Waiting for the demo vault...\n'
  sleep 0.5
done
