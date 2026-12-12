#!/usr/bin/env bash
# Is the staged demo alive? Checks the vault server and the mock upstream.
set -euo pipefail
# shellcheck source=lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
DEMO=${DEMO:-$HOME/rgt-demo}
[ -f "$DEMO/.staged" ] || die "$DEMO is not staged (run ./stage.sh)"
# shellcheck disable=SC1091
. "$DEMO/stage.conf"
RGT_DEMO_HOST="http://127.0.0.1:$PORT"
export PATH="$DEMO/bin:$PATH"
bad=0
for p in serve:"the vault server" upstream:"the mock upstream"; do
  f=$DEMO/${p%%:*}.pid
  [ "${p%%:*}" != upstream ] || [ "$MODE" = offline ] || continue
  if proc_alive "$f"; then ok "${p#*:} is running (pid $(cat "$f"))"; else printf '%s   DOWN%s %s: stage again (./teardown.sh && ./stage.sh)\n' "$_R" "$_0" "${p#*:}"; bad=1; fi
done
if [ $bad -eq 0 ]; then rv status | sed 's/^/   /'; fi
exit $bad
