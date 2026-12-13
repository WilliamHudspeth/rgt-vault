#!/usr/bin/env bash
# Stop everything stage.sh started (the vault server and the mock upstream).
#   ./teardown.sh           stop the processes, keep $DEMO (logs, audit database)
#   ./teardown.sh --purge   also delete $DEMO (only a directory this kit staged)
set -euo pipefail
# shellcheck source=lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
DEMO=${DEMO:-$HOME/rgt-demo}
guard_demo_dir
kit_marker_ok "$DEMO" || die "$DEMO was not staged by this kit (no valid .kit marker); nothing to do"
stop_pidfile "$DEMO/serve.pid"
stop_pidfile "$DEMO/upstream.pid"
ok "stopped the server and the mock upstream"
if [ "${1:-}" = "--purge" ]; then
  rm -rf "$DEMO"
  ok "removed $DEMO"
fi
