#!/usr/bin/env bash
# The browser demo.   ./run.sh           build, start, open http://127.0.0.1:8770
#                     ./run.sh --check   play every step without a person and verify it (CI runs this)
#                     ./run.sh --docker [--check]   the same in a container
# Linux and WSL: needs Go and python3. macOS, or no Go: uses Docker when it is there. Everything is loopback
# only and lives in a temporary directory that is deleted on exit.
set -euo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
open_page() { # when the demo answers, open it in the browser
  for _ in $(seq 100); do
    if curl -fs -o /dev/null http://127.0.0.1:8770/ 2>/dev/null; then
      if command -v cmd.exe >/dev/null; then cd /mnt/c && cmd.exe /c start http://127.0.0.1:8770
      elif command -v xdg-open >/dev/null; then xdg-open http://127.0.0.1:8770
      elif command -v open >/dev/null; then open http://127.0.0.1:8770; fi
      return
    fi
    sleep 0.2
  done
}
in_docker() {
  command -v docker >/dev/null || { echo "Docker is needed here: https://docs.docker.com/get-started/get-docker/" >&2; exit 1; }
  docker build -t rgt-vault-demo -f "$HERE/../Dockerfile" "$HERE/../../.."
  local flags=(--rm --init --cap-drop ALL --security-opt no-new-privileges
    --add-host workspace.demo.localhost:127.0.0.1 --add-host attacker.demo.localhost:127.0.0.1)
  if [ $# -eq 0 ]; then
    flags+=(-p 127.0.0.1:8770:8770)
    open_page >/dev/null 2>&1 &
  fi
  [ ! -t 0 ] || flags+=(-it)
  exec docker run "${flags[@]}" rgt-vault-demo "$@"
}
if [ "${1:-}" = --docker ]; then shift; in_docker "$@"; fi
# Go ignores SSL_CERT_FILE on macOS, so the server there cannot trust the mock's certificate.
[ "$(uname)" != Darwin ] || in_docker "$@"
BIN=${XDG_CACHE_HOME:-$HOME/.cache}/rgt-vault-demo
mkdir -p "$BIN"
if ! command -v go >/dev/null; then
  for g in /usr/local/go/bin "$HOME"/sdk/go*/bin; do [ ! -x "$g/go" ] || PATH=$g:$PATH; done
fi
command -v python3 >/dev/null || { echo "Python 3 not found: using Docker"; in_docker "$@"; }
if command -v go >/dev/null; then
  echo "Building..."
  (cd "$HERE/../../../go" && go build -o "$BIN/rgt-vault" ./cmd/rgt-vault) &
  A=$!
  (cd "$HERE/.." && go build -o "$BIN/console" ./console)
  wait "$A"
elif [ -x "$BIN/console" ] && [ -x "$BIN/rgt-vault" ]; then
  echo "Go not found: using the last build in $BIN"
else
  echo "Go not found: using Docker"; in_docker "$@"
fi
[ $# -gt 0 ] || open_page >/dev/null 2>&1 &
exec "$BIN/console" --bin "$BIN/rgt-vault" "$@"
