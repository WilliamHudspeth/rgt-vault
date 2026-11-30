#!/usr/bin/env bash
# quickstart-check.sh: run docs/getting-started/quickstart.md literally (RGT-524).
#
# It extracts every fenced block whose info string is "bash quickstart" (and
# "bash quickstart-interactive") from the quickstart, concatenates them in
# order into one script, and runs that script with `bash -euo pipefail` in a
# throwaway HOME against a freshly built binary. If a documented command stops
# working, or a block is edited so it no longer runs, this exits non-zero.
#
# The doc is the source of truth; nothing is re-typed here. The script changes
# exactly three things, all listed in the doc under "How CI runs this page":
#   1. the host api.github.com (in the policy and in the URL) becomes a local
#      HTTPS mock (scripts/quickstart-mock), trusted through SSL_CERT_FILE;
#   2. `rgt-vault serve` gets --allow-private-network and a random port, and
#      client commands get the matching --host (via a shim named rgt-vault);
#   3. in quickstart-interactive blocks, `rgt-vault requests approve ...` gets
#      --totp-code computed from the enrolled TOTP secret (a person types it).
# Each substitution must match, or the script fails: that is the drift check.
#
# Needs: bash, go (to build), python3 (stdlib only, for the TOTP code), awk,
# sed, grep. Linux only: the mock's certificate is trusted through
# SSL_CERT_FILE, which Go ignores on Windows and macOS.
#
# Usage: scripts/quickstart-check.sh [--keep]
#   RGT_VAULT_BIN=/path/to/rgt-vault   use this binary instead of building one
#   QS_DOC=/path/to/quickstart.md      check another copy of the page
#   --keep                             keep the temp directory (it is printed)
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
DOC=${QS_DOC:-$ROOT/docs/getting-started/quickstart.md}
KEEP=0
[ "${1:-}" = "--keep" ] && KEEP=1

# The placeholder token the doc stores in step 5; the mock accepts exactly it.
DEMO_TOKEN='ghp_EXAMPLE_not_a_real_token'
# The real host the doc uses for the HTTP step.
DOC_HOST='api.github.com'

die() { echo "quickstart-check: FAIL: $*" >&2; exit 1; }

[ -f "$DOC" ] || die "no such file: $DOC"
grep -qF "$DEMO_TOKEN" "$DOC" || die "$DOC no longer contains the placeholder token $DEMO_TOKEN (update DEMO_TOKEN in this script)"

WORK=$(mktemp -d)
chmod 700 "$WORK"
cleanup() {
  rc=$?
  # Anything the doc started and did not stop (a failing run) or the mock.
  pkill -f -- "$WORK/bin/" 2>/dev/null || true
  if [ "$KEEP" = 1 ]; then echo "quickstart-check: kept $WORK" >&2; else rm -rf "$WORK"; fi
  exit "$rc"
}
trap cleanup EXIT

mkdir -p "$WORK/bin" "$WORK/shim" "$WORK/home"
chmod 700 "$WORK/home"
START=$SECONDS

# --- binaries --------------------------------------------------------------
if [ -n "${RGT_VAULT_BIN:-}" ]; then
  REAL=$RGT_VAULT_BIN
else
  REAL=$WORK/bin/rgt-vault
  (cd "$ROOT/go" && go build -o "$REAL" ./cmd/rgt-vault)
fi
[ -x "$REAL" ] || die "no executable binary at $REAL"
(cd "$WORK" && go build -o "$WORK/bin/quickstart-mock" "$ROOT/scripts/quickstart-mock/main.go")
echo "quickstart-check: built in $((SECONDS - START))s" >&2

# --- mock upstream ---------------------------------------------------------
QS_EXPECT_TOKEN=$DEMO_TOKEN "$WORK/bin/quickstart-mock" \
  -cert-out "$WORK/mock.pem" -addr-out "$WORK/mock.addr" 2>"$WORK/mock.log" &
for _ in $(seq 100); do [ -s "$WORK/mock.addr" ] && break; sleep 0.1; done
[ -s "$WORK/mock.addr" ] || die "mock upstream did not start: $(cat "$WORK/mock.log")"
MOCK_ADDR=$(cat "$WORK/mock.addr")

# --- a free random port for the vault server -------------------------------
QS_PORT=
for _ in $(seq 50); do
  p=$((20000 + RANDOM % 30000))
  if ! (exec 3<>"/dev/tcp/127.0.0.1/$p") 2>/dev/null; then QS_PORT=$p; break; fi
done
[ -n "$QS_PORT" ] || die "no free port found"

# --- shim: the doc says `rgt-vault ...`; this adds the CI-only flags ---------
cat >"$WORK/shim/rgt-vault" <<SHIM
#!/usr/bin/env bash
case "\${1:-}" in
  serve) exec "$REAL" "\$@" --port "$QS_PORT" --allow-private-network ;;
  *)     exec "$REAL" --host "http://127.0.0.1:$QS_PORT" "\$@" ;;
esac
SHIM
chmod +x "$WORK/shim/rgt-vault"

# --- TOTP helper (RFC 6238, SHA-1, 6 digits, 30 s): what an authenticator app does
cat >"$WORK/shim/qs-totp" <<'TOTP'
#!/usr/bin/env bash
exec python3 -I -c '
import base64, hashlib, hmac, struct, sys, time
s = open(sys.argv[1]).read().strip().replace(" ", "").upper()
key = base64.b32decode(s + "=" * (-len(s) % 8))
h = hmac.new(key, struct.pack(">Q", int(time.time()) // 30), hashlib.sha1).digest()
o = h[-1] & 15
print("%06d" % ((struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % 10**6))
' "$1"
TOTP
chmod +x "$WORK/shim/qs-totp"

# --- extract the blocks ----------------------------------------------------
awk '
  /^```bash quickstart(-interactive)?[[:space:]]*$/ {
    inblock = 1; n++
    kind = ($2 == "quickstart-interactive") ? "interactive" : "plain"
    printf "\necho \"### quickstart block %d (%s) at ${SECONDS}s\" >&2\n", n, kind
    next
  }
  inblock && /^```[[:space:]]*$/ { inblock = 0; next }
  inblock {
    if (kind == "interactive" && $0 ~ /^rgt-vault requests approve /) {
      print $0 " --totp-code \"$(qs-totp \"$HOME/.config/rgt-vault/totp.secret\")\""
      approve++
    } else print $0
  }
  END { if (approve < 1) exit 3 }
' "$DOC" >"$WORK/blocks.sh" || die "the doc has no 'rgt-vault requests approve' line in a bash quickstart-interactive block to feed a TOTP code to"

nblocks=$(grep -c '^echo "### quickstart block' "$WORK/blocks.sh" || true)
[ "$nblocks" -ge 10 ] || die "found only $nblocks quickstart blocks in $DOC (expected at least 10)"

# Host substitution; it must hit both the policy and the URL.
hits=$(grep -cF "$DOC_HOST" "$WORK/blocks.sh" || true)
[ "$hits" -ge 2 ] || die "$DOC_HOST appears on $hits lines of the quickstart blocks (expected the policy and the URL)"
sed -i "s|$DOC_HOST|$MOCK_ADDR|g" "$WORK/blocks.sh"

# Commands the quickstart is meant to cover: if one disappears from the doc the
# page no longer proves it. (Each is also executed above.)
for needle in 'rgt-vault init' 'rgt-vault serve' 'token mint' ' set ' ' use ' 'requests approve' \
              'verify-audit' 'export' 'import' 'honeytoken add' ' mcp' 'rgt-vault version'; do
  grep -qF -- "$needle" "$WORK/blocks.sh" || die "no quickstart block runs '$needle'"
done

# --- run ---------------------------------------------------------------------
{
  echo '#!/usr/bin/env bash'
  echo 'set -euo pipefail'
  cat "$WORK/blocks.sh"
} >"$WORK/run.sh"

echo "quickstart-check: running $nblocks blocks from ${DOC#"$ROOT"/} (mock $MOCK_ADDR, vault port $QS_PORT)" >&2
set +e
env -i \
  HOME="$WORK/home" \
  PATH="$WORK/shim:$WORK/bin:$PATH" \
  SSL_CERT_FILE="$WORK/mock.pem" \
  LANG=C \
  TMPDIR="${TMPDIR:-/tmp}" \
  bash "$WORK/run.sh" 2>&1 | tee "$WORK/run.log"
rc=${PIPESTATUS[0]}
set -e
[ "$rc" -eq 0 ] || die "a quickstart block failed (exit $rc); see the output above"

# --- the output must show what the doc says it shows ---------------------------
expect() {
  grep -qF -- "$1" "$WORK/run.log" || die "expected output not found: $1"
}
expect 'Server OK:'
expect '"leaked_secret": false'          # echo action, step 5 and 8
expect '"status": 200'                    # HTTP action reached the mock with the secret
# `get` printed the stored value twice (step 7: the reader token, then --offline).
reads=$(grep -cxF "$DEMO_TOKEN" "$WORK/run.log" || true)
[ "$reads" -ge 2 ] || die "get printed the secret $reads times (expected 2)"
expect 'approved.'                        # requests approve (step 8)
expect 'HONEYTOKEN_TRIGGERED'
expect 'refused, as intended'
expect '"name":"execute_secret"'
expect 'Import complete.'
expect 'audit chain:  OK'
# `verify-audit` printed a bare OK line at least twice (steps 9 and 11).
oks=$(grep -cx 'OK' "$WORK/run.log" || true)
[ "$oks" -ge 2 ] || die "verify-audit printed OK $oks times (expected at least 2)"

echo "quickstart-check: PASS ($nblocks blocks, $((SECONDS - START))s total)" >&2
