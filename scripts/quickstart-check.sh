#!/usr/bin/env bash
# quickstart-check.sh: run the documented quickstarts literally (RGT-524).
#
# Two pages are checked, each in its own throwaway HOME against a freshly built
# binary:
#   go/README.md                          its "Quick start" (a short copy of the first steps)
#   docs/getting-started/quickstart.md    the full quickstart
#
# From each page the script extracts every fenced block whose info string is
# "bash quickstart" (or "bash quickstart-interactive"), joins them in order into
# one script and runs it with `bash -euo pipefail`. A documented command that
# fails, or a block edited so it no longer runs, fails the check.
#
# Sample outputs are checked too. A block with the info string "text expect"
# documents the output of the quickstart block right before it; after the
# normalisation in qs-norm (ids, timestamps, tokens, the home directory, the mock
# host, the port) the actual output must equal it. Edit a sample, a message or the
# stated default port and the check fails.
#
# The README blocks must also be a verbatim part of the quickstart's blocks, so the
# two pages cannot drift apart.
#
# The doc is the source of truth; nothing is re-typed here. The script changes
# exactly these things (listed in the quickstart under "How CI runs this page"):
#   1. the host api.github.com (in the policy and in URLs) becomes a local HTTPS mock
#      (scripts/quickstart-mock), trusted through SSL_CERT_FILE;
#   2. `rgt-vault serve` gets --allow-private-network (the mock is on loopback). The
#      server listens on the documented default port 8765 when it is free; otherwise
#      a random port is used and the client commands get a matching --host (this is
#      printed);
#   3. `rgt-vault requests approve ...` in a quickstart-interactive block runs in a
#      pseudo-terminal, a helper types the TOTP code at the prompt (what a person does).
# Each substitution must match, or the script fails: that is the drift check.
#
# Needs: bash, go (to build), python3 (stdlib only), awk, sed, grep. Linux only: the
# mock's certificate is trusted through SSL_CERT_FILE, which Go ignores on Windows
# and macOS; the pseudo-terminal helper needs Python's pty module.
#
# Usage: scripts/quickstart-check.sh [--keep] [--dump DIR]
#   RGT_VAULT_BIN=/path/to/rgt-vault   use this binary instead of building one
#   QS_DOC=/path/to/quickstart.md      check another copy of the full quickstart
#   QS_README=/path/to/go/README.md    check another copy of the README
#   --keep                             keep the temp directory (it is printed)
#   --dump DIR                         write each block's raw output to DIR/quickstart-N.out
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
DOC=${QS_DOC:-$ROOT/docs/getting-started/quickstart.md}
README=${QS_README:-$ROOT/go/README.md}
KEEP=0
DUMP=
while [ "$#" -gt 0 ]; do
  case "$1" in
    --keep) KEEP=1 ;;
    --dump) shift; DUMP=$1; mkdir -p "$DUMP" ;;
    *) echo "usage: $0 [--keep] [--dump DIR]" >&2; exit 2 ;;
  esac
  shift
done

# The placeholder token the doc stores; the mock accepts exactly it.
DEMO_TOKEN='ghp_EXAMPLE_not_a_real_token'
# The real host the doc uses for the HTTP step.
DOC_HOST='api.github.com'
DEFAULT_PORT=8765

die() { echo "quickstart-check: FAIL: $*" >&2; exit 1; }

for f in "$DOC" "$README"; do [ -f "$f" ] || die "no such file: $f"; done
grep -qF "$DEMO_TOKEN" "$DOC" || die "$DOC no longer contains the placeholder token $DEMO_TOKEN (update DEMO_TOKEN in this script)"

WORK=$(mktemp -d)
chmod 700 "$WORK"
mkdir -p "$WORK/bin" "$WORK/shim"
: >"$WORK/pids"

cleanup() {
  rc=$?
  # Everything this run started: the vault servers (recorded by the shim) and the mock.
  while read -r pid; do
    if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || true; fi
  done <"$WORK/pids"
  if [ -n "${MOCK_PID:-}" ]; then kill "$MOCK_PID" 2>/dev/null || true; fi
  if [ "$KEEP" = 1 ]; then echo "quickstart-check: kept $WORK" >&2; else rm -rf "$WORK"; fi
  exit "$rc"
}
trap cleanup EXIT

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
MOCK_PID=$!
for _ in $(seq 100); do [ -s "$WORK/mock.addr" ] && break; sleep 0.1; done
[ -s "$WORK/mock.addr" ] || die "mock upstream did not start: $(cat "$WORK/mock.log")"
MOCK_ADDR=$(cat "$WORK/mock.addr")

# --- the port: the documented default when free, else a random one ----------
port_free() { ! (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null; }
if port_free "$DEFAULT_PORT"; then
  QS_PORT=$DEFAULT_PORT
else
  QS_PORT=
  for _ in $(seq 50); do
    p=$((20000 + RANDOM % 30000))
    if port_free "$p"; then QS_PORT=$p; break; fi
  done
  [ -n "$QS_PORT" ] || die "no free port found"
  echo "quickstart-check: NOTE: port $DEFAULT_PORT is taken here; the quickstart's default port is NOT exercised in this run (using $QS_PORT)" >&2
fi

# --- shim: the doc says `rgt-vault ...`; this adds the CI-only flags ---------
# It also records the pid of every `rgt-vault` it starts (it exec's the binary, so $$
# is the server's pid) so cleanup can kill what a failing run leaves behind.
if [ "$QS_PORT" = "$DEFAULT_PORT" ]; then
  SERVE_FLAGS='--allow-private-network'
  CLIENT_FLAGS=''
else
  SERVE_FLAGS="--port $QS_PORT --allow-private-network"
  CLIENT_FLAGS="--host http://127.0.0.1:$QS_PORT"
fi
cat >"$WORK/shim/rgt-vault" <<SHIM
#!/usr/bin/env bash
echo \$\$ >>"$WORK/pids"
case "\${1:-}" in
  serve) exec "$REAL" "\$@" $SERVE_FLAGS ;;
  *)     exec "$REAL" $CLIENT_FLAGS "\$@" ;;
esac
SHIM
chmod +x "$WORK/shim/rgt-vault"

# --- qs-approve: run `rgt-vault requests approve ...` in a pseudo-terminal and type the
# TOTP code at the prompt, like a person (RFC 6238, SHA-1, 6 digits, 30 s).
cat >"$WORK/shim/qs-approve" <<'APPROVE'
#!/usr/bin/env bash
exec python3 -I -c '
import base64, hashlib, hmac, os, pty, re, select, struct, sys, time

def code(path):
    s = open(path).read().strip().replace(" ", "").upper()
    key = base64.b32decode(s + "=" * (-len(s) % 8))
    h = hmac.new(key, struct.pack(">Q", int(time.time()) // 30), hashlib.sha1).digest()
    o = h[-1] & 15
    return "%06d" % ((struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % 10**6)

secret = os.path.join(os.environ["HOME"], ".config", "rgt-vault", "totp.secret")
pid, fd = pty.fork()
if pid == 0:
    os.execvp(sys.argv[1], sys.argv[1:])
out, sent, typed, deadline = b"", False, "", time.time() + 30
while time.time() < deadline:
    r, _, _ = select.select([fd], [], [], 0.5)
    if r:
        try:
            chunk = os.read(fd, 4096)
        except OSError:
            break
        if not chunk:
            break
        out += chunk
    if not sent and re.search(rb"code[^\n]*[:?]\s*$", out, re.I):
        typed = code(secret)
        os.write(fd, (typed + "\n").encode())
        sent = True
_, status = os.waitpid(pid, 0)
text = out.decode(errors="replace").replace("\r", "")
text = re.sub(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)", "", text)  # OSC (terminal colour queries)
text = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", text)               # CSI
if not sent:
    sys.stderr.write("qs-approve: the TOTP prompt never appeared; output was:\n" + text)
    sys.exit(1)
if typed in text:
    sys.stderr.write("qs-approve: the typed code was echoed to the terminal\n")
    sys.exit(1)
sys.stdout.write(text)
sys.exit(os.waitstatus_to_exitcode(status))
' "$@"
APPROVE
chmod +x "$WORK/shim/qs-approve"

# --- qs-norm: make an output comparable with a documented sample -------------
cat >"$WORK/shim/qs-norm" <<'NORM'
#!/usr/bin/env bash
# usage: qs-norm FILE   (env: QS_HOME QS_WORK QS_MOCK QS_PORT)
exec python3 -I -c '
import os, re, sys
t = open(sys.argv[1], errors="replace").read().replace("\r", "")
home, work, mock, port = (os.environ.get(k, "") for k in ("QS_HOME", "QS_WORK", "QS_MOCK", "QS_PORT"))
if home: t = t.replace(home, "/home/you")
if work: t = t.replace(work, "/tmp/work")
if mock: t = t.replace(mock, "api.github.com")
if port and port != "8765":
    t = t.replace("127.0.0.1:" + port, "127.0.0.1:8765")
t = re.sub(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", "<UUID>", t)
t = re.sub(r"tok_(?:[0-9a-f]{16}|<id>)", "<TOKEN-ID>", t)
t = re.sub(r"incident [0-9a-f]{16}", "incident <ID>", t)
t = re.sub(r"\b[0-9a-f]{40}\b", "<COMMIT>", t)
t = re.sub(r"[A-Z][a-z]{2}, \d\d [A-Z][a-z]{2} \d{4} \d\d:\d\d:\d\d GMT", "<DATE>", t)
t = re.sub(r"\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(\.\d+)?(Z|[+-]\d\d:\d\d)?", "<TS>", t)
t = re.sub(r"audit rows:\s+\d+", "audit rows: <N>", t)
t = re.sub(r"\bby=[A-Za-z0-9_.-]+", "by=you", t)
# audit table: row ids and column widths vary with the number of rows
t = re.sub(r"(?m)^\s*\d+(\s+<TS>)", r"<N>\1", t)
t = "\n".join(re.sub(r"\s{2,}", "  ", l) if (l.startswith("ID ") or l.startswith("<N> <TS>") or l.startswith("<N>  <TS>")) else l for l in t.split("\n"))
t = re.sub(r", dirty\)", ")", t)
t = re.sub(r"/tmp/(?:tmp|rgt)[A-Za-z0-9_.-]*", "/tmp/work", t)
lines = [l.rstrip() for l in t.split("\n")]
while lines and not lines[-1]: lines.pop()
print("\n".join(lines))
' "$1"
NORM
chmod +x "$WORK/shim/qs-norm"

# --- extract blocks from a page ----------------------------------------------
# extract_blocks DOC OUTDIR: OUTDIR/blocks.sh (the script), OUTDIR/expect/N (documented outputs),
# OUTDIR/plain.txt (the blocks only, for the README subset check).
extract_blocks() {
  local doc=$1 out=$2
  mkdir -p "$out/expect"
  awk -v out="$out" '
    function flush_expect() { if (expfile != "") close(expfile); expfile = "" }
    /^```bash quickstart(-interactive)?[[:space:]]*$/ {
      inblock = 1; n++; kind = ($2 == "quickstart-interactive") ? "interactive" : "plain"
      printf "\n__qs_begin %d %s\n", n, kind
      next
    }
    /^```text expect[[:space:]]*$/ {
      if (n == 0) { print "expect block before any quickstart block" > "/dev/stderr"; bad = 1 }
      inexpect = 1; expfile = out "/expect/" n
      next
    }
    inblock && /^```[[:space:]]*$/ { inblock = 0; printf "__qs_end %d\n", n; next }
    inexpect && /^```[[:space:]]*$/ { inexpect = 0; flush_expect(); nexpect++; next }
    inexpect { print $0 >> expfile; next }
    inblock {
      if (kind == "interactive" && $0 ~ /^rgt-vault requests approve /) { print "qs-approve " $0; approve++ }
      else print $0
      print $0 >> (out "/plain.txt")
    }
    END { if (bad) exit 4; print approve + 0 > (out "/approve.count"); print nexpect + 0 > (out "/expect.count") }
  ' "$doc" >"$out/blocks.raw"
}

# A block's body runs with stdout/stderr captured to OUT/N, then is echoed, so the output
# can be compared with the documented sample while the shell state (variables, functions,
# background jobs) is kept: every block runs in the same shell.
build_script() {
  local raw=$1 out=$2 doc=$3
  awk -v out="$out" '
    /^__qs_begin / {
      printf "echo \"### quickstart block %s (%s) at ${SECONDS}s\" >&2\n", $2, $3
      printf "exec 3>&1 4>&2; exec >\"%s/out/%s\" 2>&1\n", out, $2
      next
    }
    /^__qs_end / { printf "exec 1>&3 2>&4 3>&- 4>&-; cat \"%s/out/%s\"\n", out, $2; next }
    { print }
  ' "$raw" >"$out/body.sh"
  {
    echo '#!/usr/bin/env bash'
    echo 'set -euo pipefail'
    echo "echo '--- running blocks of $doc' >&2"
    cat "$out/body.sh"
  } >"$out/run.sh"
}

# run_doc NAME DOC FULL: run the blocks of DOC in HOME=$WORK/NAME/home. FULL=1 for the
# complete quickstart (HTTP step, approval, ...), 0 for the README subset.
run_doc() {
  local name=$1 doc=$2 full=$3
  local d="$WORK/$name"
  mkdir -p "$d/home" "$d/out"
  chmod 700 "$d" "$d/home"
  extract_blocks "$doc" "$d" || die "$doc: could not extract blocks"
  local nblocks needles
  nblocks=$(grep -c '^__qs_begin ' "$d/blocks.raw" || true)
  if [ "$full" = 1 ]; then
    [ "$nblocks" -ge 12 ] || die "$doc: found only $nblocks quickstart blocks (expected at least 12)"
    [ "$(cat "$d/approve.count")" -ge 1 ] || die "$doc: no 'rgt-vault requests approve' line in a bash quickstart-interactive block"
    [ "$(cat "$d/expect.count")" -ge 12 ] || die "$doc: only $(cat "$d/expect.count") 'text expect' sample outputs (expected at least 12)"
    needles=('rgt-vault init' 'rgt-vault serve' 'token mint' ' set ' ' use ' 'requests approve' 'verify-audit' 'export' 'import' 'honeytoken add' ' mcp' 'rgt-vault version' 'rgt-vault audit' 'rgt-vault status')
  else
    [ "$nblocks" -ge 4 ] || die "$doc: found only $nblocks quickstart blocks (expected at least 4)"
    needles=('rgt-vault init' 'rgt-vault serve' 'token mint' ' set ' ' use ')
  fi
  for needle in "${needles[@]}"; do
    grep -qF -- "$needle" "$d/blocks.raw" || die "$doc: no quickstart block runs '$needle'"
  done

  if [ "$full" = 1 ]; then
    local hits
    hits=$(grep -cF "$DOC_HOST" "$d/blocks.raw" || true)
    [ "$hits" -ge 2 ] || die "$doc: $DOC_HOST appears on $hits lines of the quickstart blocks (expected the policy and URLs)"
    sed -i "s|$DOC_HOST|$MOCK_ADDR|g" "$d/blocks.raw"
  fi
  build_script "$d/blocks.raw" "$d" "$doc"

  echo "quickstart-check: running $nblocks blocks from ${doc#"$ROOT"/} (mock $MOCK_ADDR, vault port $QS_PORT)" >&2
  # The output goes to a file, not a pipe: a background server the doc started (and a failing
  # run did not stop) would otherwise keep the pipe open and hang the run.
  set +e
  (cd "$d" && env -i \
    HOME="$d/home" \
    PATH="$WORK/shim:$WORK/bin:$PATH" \
    SSL_CERT_FILE="$WORK/mock.pem" \
    LANG=C \
    TMPDIR="${TMPDIR:-/tmp}" \
    timeout 600 bash "$d/run.sh") >"$d/run.log" 2>&1
  local rc=$?
  set -e
  cat "$d/run.log"
  if [ "$rc" -ne 0 ]; then
    echo "--- output of the block that was running (if any):" >&2
    last=$(find "$d/out" -type f -printf '%T@ %p\n' 2>/dev/null | sort -n | tail -1 | cut -d' ' -f2-)
    if [ -n "$last" ]; then cat "$last" >&2; fi
    die "a quickstart block of $doc failed (exit $rc); see the output above"
  fi

  # Raw outputs for --dump.
  if [ -n "$DUMP" ]; then
    for f in "$d"/out/*; do cp "$f" "$DUMP/$name-$(basename "$f").out"; done
  fi

  # Sample outputs: documented vs actual, both normalised.
  local nexp=0 bad=0
  for e in "$d"/expect/*; do
    [ -e "$e" ] || continue
    n=$(basename "$e"); nexp=$((nexp + 1))
    QS_HOME="$d/home" QS_WORK="$WORK" QS_MOCK="$MOCK_ADDR" QS_PORT="$QS_PORT" "$WORK/shim/qs-norm" "$e" >"$d/exp.$n"
    QS_HOME="$d/home" QS_WORK="$WORK" QS_MOCK="$MOCK_ADDR" QS_PORT="$QS_PORT" "$WORK/shim/qs-norm" "$d/out/$n" >"$d/act.$n"
    if ! diff -u "$d/exp.$n" "$d/act.$n" >"$d/diff.$n"; then
      echo "quickstart-check: sample output of block $n in ${doc#"$ROOT"/} does not match the real output (- documented, + actual):" >&2
      cat "$d/diff.$n" >&2
      bad=$((bad + 1))
    fi
  done
  [ "$bad" -eq 0 ] || die "$bad documented sample output(s) in ${doc#"$ROOT"/} differ from what the commands print"
  echo "quickstart-check: $nexp sample output(s) of ${doc#"$ROOT"/} match" >&2
}

# --- the README must be a verbatim part of the quickstart --------------------
check_readme_subset() {
  python3 -I - "$WORK/readme/plain.txt" "$WORK/full/plain.txt" <<'PY' || die "go/README.md has a quickstart block that is not a verbatim part of docs/getting-started/quickstart.md (keep them in sync)"
import sys
readme = open(sys.argv[1]).read()
full = open(sys.argv[2]).read()
# README blocks were concatenated without separators; check line by line, in order.
pos = 0
fl = full.split("\n")
for line in readme.split("\n"):
    if not line.strip():
        continue
    try:
        pos = fl.index(line, pos) + 1
    except ValueError:
        sys.stderr.write("not found in order in the full quickstart: %r\n" % line)
        sys.exit(1)
PY
}

# README first (own HOME), then the full quickstart.
run_doc readme "$README" 0
run_doc full "$DOC" 1
check_readme_subset

# Assertions that do not depend on the samples.
for needle in 'Server OK' '"leaked_secret": false' '"status": 200' 'approved.' 'HONEYTOKEN_TRIGGERED' 'refused, as intended' 'Import complete.' 'audit chain:  OK'; do
  grep -qF -- "$needle" "$WORK/full/run.log" || die "expected output not found: $needle"
done
reads=$(grep -cxF "$DEMO_TOKEN" "$WORK/full/run.log" || true)
[ "$reads" -ge 2 ] || die "get printed the secret $reads times (expected 2)"
oks=$(grep -cx 'OK' "$WORK/full/run.log" || true)
[ "$oks" -ge 2 ] || die "verify-audit printed OK $oks times (expected at least 2)"

echo "quickstart-check: PASS ($((SECONDS - START))s total)" >&2
