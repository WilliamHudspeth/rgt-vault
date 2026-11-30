#!/usr/bin/env bash
#
# verify-linux-service.sh — prove on a REAL Linux host that the systemd unit works, then clean up.
#
# RGT-541. Run as root, on a host you may install a system unit on for a minute:
#
#   cd go && go build -o /tmp/rgt-vault ./cmd/rgt-vault && cd ..
#   sudo bash deploy/verify-linux-service.sh --binary /tmp/rgt-vault | tee verify.log
#   sudo bash deploy/verify-linux-service.sh --binary /tmp/rgt-vault --variant tpm      # needs tpm2-tools
#   sudo bash deploy/verify-linux-service.sh --binary /tmp/rgt-vault --key-protection tpm2
#
# What it does (each step prints PASS/FAIL; the first FAIL stops and tears down):
#   1  preflight: root, systemd >= 250, nothing of ours already installed, the port free
#   2  installs through deploy/setup-daemon.sh (user rgtvault, binary, policy, state dir, vault,
#      sealed master key, tokens, unit) and starts rgt-vault-go.service
#   3  GET /healthz
#   4  a `use` call: store a throw-away secret with the agent token, run the `echo` action on it
#      (the secret never leaves the server; the action returns its length)
#   5  `systemctl restart`, then the same `use` call again (the key comes back out of the credential)
#   6  the credential directory is root-only on the host and visible to the service user only
#   7  negative: with the sealed credential moved away the service must NOT start; restore it
#   8  evidence: systemctl status, `systemd-analyze security` (asserted <= 2.0), a journalctl excerpt,
#      and a check that the test secret, both tokens and the master key are not in the journal
#   9  teardown: stop, remove the unit, the user, /opt/rgt-vault, /etc/rgt-vault, the credential,
#      /var/lib/rgt-vault. Always runs (also after a failure) unless you pass --keep.
#
# Options: --binary PATH (required), --variant file|tpm (default file), --key-protection
# auto|tpm2|host|host+tpm2 (default auto; file variant), --port N (default 8765; the unit is installed
# with that port), --keep (skip step 9).
#
# It REFUSES to run if /var/lib/rgt-vault, /opt/rgt-vault, /etc/rgt-vault, the user rgtvault or the
# unit already exist, so it can never damage a real install; teardown removes only what this run
# created. The test secret and policy are throw-away (an allow-all policy: do not leave it running).
# One thing teardown does NOT remove: with --key-protection host, `systemd-creds` may create
# /var/lib/systemd/credential.secret (the host key, shared by every host-key credential); the script
# says so when it appears. Everything else is removed, and it says "teardown complete" only if so.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STATE=/var/lib/rgt-vault APP=/opt/rgt-vault/bin/rgt-vault CRED=/etc/credstore.encrypted/rgt-vault-master
UNIT=rgt-vault-go.service port=8765
binary="" variant=file keyprot=auto keep=0 installed=0 host_secret_before=0 credstore_before=0
while (($#)); do
    case "$1" in
        --binary) binary=${2:?}; shift 2 ;;
        --variant) variant=${2:?}; shift 2 ;;
        --key-protection) keyprot=${2:?}; shift 2 ;;
        --port) port=${2:?}; shift 2 ;;
        --keep) keep=1; shift ;;
        -h|--help) awk 'NR > 2 { if ($0 ~ /^#/) { sub(/^# ?/, ""); print } else exit }' "${BASH_SOURCE[0]}"; exit 0 ;;
        *) echo "unknown option $1" >&2; exit 2 ;;
    esac
done

n=0
say()  { printf '\n[%s] %s\n' "$(date -u +%H:%M:%S)" "$*"; }
pass() { n=$((n + 1)); printf 'PASS %d: %s\n' "$n" "$*"; }
fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
as_vault() { runuser -u rgtvault -- "$@"; }

teardown() {
    local rc=$?
    set +e
    if ((keep)); then say "--keep: leaving everything installed (remove it by hand)"; exit $rc; fi
    if ((installed)); then
        say "teardown"
        systemctl stop "$UNIT" 2>/dev/null
        systemctl disable "$UNIT" 2>/dev/null
        rm -f "/etc/systemd/system/$UNIT"
        systemctl daemon-reload
        systemctl reset-failed "$UNIT" 2>/dev/null
        for d in /run/rgt-vault-setup.*; do [[ -d $d ]] && { find "$d" -type f -exec shred -u {} +; rm -rf "$d"; }; done
        rm -rf "$STATE" /opt/rgt-vault /etc/rgt-vault
        rm -f "$CRED" "$CRED.moved"
        rmdir /etc/credstore.encrypted 2>/dev/null   # only if empty: it may hold other credentials
        id rgtvault &>/dev/null && userdel rgtvault 2>/dev/null
        getent group rgtvault >/dev/null && groupdel rgtvault 2>/dev/null
        if [[ $host_secret_before == 0 && -e /var/lib/systemd/credential.secret ]]; then
            echo "note: systemd created /var/lib/systemd/credential.secret (the host key) during this run. It is shared by every host-key credential on the machine, so teardown does NOT remove it."
        fi
        if id rgtvault &>/dev/null || [[ -e $STATE || -e /etc/systemd/system/$UNIT ]]; then
            echo "TEARDOWN INCOMPLETE: check $STATE, /etc/systemd/system/$UNIT and the rgtvault user" >&2
        else
            echo "teardown complete: nothing of ours is left"
        fi
    fi
    exit $rc
}
trap teardown EXIT

say "1. preflight"
[[ -e /var/lib/systemd/credential.secret ]] && host_secret_before=1
[[ -d /etc/credstore.encrypted ]] && credstore_before=1
[[ $EUID -eq 0 ]] || fail "run as root"
[[ -x $binary && -f $binary ]] || fail "--binary PATH must be an executable file"
for c in systemctl systemd-creds curl runuser ss journalctl; do command -v $c >/dev/null || fail "missing $c"; done
sver=$(systemctl --version | awk 'NR==1 {print $2}'); ((sver >= 250)) || fail "systemd $sver < 250"
for p in $STATE /opt/rgt-vault /etc/rgt-vault "/etc/systemd/system/$UNIT" $CRED; do
    [[ ! -e $p ]] || fail "$p exists: this host already has an install; this script will not touch it"
done
id rgtvault &>/dev/null && fail "user rgtvault exists"
listen=$(ss -ltn "sport = :$port"); [[ $listen != *LISTEN* ]] || fail "port $port is in use (pass --port N)"
URL=http://127.0.0.1:$port
echo "host: $(hostname), $(grep -m1 ^PRETTY_NAME= /etc/os-release | cut -d= -f2- | tr -d \"), systemd $sver, kernel $(uname -r)"
echo "systemd-creds has-tpm2: $(systemd-creds has-tpm2 2>&1 | head -1)"
echo "binary: $("$binary" version 2>&1 | head -1)"
pass "preflight"

say "2. install through deploy/setup-daemon.sh and start"
pol=$(mktemp); chmod 600 "$pol"
printf 'rules:\n  - effect: allow\n    agent: "*"\n    namespace: "*"\n    purpose: "*"\n    action: "*"\n' >"$pol"
installed=1
bash "$HERE/setup-daemon.sh" --binary "$binary" --policy "$pol" --variant "$variant" --key-protection "$keyprot" --port "$port"
rm -f "$pol"
systemctl is-active --quiet "$UNIT" || fail "$UNIT is not active"
pass "setup-daemon.sh installed and started $UNIT ($variant variant)"

say "3. /healthz"
h=$(curl -fsS "$URL/healthz") || fail "healthz"
[[ $h == *'"status":"ok"'* ]] || fail "unexpected healthz body: $h"
echo "$h"; pass "healthz ok"

use_call() {
    as_vault env RGT_VAULT_TOKEN_FILE=$STATE/agent.token "$APP" --host "$URL" use VERIFY_KEY \
        --namespace verify --action echo --purpose "$1"
}
say "4. a use call"
printf 'a-throwaway-verification-secret' | as_vault env RGT_VAULT_TOKEN_FILE=$STATE/agent.token \
    "$APP" --host "$URL" set VERIFY_KEY --namespace verify --purpose setup
out=$(use_call verify-1); echo "$out"
[[ $out == *'"ok": true'* && $out == *'"leaked_secret": false'* && $out == *'"secret_len": 31'* ]] || fail "use call result"
pass "use call returned ok with secret_len 31 and no secret"

say "5. restart, use again"
systemctl restart "$UNIT"
for _ in $(seq 1 60); do curl -fsS "$URL/healthz" >/dev/null 2>&1 && break; sleep 1; done
out=$(use_call verify-after-restart); echo "$out"
[[ $out == *'"ok": true'* && $out == *'"secret_len": 31'* ]] || fail "use call after restart"
pass "the master key came back after a restart"

say "6. permissions"
if [[ $variant == file ]]; then
    ls -ld /etc/credstore.encrypted "$CRED"
    # The directory's mode is ours to judge only if this run created it; a pre-existing one is left as it was.
    if ((! credstore_before)); then [[ "$(stat -c %a /etc/credstore.encrypted)" == 700 ]] || fail "credential store mode"; fi
    [[ "$(stat -c %a "$CRED")" == 600 ]] || fail "credential file mode"
    ! as_vault cat "$CRED" 2>/dev/null || fail "the service user can read the sealed credential file"
    ! [[ -e $STATE/key.txt ]] || fail "plain key.txt left behind"
fi
ls -ld $STATE; ls -l $STATE
[[ "$(stat -c %a $STATE)" == 700 && "$(stat -c %U $STATE)" == rgtvault ]] || fail "state dir mode/owner"
pid=$(systemctl show -p MainPID --value "$UNIT")
echo "service process: pid $pid, user $(ps -o user= -p "$pid")"
[[ "$(ps -o user= -p "$pid")" == rgtvault ]] || fail "the service does not run as rgtvault"
pass "state dir 0700 rgtvault, service runs as rgtvault$([[ $variant == file ]] && echo ", credential root-only")"

if [[ $variant == file ]]; then
    say "7. negative: no credential, no start"
    systemctl stop "$UNIT"
    mv "$CRED" "$CRED.moved"
    systemctl start "$UNIT" 2>/dev/null || true   # Type=simple: the start job may return before the exec fails
    sleep 4
    echo "    state after 4 s: $(systemctl is-active "$UNIT" || true)  ($(systemctl show -p Result,ExecMainStatus "$UNIT" | tr '\n' ' '))"
    journalctl -u "$UNIT" -n 4 --no-pager | sed 's/^/    /'
    # (Type=simple: the unit may read "active" for an instant between fork and the failing exec, so
    # judge by the server not answering and by the exit status systemd recorded, not by is-active.)
    if curl -fsS "$URL/healthz" >/dev/null 2>&1; then fail "the service answers without its credential"; fi
    recent=$(journalctl -u "$UNIT" -n 20 --no-pager)   # captured first: `grep -q` on a pipe can end it with SIGPIPE (141) under pipefail
    [[ $recent == *243/CREDENTIALS* ]] || fail "no 243/CREDENTIALS failure in the journal"
    systemctl stop "$UNIT" 2>/dev/null || true
    mv "$CRED.moved" "$CRED"
    systemctl reset-failed "$UNIT" 2>/dev/null || true
    systemctl start "$UNIT"
    for _ in $(seq 1 60); do curl -fsS "$URL/healthz" >/dev/null 2>&1 && break; sleep 1; done
    use_call verify-restored >/dev/null || fail "use call after restoring the credential"
    pass "without the credential the unit refuses to start; restored, it serves again"
fi

say "8. evidence"
systemctl status "$UNIT" --no-pager -l | head -14 || true
echo
score_text=$(systemd-analyze security "$UNIT" --no-pager 2>&1 || true)
printf '%s\n' "$score_text" | tail -2
score=$(sed -n 's/.*Overall exposure level for [^:]*: \([0-9][0-9.]*\).*/\1/p' <<<"$score_text" | head -1)
[[ -n $score ]] || fail "could not read the exposure score from systemd-analyze security"
awk -v s="$score" 'BEGIN { exit !(s + 0 <= 2.0) }' || fail "exposure score $score is above 2.0 (the units score 1.2-1.3)"
echo "exposure score $score (limit 2.0)"
journal=$(journalctl -u "$UNIT" --no-pager)
echo; echo "journal excerpt:"; tail -25 <<<"$journal" | sed 's/^/    /'
# Nothing secret may be in the journal: the test secret, the agent and operator tokens, the master key.
needles=(a-throwaway-verification-secret)
for f in "$STATE/agent.token" "$STATE/operator.token"; do needles+=("$(tr -d '\n' <"$f")"); done
if [[ $variant == file ]]; then needles+=("$(systemd-creds decrypt --name=rgt-vault-master "$CRED" - | tr -d '\n')"); fi
for needle in "${needles[@]}"; do
    [[ -n $needle ]] || fail "an empty search string for the journal check (token or key unreadable)"
    if grep -F -q -- "$needle" <<<"$journal"; then fail "a secret (${#needle} characters) is in the journal"; fi
done
pass "exposure score $score; no test secret, agent token, operator token or master key in the journal"

say "ALL $n CHECKS PASSED on $(hostname) ($variant variant)"
