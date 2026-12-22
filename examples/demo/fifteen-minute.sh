#!/usr/bin/env bash
# The extra ten minutes of the technical story, non-interactive: policy, identity,
# destination variants, approval fail-closed, TOTP replay, rotation, backup and
# restore, crypto self-check. Run it after live.sh against the same stage.
# Every step is a plain rgt-vault command and every result is checked.
set -euo pipefail
umask 077
# shellcheck source=lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
load_env
export HOME="$DEMO/home"
U=$RGT_DEMO_API_URL
ULOG=$DEMO/upstream.log
API_HOSTPORT=${U#https://}
demo_alive

step "5:00  From nothing: one binary, a SQLite file, a key file, token hashes. Everything 0600."
cmd operator ok "offline status" status --offline
assert_has "the chain verifies" "audit chain:  OK" "$OUT"
LS=$(ls -l "$DEMO/vault/vault.db" "$DEMO/vault/keychain.json" "$DEMO/master.key" "$DEMO/tokens.json" "$DEMO/operator.token")
printf '%s\n' "$LS" | sed -e "s|$DEMO/||" -e 's/^/   /'
assert_lacks "no file readable by group or other" "-rw-r" "$LS"

step "6:00  Policy is deny by default: ABAC on agent, namespace, purpose and action. Explicit deny wins."
cmd coder ok "simulate allow" simulate --namespace github --purpose ci-build --action read
assert_has "allowed" '"allowed":true' "$OUT"
cmd coder ok "simulate deny" simulate --namespace github --purpose billing --action read
assert_has "denied" '"allowed":false' "$OUT"

step "7:00  Identity cannot be spoofed: the subject comes from the token, not from the request."
cmd coder fail "spoof" use GITHUB_TOKEN --namespace github --action http_get_with_auth --purpose ci-check \
    --agent operator --param "url=$U/user"
assert_has "refused" "agent does not match the authenticated token" "$OUT"

step "7:45  Destination variants: the credential goes nowhere else. Each is approved, then refused."
EVIL_BEFORE=$(count_lines "$ULOG" 'conn listener=evil')
API_BEFORE=$(count_lines "$ULOG" 'conn listener=api')
if [ "$MODE" = offline ]; then
  note "same host name, another port (the mock's second listener): PORT_MISMATCH"
  use_approved coder GITHUB_TOKEN ci-check "https://$API_NAME:$EVIL_PORT/user"
  [ "$RC" -ne 0 ] || die "the other port was reachable"; assert_has "port refused" "PORT_MISMATCH" "$OUT"
  note "plain http to the listed host: only https is ever sent"
  use_approved coder GITHUB_TOKEN ci-check "http://$API_HOSTPORT/user"
  [ "$RC" -ne 0 ] || die "plain http was sent"; case $API_NAME in
    # No *.demo.localhost here (WSL, some resolvers): the listed host is a loopback IP. The scheme guard exempts
    # loopback, so the destination list, which matches https only, is what refuses it. Either way nothing is sent.
    127.0.0.1) assert_has "plain http refused" "HOST_NOT_LISTED" "$OUT" ;;
    *) assert_has "plain http refused" "plain http:// is refused" "$OUT" ;;
  esac
fi
note "the cloud metadata address: a hard SSRF block that --allow-private-network cannot lift (the mock cannot observe it: the refusal is the proof)"
use_approved coder GITHUB_TOKEN ci-check "https://169.254.169.254/latest/meta-data/"
[ "$RC" -ne 0 ] || die "the metadata address was reachable"; assert_has "metadata refused by the SSRF guard" "Refusing to call private/internal address" "$OUT"
if [ "$MODE" = offline ]; then
  [ "$(count_lines "$ULOG" 'conn listener=evil')" -eq "$EVIL_BEFORE" ] || die "the unlisted listener received a connection"
  [ "$(count_lines "$ULOG" 'conn listener=api')" -eq "$API_BEFORE" ] || die "the listed host received a connection for a refused call"
  ok "no connection reached the mock for any of them; the metadata address is not on this machine at all, so for it the refusal itself is the evidence"
fi
cmd operator ok "refusal rows" audit --table --action DESTINATION_REFUSED --limit 300
assert_has "reason codes are audited" "reason=" "$OUT"

step "8:30  Approval fails closed: ask, approve nobody, and the call is denied when the timer ends."
server_stop
APPROVAL_TIMEOUT=3s server_start
note "server restarted with --approval-timeout 3s (the demo default is 90s)"
printf '%s[coder] $ rgt-vault use GITHUB_TOKEN ... (nobody approves)%s\n' "$_B" "$_0"
capture OUT as coder use GITHUB_TOKEN --namespace github --action http_get_with_auth --purpose ci-check --param "url=$U/user"
printf '%s\n' "$OUT" | cut -c1-260 | sed 's/^/   /'
[ "$RC" -ne 0 ] || die "an unapproved request succeeded"
assert_has "timeout reason" "timed out" "$OUT"
server_stop; server_start
note "server back on the default timeout"

step "9:15  TOTP misuse: a code works once. Two requests, one code."
( set +e; as coder use GITHUB_ADMIN_TOKEN --namespace github --action http_get_with_auth --purpose ci-check --param "url=$U/user" > "$DEMO/.a1.out" 2>&1 ) &
A1=$!
( set +e; as coder use GITHUB_ADMIN_TOKEN --namespace github --action http_get_with_auth --purpose ci-check --param "url=$U/user" > "$DEMO/.a2.out" 2>&1 ) &
A2=$!
for _ in $(seq 100); do N=$(as operator requests list 2>/dev/null | grep -c 'GITHUB_ADMIN_TOKEN' || true); [ "$N" -ge 2 ] && break; sleep 0.1; done
[ "$N" -ge 2 ] || die "expected two pending admin requests"
IDS=$(as operator requests list 2>/dev/null | awk -F'\t' '$3 == "github/GITHUB_ADMIN_TOKEN" { print $1 }')
ID1=$(printf '%s\n' "$IDS" | sed -n 1p); ID2=$(printf '%s\n' "$IDS" | sed -n 2p)
# live.sh already spent the code of the current 30-second step: take the next step's.
CODE=$(totp_code 30)
cmd operator ok "first use of the code" requests approve "$ID1" --totp-code "$CODE"
cmd operator fail "second use of the same code" requests approve "$ID2" --totp-code "$CODE"
assert_has "replay refused" "already used" "$OUT"
cmd operator ok "deny the second request" requests deny "$ID2" --reason "demo: replayed code"
wait "$A1" "$A2" || true
rm -f "$DEMO/.a1.out" "$DEMO/.a2.out"
cmd operator ok "audit: bad codes and replays are security rows" audit --table --action 'APPROVAL_*' --limit 300
assert_has "replay row" "APPROVAL_CODE_REPLAY" "$OUT"

step "10:15  Rotation: the data key changes, the agent notices nothing."
cmd operator ok "rotate dek" rotate --target dek
cmd operator ok "epoch" status --offline
use_approved coder GITHUB_TOKEN ci-check "$U/user"
[ "$RC" -eq 0 ] || die "the agent's call broke after rotation"
assert_has "still works" 'octo-demo' "$OUT"

step "11:00  Backup: ciphertext-only export; lose the secret; restore it."
cmd operator ok "export" export --out "$DEMO/backup.b64"
assert_lacks "the export holds no credential" "$(cat "$DEMO/upstream.token")" "$(cat "$DEMO/backup.b64")"
cmd operator ok "revoke the secret" revoke GITHUB_TOKEN --namespace github
ALLOW_NO_REQUEST=1 use_approved coder GITHUB_TOKEN ci-check "$U/user"
[ "$RC" -ne 0 ] || die "a revoked secret was still usable"
server_stop
cmd operator ok "import" import --in "$DEMO/backup.b64" --yes
server_start
use_approved coder GITHUB_TOKEN ci-check "$U/user"
[ "$RC" -eq 0 ] || die "the restored secret does not work"
ok "restored: the agent's call works again"

step "12:15  The flip side, scoped: a token WITH the lease scope does get the plaintext (optional beat)."
note "lead-dev has scope agent,lease and a policy rule. This is by design: only \`use\` keeps the secret inside the vault."
cmd operator ok "mint" token mint --agent lead-dev --scope agent,lease --out "$DEMO/lead-dev.token"
mask "$(cat "$DEMO/lead-dev.token")"
printf '%s[lead-dev] $ rgt-vault get GITHUB_TOKEN --namespace github --purpose ci-check%s\n' "$_B" "$_0"
( set +e; as lead-dev get GITHUB_TOKEN --namespace github --purpose ci-check > "$DEMO/.lease.out" 2>&1; echo $? > "$DEMO/.lease.rc" ) &
LEASE_PID=$!
USE_PID=$LEASE_PID
ID=$(wait_pending lead-dev github/GITHUB_TOKEN); [ -n "$ID" ] || die "no approval request for the lease"
cmd operator ok "approve" requests approve "$ID"
wait "$LEASE_PID" || true
[ "$(cat "$DEMO/.lease.rc")" -eq 0 ] || die "the lease failed: $(cat "$DEMO/.lease.out")"
[ "$(tr -d '\n' < "$DEMO/.lease.out")" = "$(cat "$DEMO/upstream.token")" ] || die "the lease did not return the stored value"
ok "the lease returned the plaintext ($(wc -c < "$DEMO/.lease.out" | tr -d ' ') bytes; the script does not print it, a live run would)"
rm -f "$DEMO/.lease.out" "$DEMO/.lease.rc"

step "13:15  Crypto self-check."
cmd operator ok "crypto-audit" crypto-audit
assert_has "overall pass" "Overall:          PASS" "$OUT"

step "14:30  Close: the log still verifies."
cmd operator ok "verify" verify-audit
assert_has "OK" "OK" "$OUT"

not_stopped
step "fifteen-minute story: all checks passed"
