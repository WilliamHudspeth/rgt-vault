#!/usr/bin/env bash
# The five-minute story, "the agent never holds the token", as a presenter script.
#
#   ./live.sh          for a person: narration, then ENTER between beats; each real command is shown
#                      before it runs; the TOTP code is typed by you at the prompt
#   ./live.sh --auto   no pauses, and the code is passed on the command line: for rehearsal and CI
#                      (run-all.sh uses it). Every result is checked in both modes.
#
# Needs a staged demo (./stage.sh). Every step is a plain rgt-vault command; the script
# stops at the first unexpected result.
set -euo pipefail
umask 077
# shellcheck source=lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
AUTO=""
case "${1:-}" in
  "") ;;
  --auto) AUTO=yes ;;
  *) die "usage: live.sh [--auto]" ;;
esac
[ -n "$AUTO" ] || [ -t 0 ] || die "live.sh waits for ENTER and needs a terminal; use --auto for scripts and CI"
load_env
export HOME="$DEMO/home"   # a default path under HOME would land in the sandbox, and run-all.sh checks it is empty
U=$RGT_DEMO_API_URL
UPSTREAM_CRED=$(cat "$DEMO/upstream.token")
ULOG=$DEMO/upstream.log
demo_alive

tell() { printf '%s   "%s"%s\n' "$_Y" "$*" "$_0"; }
pause() {
  [ -z "$AUTO" ] || return 0
  printf '%s   [ENTER]%s ' "$_G" "$_0"; read -r _ || true; printf '\n'
}

step "0:00  Three identities. The agents hold a vault token, not an upstream token."
tell "Three identities: me, the coding agent, an intern bot. Agents hold a vault token, not a GitHub token."
cmd operator ok "token list" token list
assert_has "coder is listed" "coder" "$OUT"
assert_has "intern-bot is listed too" "intern-bot" "$OUT"
pause

step "0:30  The coding agent asks the vault to call the API for it. The human approves."
tell "The agent asks the vault to call the API on its behalf. Nothing happens yet: the command waits."
agent_use_start coder GITHUB_TOKEN ci-check "$U/user"
ID=$(wait_pending coder github/GITHUB_TOKEN); [ -n "$ID" ] || die "no approval request appeared"
pause
tell "I see who is asking, for which secret and why."
cmd operator ok "requests list" requests list
pause
tell "I approve."
cmd operator ok "approve" requests approve "$ID"
agent_use_wait
show_out
[ "$RC" -eq 0 ] || die "the approved call failed (exit $RC)"
assert_has "the agent got the API answer" 'octo-demo' "$OUT"
assert_lacks "the upstream credential is not in the agent's output" "$UPSTREAM_CRED" "$OUT"
if [ "$MODE" = offline ]; then
  [ "$(count_lines "$ULOG" 'auth=valid')" -ge 1 ] || die "the mock never saw the credential"
  ok "the mock saw a valid credential (the vault sent it; the agent did not)"
fi
tell "The agent has the answer. The token went from the vault to the API and nowhere else."
pause

step "1:45  Can the agent read the token itself? No: its vault token has no lease scope."
cmd coder fail "lease" get GITHUB_TOKEN --namespace github
assert_has "refused for scope" "insufficient scope" "$OUT"
pause

step "2:15  Same secret, a purpose the policy does not allow: denied up front, logged."
cmd coder fail "billing purpose" use GITHUB_TOKEN --namespace github --action http_get_with_auth --purpose billing --param "url=$U/user"
assert_has "policy denial with its reason" "PolicyDeniedError" "$OUT"
pause

step "2:45  The admin token is marked 2FA: the approval needs a code from the operator's phone."
agent_use_start coder GITHUB_ADMIN_TOKEN ci-check "$U/user"
ID=$(wait_pending coder github/GITHUB_ADMIN_TOKEN); [ -n "$ID" ] || die "no approval request for the admin token"
cmd coder fail "an agent cannot see or approve requests" requests list
cmd operator ok "requests list" requests list
assert_has "the list marks the 2FA request" "2fa" "$OUT"
tell "A wrong code first (this is what a stolen operator token without the phone looks like)."
cmd operator fail "wrong code" requests approve "$ID" --totp-code 000000
assert_has "bad code refused" "invalid or missing 2FA code" "$OUT"
if [ -n "$AUTO" ]; then
  cmd operator ok "good code" requests approve "$ID" --totp-code "$(totp_code 0)"
else
  tell "Now the right one: type the 6 digits from your authenticator (they are not echoed)."
  printf '%s[operator] $ rgt-vault requests approve %s%s\n' "$_B" "$ID" "$_0"
  as operator requests approve "$ID" || die "the approval with the typed code failed"
fi
agent_use_wait
[ "$RC" -eq 0 ] || die "the admin call failed after approval: $OUT"
ok "the agent got the answer after a correct code"
pause

step "3:15  The destination control: a host that is not on the secret's list gets nothing."
tell "The human approves: they see who, which secret, why. The vault still refuses the host."
API_CONN_BEFORE=$(count_lines "$ULOG" 'conn listener=api')
agent_use_start coder GITHUB_TOKEN ci-check "$RGT_DEMO_OTHER_URL/user"
ID=$(wait_pending coder github/GITHUB_TOKEN); [ -n "$ID" ] || die "no approval request appeared"
cmd operator ok "approve" requests approve "$ID"
agent_use_wait
show_out
[ "$RC" -ne 0 ] || die "a call to an unlisted host succeeded"
assert_has "destination refused" "DestinationRefusedError" "$OUT"
assert_has "with a reason code" "HOST_NOT_LISTED" "$OUT"
if [ "$MODE" = offline ]; then
  [ "$(count_lines "$ULOG" 'conn listener=evil')" -eq 0 ] || die "the unlisted listener received a connection"
  [ "$(count_lines "$ULOG" 'conn listener=api')" -eq "$API_CONN_BEFORE" ] || die "the machine received a connection for the refused call"
  ok "no connection reached the mock for the refused host (no connect, no TLS handshake, no credential)"
  note "check it yourself: grep -c 'conn ' \$DEMO/upstream.log did not move"
else
  note "online: the proof is the audit row below (DESTINATION_REFUSED) and the server log; nothing reached example.org"
fi
pause

step "3:30  A rogue agent goes looking: it touches a decoy secret and a decoy capability."
cmd intern-bot fail "honeytoken" use AWS_ROOT_PRODUCTION --namespace aws --action echo --purpose explore
assert_has "the decoy refuses like any refusal" "PolicyDeniedError" "$OUT"
assert_lacks "the refusal does not say it is a decoy" "oneytoken" "$OUT"
tell "It is told no, in the same words as any other refusal, and the vault has just raised a critical event: nobody legitimate asks for that name."
wait_for "the honeytoken alert in the server log" 10 grep -q 'security event HONEYTOKEN_TRIGGERED' "$DEMO/serve.log"
ok "serve.log carries a HONEYTOKEN_TRIGGERED security event (agent intern-bot)"
note "The same through MCP, as a coding assistant would: execute_capability 'aws.admin.full' (a built-in decoy)."
MCP_OUT=$(printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"demo","version":"0"}}}' \
  '{"jsonrpc":"2.0","method":"notifications/initialized"}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"execute_capability","arguments":{"capability":"aws.admin.full","capability_token":"x.y","payload":{}}}}' \
  | RGT_VAULT_TOKEN_FILE="$DEMO/intern-bot.token" timeout 30 "$DEMO/bin/rgt-vault" --host "$RGT_DEMO_HOST" mcp 2>/dev/null | tail -1)
printf '   %s\n' "$MCP_OUT" | fit
assert_has "the MCP call was refused" '"isError":true' "$MCP_OUT"
wait_for "the honey alert in the server log" 10 grep -q 'HONEY_CAPABILITY_TRIGGERED' "$DEMO/serve.log"
ok "serve.log carries a HONEY_CAPABILITY_TRIGGERED security event (agent intern-bot)"
pause

step "4:10  The operator revokes the bot. Its next call fails. No restart."
# Capture first, then read the copy: `producer | awk ... exit` under pipefail is a race (awk exits at the
# first match, the producer may still be writing and dies of SIGPIPE: exit 141).
TOKENS=$(as operator token list)
INTERN_ID=$(awk '$2 == "intern-bot" { print $1; exit }' <<<"$TOKENS")
[ -n "$INTERN_ID" ] || die "no intern-bot token id"
cmd operator ok "revoke" token revoke "$INTERN_ID"
cmd intern-bot fail "revoked token" use AWS_ROOT_PRODUCTION --namespace aws --action echo --purpose explore
assert_has "401 after revocation" "invalid credentials" "$OUT"
pause

step "4:30  Everything is in a hash-chained audit log."
cmd operator ok "audit" audit --table --no-noise --limit 300 \
    --action 'APPROVAL_*' --action ACTION_EXECUTED --action DESTINATION_REFUSED --action POLICY_DENIED \
    --action AUTHZ_DENIED --action 'HONEY*' --action TOKEN_REVOKED --action AUTH_FAILED
for action in APPROVAL_APPROVED APPROVAL_BAD_CODE ACTION_EXECUTED DESTINATION_REFUSED POLICY_DENIED AUTHZ_DENIED \
              HONEYTOKEN_TRIGGERED HONEY_CAPABILITY_TRIGGERED TOKEN_REVOKED AUTH_FAILED; do
  assert_has "audit row $action" "$action" "$OUT"
done
tell "ACTION_EXECUTED names the action and the destination, never the path, query, header or secret."
cmd operator ok "verify" verify-audit
assert_has "chain verifies" "OK" "$OUT"
pause

step "4:45  Edit one row behind the vault's back: verification names it."
tell "Someone with the database file edits one row. The vault's own check finds it."
ROW=$(sql "select id from audit_logs where action='ACTION_EXECUTED' order by id limit 1")
ORIG=$(sql "select details from audit_logs where id=$ROW")
sql "update audit_logs set details='namespace=github agent=someone_else action=http_get_with_auth destination=127.0.0.1:1 status=2xx' where id=$ROW" >/dev/null
capture OUT rv verify-audit --offline --db "$DEMO/vault/vault.db"
printf '[operator] $ rgt-vault verify-audit --offline\n'; printf '%s\n' "$OUT" | sed 's/^/   /'
[ "$RC" -eq 2 ] || die "verify-audit exit code on a tampered log: expected 2, got $RC"
assert_has "TAMPERED" "TAMPERED" "$OUT"
assert_has "the row is named" "audit_logs id $ROW" "$OUT"
ok "exit code 2, first invalid entry: audit_logs id $ROW"
sql "update audit_logs set details='$(printf '%s' "$ORIG" | sed "s/'/''/g")' where id=$ROW" >/dev/null
capture OUT rv verify-audit --offline --db "$DEMO/vault/vault.db"
[ "$RC" -eq 0 ] || die "the chain does not verify after restoring the row: $OUT"
ok "row restored, chain verifies again"

not_stopped
step "five-minute story: all checks passed"
