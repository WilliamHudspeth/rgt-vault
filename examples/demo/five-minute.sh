#!/usr/bin/env bash
# The five-minute story, non-interactive: "the agent never holds the token".
# Needs a staged demo (./stage.sh); run-all.sh does both. Every step is a plain
# rgt-vault command and every result is checked; the script stops at the first
# unexpected one. The README has the same story as a script for a person.
set -euo pipefail
umask 077
# shellcheck source=lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
DEMO=${DEMO:?set DEMO to the staged directory}
# shellcheck disable=SC1091
. "$DEMO/env.sh"
export HOME="$DEMO/home"   # a default path under HOME would land in the sandbox, and run-all.sh checks it is empty
unset -f rgt-vault   # the scripts use rv (lib.sh), which does the same
MODE=""; PORT=""   # set by stage.conf below
# shellcheck disable=SC1091
. "$DEMO/stage.conf"
U=$RGT_DEMO_API_URL
UPSTREAM_CRED=$(cat "$DEMO/upstream.token")
ULOG=$DEMO/upstream.log

step "0:00  Three identities. The agents hold a vault token, not an upstream token."
cmd operator ok "token list" token list
assert_has "coder is listed" "coder" "$OUT"
assert_has "intern-bot is listed too" "intern-bot" "$OUT"

step "0:30  The coding agent asks the vault to call the API for it. The human approves."
note "Nothing happens until the operator says yes (serve --require-approval)."
use_approved coder GITHUB_TOKEN ci-check "$U/user"
[ "$RC" -eq 0 ] || die "the approved call failed (exit $RC)"
assert_has "the agent got the API answer" '"login\":\"octo-demo\"' "$OUT"
assert_lacks "the upstream credential is not in the agent's output" "$UPSTREAM_CRED" "$OUT"
if [ "$MODE" = offline ]; then
  [ "$(count_lines "$ULOG" 'listener=api GET /user auth=valid')" -ge 1 ] || die "the mock never saw the credential"
  ok "the mock saw a valid credential (the vault sent it; the agent did not)"
fi

step "1:45  Can the agent read the token itself? No: its vault token has no lease scope."
cmd coder fail "lease" get GITHUB_TOKEN --namespace github
assert_has "refused for scope" "insufficient scope" "$OUT"

step "2:15  Same secret, a purpose the policy does not allow: denied up front, logged."
cmd coder fail "billing purpose" use GITHUB_TOKEN --namespace github --action http_get_with_auth --purpose billing --param "url=$U/user"
assert_has "policy denial with its reason" "PolicyDeniedError" "$OUT"

step "2:45  The admin token is marked 2FA. A wrong code is refused; the right one is accepted."
( set +e; as coder use GITHUB_ADMIN_TOKEN --namespace github --action http_get_with_auth \
      --purpose ci-check --param "url=$U/user" > "$DEMO/.admin.out" 2>&1; echo $? > "$DEMO/.admin.rc" ) &
ADMIN_PID=$!
ID=""; for _ in $(seq 100); do ID=$(pending_id coder github/GITHUB_ADMIN_TOKEN); [ -z "$ID" ] || break; sleep 0.1; done
[ -n "$ID" ] || die "no approval request for the admin token"
cmd coder fail "an agent cannot see or approve requests" requests list
cmd operator ok "requests list" requests list
assert_has "the list marks the 2FA request" "2fa" "$OUT"
cmd operator fail "wrong code" requests approve "$ID" --totp-code 000000
assert_has "bad code refused" "invalid or missing 2FA code" "$OUT"
CODE=$(totp_code 0)
cmd operator ok "good code" requests approve "$ID" --totp-code "$CODE"
wait "$ADMIN_PID" || true
[ "$(cat "$DEMO/.admin.rc")" -eq 0 ] || die "the admin call failed after approval"
ok "the agent got the answer after a correct code"
rm -f "$DEMO/.admin.out" "$DEMO/.admin.rc"

step "3:15  The destination control: a host that is not on the secret's list gets nothing."
note "The human approves (they see who, which secret, why). The vault still refuses the host."
API_CONN_BEFORE=$(count_lines "$ULOG" 'conn listener=api')
use_approved coder GITHUB_TOKEN ci-check "$RGT_DEMO_OTHER_URL/user"
[ "$RC" -ne 0 ] || die "a call to an unlisted host succeeded"
assert_has "destination refused" "DestinationRefusedError" "$OUT"
assert_has "with a reason code" "HOST_NOT_LISTED" "$OUT"
if [ "$MODE" = offline ]; then
  [ "$(count_lines "$ULOG" 'conn listener=evil')" -eq 0 ] || die "the unlisted host received a connection"
  ok "the unlisted host saw ZERO connections (no TCP connect, no TLS handshake, no credential)"
  [ "$(count_lines "$ULOG" 'conn listener=api')" -eq "$API_CONN_BEFORE" ] || die "unexpected connection to the listed host"
fi

step "3:30  A rogue agent goes looking: it touches a decoy secret and a decoy capability."
cmd intern-bot fail "honeytoken" use AWS_ROOT_PRODUCTION --namespace aws --action echo --purpose explore
assert_has "an ordinary-looking refusal" "Honeytoken access detected" "$OUT"
note "The same through MCP, as a coding assistant would: execute_capability 'aws.admin.full' (a built-in decoy)."
MCP_OUT=$(printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"demo","version":"0"}}}' \
  '{"jsonrpc":"2.0","method":"notifications/initialized"}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"execute_capability","arguments":{"capability":"aws.admin.full","capability_token":"x.y","payload":{}}}}' \
  | RGT_VAULT_TOKEN_FILE="$DEMO/intern-bot.token" timeout 30 "$DEMO/bin/rgt-vault" --host "$RGT_DEMO_HOST" mcp 2>/dev/null | tail -1)
printf '   %s\n' "$MCP_OUT" | cut -c1-260
assert_has "the MCP call was refused" '"isError":true' "$MCP_OUT"
wait_for "the honey alert in the server log" 10 grep -q 'HONEY_CAPABILITY_TRIGGERED' "$DEMO/serve.log"
ok "serve.log carries a HONEY_CAPABILITY_TRIGGERED security event (agent intern-bot)"

step "4:10  The operator revokes the bot. Its next call fails. No restart."
INTERN_ID=$(as operator token list | awk '$2 == "intern-bot" { print $1; exit }')
[ -n "$INTERN_ID" ] || die "no intern-bot token id"
cmd operator ok "revoke" token revoke "$INTERN_ID"
cmd intern-bot fail "revoked token" use AWS_ROOT_PRODUCTION --namespace aws --action echo --purpose explore
assert_has "401 after revocation" "invalid credentials" "$OUT"

step "4:30  Everything is in a hash-chained audit log."
cmd operator ok "audit" audit --table --no-noise --limit 300
for action in APPROVAL_APPROVED APPROVAL_BAD_CODE ACTION_EXECUTED DESTINATION_REFUSED POLICY_DENIED AUTHZ_DENIED \
              HONEYTOKEN_TRIGGERED HONEY_CAPABILITY_TRIGGERED TOKEN_REVOKED AUTH_FAILED; do
  assert_has "audit row $action" "$action" "$OUT"
done
cmd operator ok "verify" verify-audit
assert_has "chain verifies" "OK" "$OUT"

step "4:45  Edit one row behind the vault's back: verification names it."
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

step "five-minute story: all checks passed"
