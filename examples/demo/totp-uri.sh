#!/usr/bin/env bash
# Print the otpauth:// provisioning URI of the demo's TOTP secret (and a QR code when
# `qrencode` is installed), for the authenticator app. Terminal only: the secret must
# not end up in a log. stage.sh calls this once; run it again if you missed it.
set -euo pipefail
# shellcheck source=lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
DEMO=${DEMO:-$HOME/rgt-demo}
[ -t 1 ] || die "not a terminal: the TOTP secret is only shown on one (read \$DEMO/totp.secret yourself if you must)"
[ -s "$DEMO/totp.secret" ] || die "no $DEMO/totp.secret: stage first"
uri="otpauth://totp/rgt-vault:rgt-demo?secret=$(tr -d '\n' < "$DEMO/totp.secret")&issuer=rgt-vault&algorithm=SHA1&digits=6&period=30"
say ""
say "   Add this to your authenticator app (6 digits, 30 s):"
say "   $uri"
if command -v qrencode >/dev/null; then qrencode -t ansiutf8 "$uri" | sed 's/^/   /'; else note "(install qrencode for a QR code here)"; fi
