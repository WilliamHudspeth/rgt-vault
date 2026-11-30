#!/usr/bin/env bash
#
# setup-daemon.sh — install the Go rgt-vault as a locked-down systemd daemon.
#
# The vault runs as its own service account (rgtvault) that agents cannot
# read. Agents get only the loopback HTTP API and a scoped AGENT token; the
# human holds a separate OPERATOR token. (The Python daemon this script used to
# install is end-of-life; deploy/rgt-vault.service is kept only for reference.)
#
# Usage (as root, Linux with systemd >= 250):
#   sudo bash deploy/setup-daemon.sh --binary /path/to/rgt-vault --policy /path/policy.yaml \
#        [--variant file|tpm] [--key-protection auto|tpm2|host|host+tpm2] [--no-start]
#
#   --binary         the rgt-vault executable to install (a release build, or `go build -o`).
#   --policy         ABAC policy YAML, installed to /etc/rgt-vault/policy.yaml. Without a
#                    policy every request is denied, so one is required. See docs/guides/policies.md.
#   --variant file   (default) --provider file; the master key is a systemd ENCRYPTED CREDENTIAL
#                    (deploy/rgt-vault-go-file.service). Needs no TPM tooling.
#   --variant tpm    --provider platform; the key is sealed in the TPM by tpm2-tools
#                    (deploy/rgt-vault-go.service). Needs tpm2-tools and /dev/tpmrm0.
#   --key-protection how `systemd-creds encrypt` seals the key (variant file only):
#                    auto (default: tpm2 if `systemd-creds has-tpm2` says yes, else host),
#                    tpm2, host (a key in /var/lib/systemd/credential.secret: protects the
#                    credential file against being copied alone, nothing more) or host+tpm2.
#   --port N         listen on 127.0.0.1:N instead of 8765 (edits the installed copy of the unit).
#   --no-start       install everything but do not start the service.
#   --keep-plain-key do not shred the plain key file (copy it offline first, then shred it yourself).
#
# What it does, in order: create the rgtvault user; install the binary under /opt/rgt-vault/bin
# and the policy under /etc/rgt-vault; create the state dir (0700); create the vault, the
# operator token, a first agent token and the sealed master key as rgtvault; install the unit;
# start it and wait for /healthz. It refuses to touch an existing vault, key or unit:
# remove them yourself first (or run deploy/verify-linux-service.sh, which tears down after itself).
#
# The plain master key exists only as a 0600 file in the 0700 state dir between `provider seal
# file` and `systemd-creds encrypt`; the script shreds it right after checking that the sealed
# credential decrypts to the same bytes. Pass --keep-plain-key to keep it so that you can copy
# it offline first (then YOU must shred it): without the key, or the machine's TPM / host key,
# the vault cannot be opened.
#
set -euo pipefail

VAULT_USER=rgtvault
STATE_DIR=/var/lib/rgt-vault
APP_BIN=/opt/rgt-vault/bin/rgt-vault
POLICY_DST=/etc/rgt-vault/policy.yaml
CRED_DIR=/etc/credstore.encrypted
CRED=$CRED_DIR/rgt-vault-master
UNIT_DST=/etc/systemd/system/rgt-vault-go.service
PORT=8765
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

binary="" policy="" variant=file keyprot=auto start=1 keep_plain=0
usage() { sed -n '3,40p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; }
die() { echo "setup-daemon: $*" >&2; exit 1; }
while (($#)); do
    case "$1" in
        --binary) binary=${2:?}; shift 2 ;;
        --policy) policy=${2:?}; shift 2 ;;
        --variant) variant=${2:?}; shift 2 ;;
        --key-protection) keyprot=${2:?}; shift 2 ;;
        --port) PORT=${2:?}; shift 2 ;;
        --no-start) start=0; shift ;;
        --keep-plain-key) keep_plain=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) die "unknown option $1 (see --help)" ;;
    esac
done

[[ $EUID -eq 0 ]] || die "run as root (sudo)"
[[ -x "$binary" && -f "$binary" ]] || die "--binary must be an executable file"
[[ -f "$policy" ]] || die "--policy FILE is required (without a policy every request is denied)"
case "$variant" in file|tpm) ;; *) die "--variant must be file or tpm" ;; esac
case "$keyprot" in auto|tpm2|host|host+tpm2) ;; *) die "--key-protection must be auto, tpm2, host or host+tpm2" ;; esac
command -v systemctl >/dev/null || die "systemd is required"
command -v curl >/dev/null || die "curl is required"
sver=$(systemctl --version | awk 'NR==1 {print $2}')
((sver >= 250)) || die "systemd $sver is too old (the credential and sandbox directives need >= 250)"

unit_src="$HERE/rgt-vault-go-file.service"
[[ $variant == tpm ]] && unit_src="$HERE/rgt-vault-go.service"
[[ -f "$unit_src" ]] || die "missing $unit_src"

# Refuse to overwrite anything that already exists.
for p in "$STATE_DIR/vault.db" "$CRED" "$UNIT_DST" "$APP_BIN" "$POLICY_DST"; do
    [[ ! -e "$p" ]] || die "$p already exists: remove it (and the old install) first; this script never overwrites a vault, key or unit"
done
if ss -ltn "sport = :$PORT" 2>/dev/null | grep -q LISTEN; then die "port $PORT is already in use"; fi

as_vault() { runuser -u "$VAULT_USER" -- "$@"; }

echo "==> Service account '$VAULT_USER' (no login shell)"
if ! id "$VAULT_USER" &>/dev/null; then
    useradd --system --home-dir "$STATE_DIR" --shell /usr/sbin/nologin "$VAULT_USER"
fi
if [[ $variant == tpm ]]; then usermod -aG tss "$VAULT_USER" 2>/dev/null || true; fi

echo "==> Installing the binary and the policy (root-owned, not writable by $VAULT_USER)"
install -d -o root -g root -m 0755 "$(dirname "$APP_BIN")"
install -o root -g root -m 0755 "$binary" "$APP_BIN"
install -d -o root -g "$VAULT_USER" -m 0750 /etc/rgt-vault
install -o root -g "$VAULT_USER" -m 0640 "$policy" "$POLICY_DST"

echo "==> State dir $STATE_DIR (0700, owned by $VAULT_USER)"
install -d -o "$VAULT_USER" -g "$VAULT_USER" -m 0700 "$STATE_DIR"

init_args=(--db "$STATE_DIR/vault.db" --token-store "$STATE_DIR/tokens.json"
           --operator-token-file "$STATE_DIR/operator.token")

if [[ $variant == file ]]; then
    if [[ $keyprot == auto ]]; then
        if [[ "$(systemd-creds has-tpm2 2>/dev/null || true)" == yes ]]; then keyprot=tpm2; else keyprot=host; fi
        echo "==> --key-protection auto chose: $keyprot"
    fi
    [[ $keyprot == host ]] && echo "    NOTE: the host key protects the credential file only against being copied without" \
        "/var/lib/systemd/credential.secret (same disk). Use tpm2 where you can."
    echo "==> Creating the vault with a fresh master key (as $VAULT_USER)"
    key="$STATE_DIR/key.txt"
    as_vault "$APP_BIN" provider seal file --generate --out "$key"
    as_vault "$APP_BIN" --provider file --master-key-file "$key" init "${init_args[@]}"
    echo "==> Sealing the key with systemd-creds (--with-key=$keyprot) into $CRED"
    install -d -o root -g root -m 0700 "$CRED_DIR"
    systemd-creds encrypt "--with-key=$keyprot" --name=rgt-vault-master "$key" "$CRED"
    chmod 0600 "$CRED"
    # Prove the credential decrypts to the same key before the plain copy goes.
    if ! cmp -s <(systemd-creds decrypt --name=rgt-vault-master "$CRED" -) "$key"; then
        die "the sealed credential does not decrypt to the key: not shredding $key"
    fi
    if ((keep_plain)); then
        echo "    --keep-plain-key: $key is still there. Copy it offline, then: shred -u $key $key.vault-id"
    else
        shred -u "$key"
        rm -f "$key.vault-id"
    fi
else
    command -v tpm2_createprimary >/dev/null || die "--variant tpm needs tpm2-tools"
    echo "==> Sealing a fresh master key in the TPM and creating the vault (as $VAULT_USER)"
    as_vault "$APP_BIN" provider seal tpm --generate --out-dir "$STATE_DIR/sealed"
    as_vault env VAULT_TPM_PRIV="$STATE_DIR/sealed/master_secret.priv" VAULT_TPM_PUB="$STATE_DIR/sealed/master_secret.pub" \
        "$APP_BIN" init --provider platform "${init_args[@]}"
fi

echo "==> First agent token ($STATE_DIR/agent.token)"
as_vault "$APP_BIN" token --store "$STATE_DIR/tokens.json" mint --agent agent1 --out "$STATE_DIR/agent.token"

echo "==> Installing the unit (rgt-vault-go.service from $(basename "$unit_src"))"
install -o root -g root -m 0644 "$unit_src" "$UNIT_DST"
[[ $PORT =~ ^[0-9]+$ ]] || die "--port must be a number"
if [[ $PORT != 8765 ]]; then sed -i "s/--port 8765/--port $PORT/" "$UNIT_DST"; fi
systemctl daemon-reload
if ((start)); then
    systemctl enable --now rgt-vault-go.service
    for _ in $(seq 1 60); do
        if curl -fsS "http://127.0.0.1:$PORT/healthz" >/dev/null 2>&1; then ok=1; break; fi
        sleep 1
    done
    if [[ -z "${ok:-}" ]]; then
        journalctl -u rgt-vault-go -n 30 --no-pager >&2 || true
        die "the service did not answer on 127.0.0.1:$PORT within 60 s (journal above)"
    fi
    echo "    healthz: $(curl -fsS "http://127.0.0.1:$PORT/healthz")"
fi

cat <<EOF

Done. rgt-vault runs as '$VAULT_USER' on http://127.0.0.1:$PORT.

  Agent token (give to the agent):   $STATE_DIR/agent.token   (readable only by $VAULT_USER: copy it
                                     to the agent's account with the permissions you want, or mint
                                     more: sudo -u $VAULT_USER $APP_BIN token --store $STATE_DIR/tokens.json mint --agent NAME --out FILE)
  Operator token (keep for you):     $STATE_DIR/operator.token

Status: systemctl status rgt-vault-go    Logs: journalctl -u rgt-vault-go -f
Back up: $STATE_DIR/vault.db and keychain.json, AND (file variant) $CRED with the TPM/host key
that sealed it; a vault copy without the key cannot be opened.
EOF
