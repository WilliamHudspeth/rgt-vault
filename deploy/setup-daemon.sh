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
# The plain master key (file variant) exists only as a 0600 file in a 0700 directory on tmpfs
# (/run/rgt-vault-setup.XXXXXX), never on the persistent disk. An EXIT trap shreds and removes it
# on every path, success or failure, once `systemd-creds encrypt` has produced a credential that
# decrypts to the same bytes. If anything fails BEFORE that point the script also rolls back what
# it created (user, binary, policy, the vault and token files, credential, unit: each file or
# directory this run made, nothing that was there before), so a re-run finds what it found the
# first time; a failure AFTER it (the service does not start, say) leaves the provisioned vault in
# place and says so. INT, TERM and HUP take the same path. SIGKILL or a power loss cannot: the key
# directory then stays in /run (tmpfs, 0700, rgtvault) until the reboot or until you shred it, and
# a half-made install stays on disk. tmpfs can also be swapped out if the host has swap without
# encrypted swap; on such a host use --variant tpm.
# --keep-plain-key keeps the tmpfs copy after a successful seal so that you can copy it offline
# (the path is printed; it is lost at reboot, and YOU must shred it). Without the key, or the
# machine's TPM / host key, the vault cannot be opened.
# `systemd-creds encrypt --with-key=host` may create /var/lib/systemd/credential.secret (the host
# key). It is shared with every other host-key credential on the machine, so this script never
# removes it; deploy/verify-linux-service.sh says so when it appears.
#
# Kill switch (RGT-540): the script does not enable it. To add it, create a persistent root-owned
# directory (`install -d -o root -g root -m 0755 /etc/rgt-vault/freeze`), append
# `--freeze-file /etc/rgt-vault/freeze/frozen` to ExecStart in the installed unit, and
# `systemctl daemon-reload && systemctl restart <unit>`. `touch` that file to freeze every vault
# operation, `rm` it to unfreeze. Never use a RuntimeDirectory= (/run): systemd deletes it on
# every restart. See docs/concepts/security-model.md#kill-switch-freeze.
#
set -euo pipefail

VAULT_USER=rgtvault
STATE_DIR=/var/lib/rgt-vault
APP_BIN=/opt/rgt-vault/bin/rgt-vault
POLICY_DST=/etc/rgt-vault/policy.yaml
CRED_DIR=/etc/credstore.encrypted
CRED=$CRED_DIR/rgt-vault-master
UNIT_DST=/etc/systemd/system/rgt-vault-go.service
HOST_SECRET=/var/lib/systemd/credential.secret
PORT=8765
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

binary="" policy="" variant=file keyprot=auto start=1 keep_plain=0
usage() { awk 'NR > 2 { if ($0 ~ /^#/) { sub(/^# ?/, ""); print } else exit }' "${BASH_SOURCE[0]}"; }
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

# ---- 1. Validate EVERYTHING before creating anything -------------------------------------
[[ $EUID -eq 0 ]] || die "run as root (sudo)"
[[ -x "$binary" && -f "$binary" ]] || die "--binary must be an executable file"
[[ -f "$policy" ]] || die "--policy FILE is required (without a policy every request is denied)"
case "$variant" in file|tpm) ;; *) die "--variant must be file or tpm" ;; esac
case "$keyprot" in auto|tpm2|host|host+tpm2) ;; *) die "--key-protection must be auto, tpm2, host or host+tpm2" ;; esac
if ! [[ $PORT =~ ^[1-9][0-9]{0,4}$ ]] || ((PORT > 65535)); then die "--port must be a number from 1 to 65535"; fi
for c in systemctl curl runuser ss useradd; do command -v "$c" >/dev/null || die "missing command: $c"; done
sver=$(systemctl --version | awk 'NR==1 {print $2}')
((sver >= 250)) || die "systemd $sver is too old (the credential and sandbox directives need >= 250)"

unit_src="$HERE/rgt-vault-go-file.service"
[[ $variant == tpm ]] && unit_src="$HERE/rgt-vault-go.service"
[[ -f "$unit_src" ]] || die "missing $unit_src"

if [[ $variant == file ]]; then
    command -v systemd-creds >/dev/null || die "missing command: systemd-creds"
    has_tpm2=$(systemd-creds has-tpm2 2>/dev/null | head -1 || true)
    case "$keyprot" in
        auto) if [[ $has_tpm2 == yes ]]; then keyprot=tpm2; else keyprot=host; fi
              echo "--key-protection auto chose: $keyprot (systemd-creds has-tpm2: ${has_tpm2:-unknown})" ;;
        tpm2|host+tpm2)
            [[ $has_tpm2 == yes ]] || die "--key-protection $keyprot needs a TPM2 that systemd-creds can use, but 'systemd-creds has-tpm2' says '${has_tpm2:-unknown}'. Use --key-protection host (weaker) or --variant tpm, or fix the TPM." ;;
    esac
    run_mnt=$(stat -f -c %T /run 2>/dev/null || true)
    [[ $run_mnt == tmpfs ]] || die "/run is not tmpfs ($run_mnt): the plain key would reach persistent storage"
else
    command -v tpm2_createprimary >/dev/null || die "--variant tpm needs tpm2-tools"
    [[ -c /dev/tpmrm0 ]] || die "--variant tpm needs /dev/tpmrm0"
fi

# An account named rgtvault that we did not create must already be what we would create.
if id "$VAULT_USER" &>/dev/null; then
    entry=$(getent passwd "$VAULT_USER")
    shell=$(cut -d: -f7 <<<"$entry"); home=$(cut -d: -f6 <<<"$entry")
    case "$shell" in /usr/sbin/nologin|/sbin/nologin|/bin/false|/usr/bin/false) ;;
        *) die "the account $VAULT_USER exists with the login shell $shell: refusing to reuse it (it must have no login shell)" ;; esac
    [[ $home == "$STATE_DIR" ]] || die "the account $VAULT_USER exists with home $home, not $STATE_DIR: refusing to reuse it"
    if [[ $variant == tpm ]] && ! id -nG "$VAULT_USER" | tr ' ' '\n' | grep -qx tss; then
        die "the existing account $VAULT_USER is not in the tss group: usermod -aG tss $VAULT_USER"
    fi
fi

# Refuse to overwrite anything that already exists.
if [[ -e "$STATE_DIR/key.txt" ]]; then
    die "$STATE_DIR/key.txt exists: it is the PLAINTEXT master key of an earlier failed run of an older version of this script. If that vault matters, copy it offline, then 'shred -u $STATE_DIR/key.txt $STATE_DIR/key.txt.vault-id'; the vault in $STATE_DIR can then be removed."
fi
for p in "$CRED" "$UNIT_DST" "$APP_BIN" "$POLICY_DST" "$STATE_DIR/vault.db"; do
    [[ ! -e "$p" ]] || die "$p already exists: remove it (and the old install) first; this script never overwrites a vault, key or unit"
done
if [[ -d $STATE_DIR ]] && [[ -n "$(ls -A "$STATE_DIR")" ]]; then die "$STATE_DIR exists and is not empty: refusing to install into it"; fi
if ss -ltn "sport = :$PORT" 2>/dev/null | grep -q LISTEN; then die "port $PORT is already in use"; fi

as_vault() { runuser -u "$VAULT_USER" -- "$@"; }

# ---- 2. Track what we create, and undo it on failure ---------------------------------------
keydir="" provisioned=0 sealed_ok=0
c_user=0 c_etc=0 c_bindir=0 c_binsub=0 c_bin=0 c_policy=0 c_state=0 c_statefiles=0 c_credstore=0 c_cred=0 c_unit=0
rollback() {
    echo "setup-daemon: rolling back what this run created" >&2
    if ((c_unit)); then systemctl disable --now rgt-vault-go.service 2>/dev/null; rm -f "$UNIT_DST"; systemctl daemon-reload; fi
    if ((c_cred)); then rm -f "$CRED"; fi
    if ((c_credstore)); then rmdir "$CRED_DIR" 2>/dev/null; fi
    if ((c_state)); then rm -rf "$STATE_DIR"; elif ((c_statefiles)); then find "$STATE_DIR" -mindepth 1 -delete 2>/dev/null; fi
    if ((c_policy)); then rm -f "$POLICY_DST"; fi
    if ((c_etc)); then rm -rf /etc/rgt-vault; fi
    if ((c_bin)); then rm -f "$APP_BIN"; fi
    if ((c_binsub)); then rmdir "$(dirname "$APP_BIN")" 2>/dev/null; fi
    if ((c_bindir)); then rm -rf /opt/rgt-vault; fi
    if ((c_user)); then userdel "$VAULT_USER" 2>/dev/null; getent group "$VAULT_USER" >/dev/null && groupdel "$VAULT_USER" 2>/dev/null; fi
    return 0
}
cleanup() {
    local rc=$?
    set +e
    if [[ -n $keydir && -d $keydir ]]; then
        if ((keep_plain && sealed_ok && rc == 0)); then
            echo "setup-daemon: --keep-plain-key: the plaintext master key is in $keydir (tmpfs, gone at reboot)." \
                "Copy it offline NOW, then: shred -u $keydir/* && rmdir $keydir"
        else
            find "$keydir" -type f -exec shred -u {} + 2>/dev/null
            rm -rf "$keydir"
        fi
    fi
    if ((rc != 0)); then
        if ((provisioned)); then
            echo "setup-daemon: FAILED after the vault and its sealed key were provisioned. They are left in place." \
                "Look at: journalctl -u rgt-vault-go -n 50; fix; then 'systemctl restart rgt-vault-go'." >&2
        else
            rollback
        fi
    fi
    exit $rc
}
trap cleanup EXIT
# A signal must end in a non-zero status, or cleanup would see $?=0 and skip the rollback.
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

# ---- 3. Install ------------------------------------------------------------------------------
echo "==> Service account '$VAULT_USER' (no login shell)"
if ! id "$VAULT_USER" &>/dev/null; then
    useradd --system --home-dir "$STATE_DIR" --shell /usr/sbin/nologin "$VAULT_USER"
    c_user=1
    if [[ $variant == tpm ]]; then usermod -aG tss "$VAULT_USER"; fi
fi

echo "==> Installing the binary and the policy (root-owned, not writable by $VAULT_USER)"
[[ -d /opt/rgt-vault ]] || c_bindir=1
[[ -d "$(dirname "$APP_BIN")" ]] || c_binsub=1
install -d -o root -g root -m 0755 "$(dirname "$APP_BIN")"
c_bin=1
install -o root -g root -m 0755 "$binary" "$APP_BIN"
[[ -d /etc/rgt-vault ]] || c_etc=1
install -d -o root -g "$VAULT_USER" -m 0750 /etc/rgt-vault
c_policy=1
install -o root -g "$VAULT_USER" -m 0640 "$policy" "$POLICY_DST"

echo "==> State dir $STATE_DIR (0700, owned by $VAULT_USER)"
[[ -d $STATE_DIR ]] || c_state=1
install -d -o "$VAULT_USER" -g "$VAULT_USER" -m 0700 "$STATE_DIR"
c_statefiles=1

init_args=(--db "$STATE_DIR/vault.db" --token-store "$STATE_DIR/tokens.json"
           --operator-token-file "$STATE_DIR/operator.token")
host_secret_before=0; [[ -e $HOST_SECRET ]] && host_secret_before=1

if [[ $variant == file ]]; then
    [[ $keyprot == host ]] && echo "    NOTE: the host key protects the credential file only against being copied without" \
        "$HOST_SECRET (same disk). Use tpm2 where you can."
    echo "==> Creating the vault with a fresh master key (as $VAULT_USER; the plain key lives on tmpfs only)"
    keydir=$(mktemp -d /run/rgt-vault-setup.XXXXXX)
    chown "$VAULT_USER":"$VAULT_USER" "$keydir"; chmod 0700 "$keydir"
    key="$keydir/key.txt"
    as_vault "$APP_BIN" provider seal file --generate --out "$key"
    as_vault "$APP_BIN" --provider file --master-key-file "$key" init "${init_args[@]}"
    echo "==> Sealing the key with systemd-creds (--with-key=$keyprot) into $CRED"
    if [[ ! -d $CRED_DIR ]]; then install -d -o root -g root -m 0700 "$CRED_DIR"; c_credstore=1; fi
    c_cred=1
    systemd-creds encrypt "--with-key=$keyprot" --name=rgt-vault-master "$key" "$CRED"
    chmod 0600 "$CRED"
    # Prove the credential decrypts to the same key before the plain copy goes.
    cmp -s <(systemd-creds decrypt --name=rgt-vault-master "$CRED" -) "$key" \
        || die "the sealed credential does not decrypt to the key: nothing was kept; run again after fixing systemd-creds"
    sealed_ok=1; provisioned=1
    if ((! host_secret_before)) && [[ -e $HOST_SECRET ]]; then
        echo "    NOTE: systemd created $HOST_SECRET (the host key). It is shared by every host-key credential on this machine, so it is not removed by this script or by a rollback."
    fi
else
    echo "==> Sealing a fresh master key in the TPM and creating the vault (as $VAULT_USER)"
    as_vault "$APP_BIN" provider seal tpm --generate --out-dir "$STATE_DIR/sealed"
    as_vault env VAULT_TPM_PRIV="$STATE_DIR/sealed/master_secret.priv" VAULT_TPM_PUB="$STATE_DIR/sealed/master_secret.pub" \
        "$APP_BIN" init --provider platform "${init_args[@]}"
    provisioned=1
fi

echo "==> First agent token ($STATE_DIR/agent.token)"
as_vault "$APP_BIN" token --store "$STATE_DIR/tokens.json" mint --agent agent1 --out "$STATE_DIR/agent.token"

echo "==> Installing the unit (rgt-vault-go.service from $(basename "$unit_src"))"
install -o root -g root -m 0644 "$unit_src" "$UNIT_DST"
c_unit=1
if [[ $PORT != 8765 ]]; then sed -i "s/--port 8765/--port $PORT/" "$UNIT_DST"; fi
systemctl daemon-reload
if ((start)); then
    systemctl enable --now rgt-vault-go.service
    ok=""
    for _ in $(seq 1 60); do
        if curl -fsS "http://127.0.0.1:$PORT/healthz" >/dev/null 2>&1; then ok=1; break; fi
        sleep 1
    done
    if [[ -z "$ok" ]]; then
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
