#!/usr/bin/env bash
# Negative tests for lint_systemd_units.sh: each mutation of the real unit must
# be rejected, and for the expected reason (a crash does not count).
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
unit="$here/../deploy/rgt-vault.service"
lint="$here/lint_systemd_units.sh"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
export SKIP_SYSTEMD_ANALYZE=1
bad=0

# expect_fail NAME EXPECTED_STDERR_SUBSTRING SED_EXPR
expect_fail() {
    local err
    sed -E "$3" "$unit" > "$tmp/t.service"
    if err="$("$lint" "$tmp/t.service" 2>&1 >/dev/null)"; then
        echo "FAIL: mutation '$1' was accepted" >&2
        bad=$((bad + 1))
    elif [[ "$err" != *"$2"* ]]; then
        echo "FAIL: mutation '$1' rejected for the wrong reason: $err" >&2
        bad=$((bad + 1))
    else
        echo "ok: '$1' rejected"
    fi
}

"$lint" "$unit" >/dev/null || { echo "FAIL: pristine unit rejected" >&2; bad=$((bad + 1)); }
expect_fail "NoNewPrivileges off" "NoNewPrivileges" 's/^NoNewPrivileges=.*/NoNewPrivileges=false/'
expect_fail "NoNewPrivileges padded and overridden" "NoNewPrivileges" 's/^NoNewPrivileges=.*/NoNewPrivileges=true\n  NoNewPrivileges = false/'
expect_fail "ProtectSystem off" "ProtectSystem" 's/^ProtectSystem=.*/ProtectSystem=no/'
expect_fail "runs as root" "User must" 's/^User=.*/User=root/'
expect_fail "missing Group" "Group must" '/^Group=/d'
expect_fail "wildcard bind" "wildcard" 's/--host 127\.0\.0\.1/--host 127.0.0.1 --host 0.0.0.0/'
expect_fail "IPv6 wildcard bind" "wildcard" 's/--host 127\.0\.0\.1/--host ::/'
expect_fail "no ReadWritePaths" "ReadWritePaths" '/^ReadWritePaths=/d'
expect_fail "packet sockets" "AF_PACKET" 's/^RestrictAddressFamilies=.*/RestrictAddressFamilies=AF_INET AF_PACKET/'
expect_fail "packet sockets via extra line" "AF_PACKET" 's/^(RestrictAddressFamilies=.*)/RestrictAddressFamilies=AF_PACKET\n\1/'
expect_fail "deny-list address families" "allow-list" 's/^RestrictAddressFamilies=.*/RestrictAddressFamilies=~AF_UNIX/'
expect_fail "ExecStart privilege prefix" "privilege prefix" 's#^ExecStart=#ExecStart=+#'
expect_fail "no WantedBy" "WantedBy" '/^WantedBy=/d'
expect_fail "no Install section" "[Install]" '/^\[Install\]/d'

# The Go unit must run in production mode (RGT-427).
gounit="$here/../deploy/rgt-vault-go.service"
"$lint" "$gounit" >/dev/null || { echo "FAIL: pristine Go unit rejected" >&2; bad=$((bad + 1)); }
for expr in '/^Environment=APP_ENV=production/d' 's/^Environment=APP_ENV=production/Environment=APP_ENV=development/' 's/^Environment=APP_ENV=production/Environment=APP_ENV=production\nEnvironment=/'; do
    sed -E "$expr" "$gounit" > "$tmp/g.service"
    if err="$("$lint" "$tmp/g.service" 2>&1 >/dev/null)"; then
        echo "FAIL: Go unit mutation '$expr' was accepted" >&2
        bad=$((bad + 1))
    elif [[ "$err" != *"APP_ENV=production"* ]]; then
        echo "FAIL: Go unit mutation '$expr' rejected for the wrong reason: $err" >&2
        bad=$((bad + 1))
    else
        echo "ok: Go unit mutation rejected"
    fi
done

# The Go units' private state and capability set (RGT-513): UMask=0077,
# StateDirectoryMode=0700 and an empty CapabilityBoundingSet= are enforced.
for gu in rgt-vault-go.service rgt-vault-go-file.service; do
    for spec in \
        'UMask|/^UMask=/d' 'UMask|s/^UMask=.*/UMask=0022/' 'UMask|s/^UMask=.*/UMask=0027/' \
        'StateDirectoryMode|/^StateDirectoryMode=/d' 'StateDirectoryMode|s/^StateDirectoryMode=.*/StateDirectoryMode=0750/' \
        'CapabilityBoundingSet|/^CapabilityBoundingSet=/d' 'CapabilityBoundingSet|s/^CapabilityBoundingSet=.*/CapabilityBoundingSet=CAP_NET_BIND_SERVICE/' \
        'CapabilityBoundingSet|s/^CapabilityBoundingSet=.*/CapabilityBoundingSet=CAP_NET_BIND_SERVICE\nCapabilityBoundingSet=/'; do
        key="${spec%%|*}"; expr="${spec#*|}"
        sed -E "$expr" "$here/../deploy/$gu" > "$tmp/s.service"
        # The last mutation (a capability set that is reset again) is valid.
        if [[ "$expr" == *'\nCapabilityBoundingSet=/' ]]; then
            if ! "$lint" "$tmp/s.service" >/dev/null 2>&1; then
                echo "FAIL: $gu: an emptied-again CapabilityBoundingSet was rejected" >&2
                bad=$((bad + 1))
            fi
            continue
        fi
        if err="$("$lint" "$tmp/s.service" 2>&1 >/dev/null)"; then
            echo "FAIL: $gu mutation '$expr' was accepted" >&2
            bad=$((bad + 1))
        elif [[ "$err" != *"$key"* ]]; then
            echo "FAIL: $gu mutation '$expr' rejected for the wrong reason: $err" >&2
            bad=$((bad + 1))
        else
            echo "ok: $gu $key mutation rejected"
        fi
    done
done

# The `serve` gate must not be dodged by how ExecStart is spelled: root flags
# before `serve`, a quoted program name or an absolute path still make it a
# serve unit, so the checks above and APP_ENV=production still apply.
for gu in rgt-vault-go.service rgt-vault-go-file.service; do
    for variant in 'rgt-vault --provider file serve' '"rgt-vault" serve' '"/opt/rgt-vault/bin/rgt-vault" serve' "'rgt-vault' --log-level debug serve"; do
        for drop in '/^UMask=/d' '/^Environment=APP_ENV=production/d'; do
            sed -E "s#^ExecStart=/opt/rgt-vault/bin/rgt-vault serve#ExecStart=$variant#; $drop" "$here/../deploy/$gu" > "$tmp/v.service"
            want=UMask
            [[ "$drop" == *APP_ENV* ]] && want=APP_ENV=production
            if grep -q "^ExecStart=$variant" "$tmp/v.service" && err="$("$lint" "$tmp/v.service" 2>&1 >/dev/null)"; then
                echo "FAIL: $gu with ExecStart '$variant' and '$drop' was accepted" >&2
                bad=$((bad + 1))
            elif [[ "$err" != *"$want"* ]]; then
                echo "FAIL: $gu with ExecStart '$variant' and '$drop' rejected for the wrong reason: $err" >&2
                bad=$((bad + 1))
            else
                echo "ok: $gu '$variant' ($want) rejected"
            fi
        done
    done
done

# A log directory must be 0750 or stricter (RGT-512), in both Go units.
for gu in rgt-vault-go.service rgt-vault-go-file.service; do
    for expr in 's/^LogsDirectoryMode=.*/LogsDirectoryMode=0755/' 's/^LogsDirectoryMode=.*/LogsDirectoryMode=0770/' '/^LogsDirectoryMode=/d'; do
        sed -E "$expr" "$here/../deploy/$gu" > "$tmp/l.service"
        if err="$("$lint" "$tmp/l.service" 2>&1 >/dev/null)"; then
            echo "FAIL: $gu mutation '$expr' was accepted" >&2
            bad=$((bad + 1))
        elif [[ "$err" != *"LogsDirectoryMode"* ]]; then
            echo "FAIL: $gu mutation '$expr' rejected for the wrong reason: $err" >&2
            bad=$((bad + 1))
        else
            echo "ok: $gu LogsDirectoryMode mutation rejected"
        fi
    done
done
# Memory hygiene (RGT-514): both Go units must say LimitCORE=1 and MemorySwapMax=0.
for gu in rgt-vault-go.service rgt-vault-go-file.service; do
    for spec in \
        'LimitCORE|/^LimitCORE=/d' 'LimitCORE|s/^LimitCORE=.*/LimitCORE=infinity/' 'LimitCORE|s/^LimitCORE=.*/LimitCORE=0/' 'LimitCORE|s/^LimitCORE=.*/LimitCORE=1\nLimitCORE=infinity/' \
        'MemorySwapMax|/^MemorySwapMax=/d' 'MemorySwapMax|s/^MemorySwapMax=.*/MemorySwapMax=infinity/' 'MemorySwapMax|s/^MemorySwapMax=.*/MemorySwapMax=64M/'; do
        key="${spec%%|*}"; expr="${spec#*|}"
        sed -E "$expr" "$here/../deploy/$gu" > "$tmp/m.service"
        if err="$("$lint" "$tmp/m.service" 2>&1 >/dev/null)"; then
            echo "FAIL: $gu mutation '$expr' was accepted" >&2
            bad=$((bad + 1))
        elif [[ "$err" != *"$key"* ]]; then
            echo "FAIL: $gu mutation '$expr' rejected for the wrong reason: $err" >&2
            bad=$((bad + 1))
        else
            echo "ok: $gu $key mutation rejected"
        fi
    done
done
[ "$bad" -eq 0 ] && echo "all lint tests passed"
exit "$bad"
