# Installing rgt-vault (Go)

Here are several ways to get the `rgt-vault` CLI.

## From a release tarball (Linux/macOS)

> **Release downloads:** see the v0.4.0 release notes for the current download links. Until that
> release is published, build from source (below).

Download a release tarball and its checksums. The URLs are pinned to a tag (`VERSION`): `releases/latest`
skips pre-releases, so it would not find v0.4.0, which is a pre-release. Use the tag of the release you want:

```bash
# The release tag to install (see the Releases page)
VERSION=v0.4.0

# Determine your OS and architecture
OS=$(uname -s)   # returns "Linux" or "Darwin" — matches artifact naming exactly
case $(uname -m) in
  x86_64)  ARCH=x86_64 ;;
  aarch64) ARCH=arm64 ;;
  arm64)   ARCH=arm64 ;;
esac

# Download tarball and checksums
curl -L -o rgt-vault.tar.gz "https://github.com/WilliamHudspeth/rgt-vault/releases/download/${VERSION}/rgt-vault-go_${OS}_${ARCH}.tar.gz"
curl -L -o checksums.txt "https://github.com/WilliamHudspeth/rgt-vault/releases/download/${VERSION}/checksums.txt"

# Verify the SHA-256 hash (on macOS use `shasum -a 256`)
sha256sum --check <(grep "rgt-vault-go_${OS}_${ARCH}.tar.gz" checksums.txt)

# Extract the binary
tar -xzf rgt-vault.tar.gz

# Move it to your PATH
sudo mv rgt-vault /usr/local/bin/

# Test
rgt-vault --version
```

Release artifact names follow the pattern `rgt-vault-go_<OS>_<Arch>.tar.gz`, e.g.:

- `rgt-vault-go_Linux_x86_64.tar.gz`
- `rgt-vault-go_Darwin_arm64.tar.gz`
- `rgt-vault-go_Windows_x86_64.zip`

The checksum file is always named `checksums.txt`.

## From source

Requires Go 1.26+.

```bash
git clone https://github.com/WilliamHudspeth/rgt-vault.git
cd rgt-vault/go
go build -o rgt-vault ./cmd/rgt-vault
sudo mv rgt-vault /usr/local/bin/
rgt-vault --version
```

## First run

The step-by-step first run (create the vault, mint an agent token, store a secret, use it, approvals,
audit, backup, honeytokens, MCP) is the [Go quickstart](quickstart.md). Its commands run in CI on
every pull request, so they match the binary you just built.

In short: `rgt-vault init` creates the vault, the per-agent token store and an operator token
(`~/.config/rgt-vault/operator.token`, mode 0600, scopes `agent`, `operator`, `audit`); give each
agent its own token with `rgt-vault token mint --agent NAME --out FILE`. Commands an operator runs
(`requests`, `audit`, `verify-audit`) read the operator token automatically. Agent commands
(`set`, `list`, `use`, `actions`, `get`, ...) do **not**: pass a token with `RGT_VAULT_TOKEN_FILE`,
`RGT_VAULT_TOKEN` or `--token`, or add `--as-operator` to use the operator token. `get` also needs a
token with the `lease` scope (`token mint --scope agent,lease`), or `get --offline` as the operator.

> **Remote hosts:** when connecting to a remote rgt-vault server, pass `--token <token>` or set
> `RGT_VAULT_TOKEN` / `RGT_VAULT_TOKEN_FILE` in your environment, and use an `https://` `--host`
> (plain `http://` is accepted only for loopback).

## Verifying the download

Each release ships with a Software Bill of Materials (SBOM) file (`rgt-vault-go_*.sbom.json`). If you have [syft](https://github.com/anchore/syft) installed you can inspect it:

```bash
syft rgt-vault-go_*.sbom.json
```
