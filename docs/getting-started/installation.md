# Installing rgt-vault (Go)

The `rgt-vault` CLI is one static binary (CLI, server, MCP bridge and terminal UI). There are three
ways to get it: a release archive, `go install`, or building from source.

> **Security preview.** v0.4.0 is the first published Go release and it is marked **pre-release** on
> GitHub: rgt-vault is not yet recommended for production secret storage. What is and is not
> guaranteed is in the [README](../../README.md#what-is-and-is-not-guaranteed). Because it is a
> pre-release, GitHub has no "latest release" for this project, so every command below names the tag.
> The Python implementation is end-of-life and has no releases of its own any more; see the
> [migration guide](../guides/migration-python-to-go.md).
>
> **There is no v0.3.0 release.** The only earlier Go release was an unpublished draft built from an
> in-memory stub, which was deleted. Do not look for it.
>
> Until the v0.4.0 release is published, the commands that name `v0.4.0` fail with a 404 or an
> unknown-revision error; [build from source](#from-source) in the meantime.

CI runs the blocks on this page against every build: the `bash install-check`, `bash install-check-go`
and `powershell install-check` blocks are extracted and executed by
[`scripts/install-check.sh`](../../scripts/install-check.sh) (workflow
[`install-check.yml`](../../.github/workflows/install-check.yml)), on a release candidate build before
each release and again on the published release.

## Release archives

Each release has an archive for each of six targets, one `checksums.txt` (SHA-256), and a
software bill of materials (SBOM) for each archive:

| Platform | Archive |
|---|---|
| Linux x86-64 | `rgt-vault-go_Linux_x86_64.tar.gz` |
| Linux arm64 | `rgt-vault-go_Linux_arm64.tar.gz` |
| macOS Intel | `rgt-vault-go_Darwin_x86_64.tar.gz` |
| macOS Apple silicon | `rgt-vault-go_Darwin_arm64.tar.gz` |
| Windows x86-64 | `rgt-vault-go_Windows_x86_64.zip` |
| Windows arm64 | `rgt-vault-go_Windows_arm64.zip` |

Archive names carry no version: the version is in the download URL
(`https://github.com/WilliamHudspeth/rgt-vault/releases/download/v0.4.0/<archive>`). The release files
are not signed yet (see [What is not in this release](#what-is-not-in-this-release)); the checksum
check below proves the download is the file the release published, not who published it.

### Linux and macOS

```bash install-check
VERSION=0.4.0
BASE="https://github.com/WilliamHudspeth/rgt-vault/releases/download/v${VERSION}"
INSTALL_DIR="$HOME/.local/bin"

# Pick the archive for this machine (ARCHIVE stays empty on a platform with no release archive).
ARCHIVE=""
case "$(uname -s)-$(uname -m)" in
  Linux-x86_64 | Linux-amd64)    ARCHIVE="rgt-vault-go_Linux_x86_64.tar.gz" ;;
  Linux-aarch64 | Linux-arm64)   ARCHIVE="rgt-vault-go_Linux_arm64.tar.gz" ;;
  Darwin-x86_64)                 ARCHIVE="rgt-vault-go_Darwin_x86_64.tar.gz" ;;
  Darwin-arm64 | Darwin-aarch64) ARCHIVE="rgt-vault-go_Darwin_arm64.tar.gz" ;;
  *) echo "no release archive for $(uname -s) $(uname -m): use the Windows steps or build from source" >&2 ;;
esac
if command -v sha256sum >/dev/null 2>&1; then SUM="sha256sum"; else SUM="shasum -a 256"; fi

# Download the archive and the checksum file, verify the SHA-256, and install ONLY if it matches.
# (Nothing below runs after a failed download or a failed check, also when you paste this into a
# shell without `set -e`.)
if [ -n "$ARCHIVE" ] \
   && curl -fsSLO "${BASE}/${ARCHIVE}" \
   && curl -fsSLO "${BASE}/checksums.txt" \
   && grep " ${ARCHIVE}\$" checksums.txt | $SUM --check -; then
  tar -xzf "${ARCHIVE}" rgt-vault
  mkdir -p "${INSTALL_DIR}"
  install -m 0755 rgt-vault "${INSTALL_DIR}/rgt-vault"   # system-wide instead: sudo install -m 0755 rgt-vault /usr/local/bin/
  "${INSTALL_DIR}/rgt-vault" version
else
  echo "download or checksum check failed: nothing was installed" >&2
fi
```

Expected: a line `rgt-vault-go_Linux_x86_64.tar.gz: OK` (your archive's name) from the check (otherwise the block prints `nothing was installed` and stops), and from the last command one line
with the version, the commit and the build date:

```text
rgt-vault version 0.4.0 (commit 3f1c0a2d…, built 2026-12-13T00:00:00Z)
```

If `~/.local/bin` is not on your `PATH`, add it (`export PATH="$HOME/.local/bin:$PATH"` in your shell
profile). On macOS the downloaded binary is not notarized (see below); `curl` does not mark it as
quarantined, so it runs, but a copy fetched with a browser needs `xattr -d com.apple.quarantine rgt-vault`.

### Windows (PowerShell)

```powershell install-check
$ProgressPreference = "SilentlyContinue"   # the progress bar makes Invoke-WebRequest very slow in Windows PowerShell
$Version = "0.4.0"
$Base = "https://github.com/WilliamHudspeth/rgt-vault/releases/download/v$Version"
$InstallDir = "$env:LOCALAPPDATA\Programs\rgt-vault"

$Arch = if ($env:PROCESSOR_ARCHITECTURE -eq "ARM64") { "arm64" } else { "x86_64" }
$Archive = "rgt-vault-go_Windows_$Arch.zip"

# Download the archive and the checksum file.
Invoke-WebRequest "$Base/$Archive" -OutFile $Archive
Invoke-WebRequest "$Base/checksums.txt" -OutFile checksums.txt

# Verify the SHA-256 and install ONLY if it matches (nothing below runs after a failed download or
# check, also when you paste this line by line into a console).
$expected = ((Get-Content checksums.txt | Where-Object { $_ -match (" " + [regex]::Escape($Archive) + "$") }) -split "\s+")[0]
$actual = (Get-FileHash $Archive -Algorithm SHA256).Hash.ToLower()
if ($expected -and $actual -eq $expected) {
  Expand-Archive $Archive -DestinationPath rgt-vault-unpacked -Force
  New-Item -ItemType Directory -Force $InstallDir | Out-Null
  Copy-Item rgt-vault-unpacked\rgt-vault.exe "$InstallDir\rgt-vault.exe" -Force
  & "$InstallDir\rgt-vault.exe" version      # add $InstallDir to your PATH to run `rgt-vault` from anywhere
} else {
  Write-Error "download or checksum check failed for ${Archive}: nothing was installed"
}
```

Windows SmartScreen may warn about the unsigned executable. The Windows install steps above and the
Windows builds are tested in CI only (see the [platform table](../../README.md#what-is-and-is-not-guaranteed)).

### Verify the SBOM (optional)

Every archive has a software bill of materials next to it (for example
`rgt-vault-go_Linux_x86_64.tar.gz.sbom.json`), generated by [syft](https://github.com/anchore/syft)
from the archive in SPDX 2.3 JSON. It is listed in `checksums.txt` too, so verify it the same way. To read it:

```bash
curl -fsSLO "https://github.com/WilliamHudspeth/rgt-vault/releases/download/v0.4.0/rgt-vault-go_Linux_x86_64.tar.gz.sbom.json"
syft convert rgt-vault-go_Linux_x86_64.tar.gz.sbom.json -o table
```

## With `go install`

Needs Go 1.26.12 or newer (the version in [`go/go.mod`](../../go/go.mod); Go 1.21+ downloads the right
toolchain by itself). The module is `github.com/WilliamHudspeth/rgt-vault/go`, a subdirectory of the
repository, so the version you ask for is the tag `go/v0.4.0`. The maintainer pushes that tag after
reading the release draft and just before publishing the release, so `go install` works from the moment
the release is public.

**Always name the version.** GitHub's "pre-release" flag means nothing to Go: `@latest` resolves to the
newest `go/` tag, a release candidate (`v0.4.0-rc1`) included when there is no final version yet. A
`go/` tag is permanent: the Go module proxy keeps every version it has served, so a bad version can only
be withdrawn with a `retract` directive in a later one (see [releasing](../development/releasing.md#rollback-and-yanking-a-release)).

```bash install-check-go
go install github.com/WilliamHudspeth/rgt-vault/go/cmd/rgt-vault@v0.4.0
rgt-vault version
```

`go install` puts the binary in `$(go env GOBIN)`, or `$(go env GOPATH)/bin` (usually `~/go/bin`) if
`GOBIN` is not set; make sure that directory is on your `PATH`. It prints `rgt-vault version 0.4.0 (commit none, built unknown)`:
a module-proxy build carries the version but not the commit and date that the release archives
stamp in.

## From source

Needs Go 1.26.12 or newer and git.

```bash
git clone https://github.com/WilliamHudspeth/rgt-vault.git
cd rgt-vault/go
go build -o rgt-vault ./cmd/rgt-vault
./rgt-vault version
```

A build from a checkout reports the git revision, the commit time and, if the tree has
uncommitted changes, `dirty`. To build exactly a release: `git checkout v0.4.0` first.

## What is not in this release

Tracked in RGT-163, not done yet:

- **No signatures.** The release archives and `checksums.txt` are not signed (no cosign signature, no
  provenance or SBOM attestation). Verify the checksum, and if the source of the download matters to you
  compare `checksums.txt` with the copy printed in the release notes and in the release workflow run's summary.
- **No macOS notarization and no Windows code signing.**
- **No Homebrew formula, winget package, apt repository or container image.** `brew install rgt-vault`
  does not work.

## Next steps

Initialise a vault and use your first secret: the [quickstart](quickstart.md). It is run in CI on every
pull request, so what it shows is what the binary does.
