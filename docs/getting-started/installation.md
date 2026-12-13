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

# Pick the archive for this machine.
case "$(uname -s)" in
  Linux)  OS=Linux ;;
  Darwin) OS=Darwin ;;
  *) echo "no release archive for $(uname -s); use the Windows steps or build from source" >&2; exit 1 ;;
esac
case "$(uname -m)" in
  x86_64 | amd64)  ARCH=x86_64 ;;
  aarch64 | arm64) ARCH=arm64 ;;
  *) echo "no release archive for $(uname -m); build from source" >&2; exit 1 ;;
esac
ARCHIVE="rgt-vault-go_${OS}_${ARCH}.tar.gz"

# Download the archive and the checksum file.
curl -fsSLO "${BASE}/${ARCHIVE}"
curl -fsSLO "${BASE}/checksums.txt"

# Verify the SHA-256. This must print "<archive>: OK"; anything else: stop and do not run the file.
if command -v sha256sum >/dev/null 2>&1; then SUM="sha256sum"; else SUM="shasum -a 256"; fi
grep " ${ARCHIVE}\$" checksums.txt | $SUM --check -

# Install it (no root needed; for a system-wide install use: sudo install -m 0755 rgt-vault /usr/local/bin/).
tar -xzf "${ARCHIVE}" rgt-vault
mkdir -p "${INSTALL_DIR}"
install -m 0755 rgt-vault "${INSTALL_DIR}/rgt-vault"
"${INSTALL_DIR}/rgt-vault" version
```

Expected: a line `rgt-vault-go_Linux_x86_64.tar.gz: OK` (your archive's name) from the check, and from the last command one line
with the version, the commit and the build date:

```text
rgt-vault version 0.4.0 (commit 3f1c0a2d…, built 2026-12-13T00:00:00Z)
```

If `~/.local/bin` is not on your `PATH`, add it (`export PATH="$HOME/.local/bin:$PATH"` in your shell
profile). On macOS the downloaded binary is not notarized (see below); `curl` does not mark it as
quarantined, so it runs, but a copy fetched with a browser needs `xattr -d com.apple.quarantine rgt-vault`.

### Windows (PowerShell)

```powershell install-check
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"   # the progress bar makes Invoke-WebRequest very slow in Windows PowerShell
$Version = "0.4.0"
$Base = "https://github.com/WilliamHudspeth/rgt-vault/releases/download/v$Version"
$InstallDir = "$env:LOCALAPPDATA\Programs\rgt-vault"

$Arch = if ($env:PROCESSOR_ARCHITECTURE -eq "ARM64") { "arm64" } else { "x86_64" }
$Archive = "rgt-vault-go_Windows_$Arch.zip"

# Download the archive and the checksum file.
Invoke-WebRequest "$Base/$Archive" -OutFile $Archive
Invoke-WebRequest "$Base/checksums.txt" -OutFile checksums.txt

# Verify the SHA-256; this throws if it does not match.
$expected = ((Get-Content checksums.txt | Where-Object { $_ -match (" " + [regex]::Escape($Archive) + "$") }) -split "\s+")[0]
$actual = (Get-FileHash $Archive -Algorithm SHA256).Hash.ToLower()
if (-not $expected -or $actual -ne $expected) { throw "checksum mismatch for $Archive : do not run it" }

# Install it. Add the directory to your PATH to run `rgt-vault` from anywhere.
Expand-Archive $Archive -DestinationPath rgt-vault-unpacked -Force
New-Item -ItemType Directory -Force $InstallDir | Out-Null
Copy-Item rgt-vault-unpacked\rgt-vault.exe "$InstallDir\rgt-vault.exe" -Force
& "$InstallDir\rgt-vault.exe" version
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
repository, so the version you ask for is the tag `go/v0.4.0` (the release process pushes it next to
`v0.4.0`). Name the version: `@latest` finds no release while there is only a pre-release.

```bash install-check-go
go install github.com/WilliamHudspeth/rgt-vault/go/cmd/rgt-vault@v0.4.0
rgt-vault version
```

`go install` puts the binary in `$(go env GOBIN)`, or `$(go env GOPATH)/bin` (usually `~/go/bin`) if
`GOBIN` is not set; make sure that directory is on your `PATH`. It prints `rgt-vault version 0.4.0 (commit none, built unknown)`:
a module-proxy build carries the version but not the commit and date that the release archives
stamp in. The Go module proxy and checksum database record `v0.4.0` permanently, which is one more
reason a published tag is never moved (see [releasing](../development/releasing.md)).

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
  provenance or SBOM attestation). Verify the checksum, and compare it with the one printed in the
  release notes or the workflow run if the source of the download matters to you.
- **No macOS notarization and no Windows code signing.**
- **No Homebrew formula, winget package, apt repository or container image.** `brew install rgt-vault`
  does not work.

## Next steps

Initialise a vault and use your first secret: the [quickstart](quickstart.md). It is run in CI on every
pull request, so what it shows is what the binary does.
