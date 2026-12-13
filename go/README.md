# rgt-vault (Go)

This directory is the Go module `github.com/WilliamHudspeth/rgt-vault/go`: the `rgt-vault` binary (CLI,
HTTP server, MCP bridge and terminal UI) and its libraries. It is the only line that is developed.

**Using rgt-vault? Start at the [top-level README](../README.md)** (what it is, quick start, what is and is
not guaranteed, platform support), then the [quickstart](../docs/getting-started/quickstart.md) and the
[CLI reference](../docs/guides/cli.md). This page is for people working on the Go code.

The Python implementation (`../python/`, `../rgt_vault/`) is end-of-life and frozen; do not change it. See the
notice in the top-level README.

## Build and test

Requires Go 1.26+ (see [`go.mod`](go.mod)).

```bash
cd go
go build -o rgt-vault ./cmd/rgt-vault
go vet ./...
go test ./...
```

The CLI tests run against a real `server.New` stack on a throwaway vault and against the Python-generated
fixtures in `testdata/pyvault`. Set `RGT_VAULT_PYTHON=/path/to/.venv/bin/python` (a Python with `rgt_vault`
installed) to also run the real-Python export/import round trip.

From the repository root, `scripts/quickstart-check.sh` builds the binary and runs the documented quick starts
literally (the blocks tagged `bash quickstart` in the [top-level README](../README.md) and in the
[quickstart](../docs/getting-started/quickstart.md), with their sample outputs), and
[`examples/demo/run-all.sh`](../examples/demo/README.md) runs the demo kit as assertions. Both run in CI.
If you rename a command or flag, or change a message or the default port (8765), update the docs: those
jobs fail until you do.

## Layout

| Path | What it is |
|---|---|
| `cmd/rgt-vault` | The CLI: `init`, `serve`, `token`, `set`, `use`, `get`, `requests`, `audit`, `verify-audit`, `export`/`import`, `provider`, `mcp`, `tui`, and the rest of the commands in the [CLI reference](../docs/guides/cli.md). |
| `cmd/server` | `rgt-vault-server`, a deprecated alias of `rgt-vault serve` (same code, `internal/servecmd`). |
| `cmd/gateway` | A reverse proxy in front of a Python backend, a migration aid; it goes away with the Python line. |
| `internal/server` | The HTTP router, authentication and authorization (`router.go` lists every route and its scope). |
| `internal/vault`, `store`, `keychain`, `crypto`, `kdf`, `providers` | The encrypted store, key hierarchy and master-key providers (keyring, file, DPAPI, TPM, macOS). |
| `internal/policy`, `approval`, `hooks`, `honeycap` | ABAC policy and `destinations:`, approvals with TOTP, the vault hook, honey capabilities. |
| `internal/actions`, `netguard` | The built-in actions and the outbound-HTTP guard. |
| `internal/audit` | The hash-chained audit log. |
| `internal/mcp`, `tui` | The stdio MCP bridge and the terminal UI (Charmbracelet `bubbletea`). |
| `internal/captoken`, `capabilities` | Signed capability tokens and the capability registry. |
| `testdata/pyvault` | Vaults written by the Python line, used by the compatibility tests. |

The HTTP routes, their scopes and the request shapes are in `internal/server/router.go` and
`internal/server/authz.go`; the command-line view of them is the [CLI reference](../docs/guides/cli.md).

## Releases

Releases are built by [GoReleaser](.goreleaser.yaml) when a `v*` tag is pushed
(`.github/workflows/release.yml`): archives for Linux, macOS and Windows on amd64 and arm64, a `checksums.txt`
and SBOMs. Releases are created as drafts and are not signed yet. User-facing changes go in
[`../CHANGELOG.md`](../CHANGELOG.md) under "Unreleased".

## More

- [Architecture overview](../docs/architecture/overview.md) and [decisions (ADRs)](../docs/adr/README.md)
- [Threat model](../docs/security/threat-model.md) and [trust boundary](../docs/concepts/trust-boundary.md)
- [Master-key providers](internal/providers/README.md)
