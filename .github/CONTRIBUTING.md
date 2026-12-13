# Contributing to rgt-vault

Thanks for your interest in improving `rgt-vault`. Because this is a security
project, contributions are held to a high bar for correctness and clarity.

## What is developed

**Only the Go line is developed** (`go/`, the `rgt-vault` binary). The Python
implementation (`python/`, `rgt_vault/`) is end-of-life as of 2026-11-26: it is
frozen and **pull requests that change it will not be accepted**. The first Go
release (v0.4.0) is a pre-release "security preview". See the notice in the
[README](../README.md) and the [Go module notes](../go/README.md) (layout,
build, test).

## Reporting security vulnerabilities

**Do not open a public issue for a vulnerability.** Follow the private
disclosure process in [SECURITY.md](SECURITY.md).

## Development setup

You need Go 1.26+ (the version in [`go/go.mod`](../go/go.mod)) and bash.

```bash
git clone <your-fork>
cd rgt-vault/go
go build -o rgt-vault ./cmd/rgt-vault
go vet ./...
go test ./...            # CI runs: go test -race -count=1 ./...
```

The tests use throwaway vaults, a file-based master key and temp directories;
they do not need a real TPM, DPAPI or keychain. From the repository root:

- `scripts/quickstart-check.sh` builds the binary and runs the documented quick
  starts literally. If you rename a command or flag, or change a message or the
  default port (8765), update the docs: it fails until you do.
- `examples/demo/run-all.sh` runs the demo kit as assertions (also in CI).
- `scripts/check_links.sh FILE.md...` fails when a Markdown file links to a
  local file that does not exist. Run it on the docs you touch.

## Pull requests

1. Open an issue first for non-trivial changes so we can agree on the approach.
2. Keep PRs focused; one logical change per PR.
3. **Every change to crypto, authorization, audit, or storage requires tests.**
4. Update docs (`README.md`, the relevant page under `docs/`, `SECURITY.md`)
   when behavior changes. Documentation must not overstate guarantees: if a
   protection is partial or best-effort, say so, and say what it does not
   cover. A claim in the docs should be checkable against the code or a test.
5. Add a `CHANGELOG.md` entry under "Unreleased".
6. Ensure `go vet ./...` and `go test -race ./...` are green.

## Coding guidelines

- Never log, print, or place secret **plaintext** in errors, audit records,
  or return values. Error text returned to a caller must be built from fixed
  strings and caller-supplied names, never from an upstream body, a header or a
  token.
- Use `crypto/rand` for all salts, nonces and keys; never seed your own RNG.
- Prefer authenticated encryption (AES-GCM) and bind context via AAD.
- Wipe the `[]byte` a lease callback receives; do not copy it into a `string`
  that outlives the call unless you cannot avoid it, and say so in a comment
  (a Go string cannot be wiped).
- Match the style and comment density of the surrounding code; run `gofmt`.

## Commit messages

Use clear, imperative subject lines prefixed with the issue key when there is
one, for example `RGT-523: destination allow-list for the HTTP actions`. Group
related changes; avoid mixing refactors with behavior changes.

## Code of Conduct

By participating you agree to abide by our
[Code of Conduct](CODE_OF_CONDUCT.md).
