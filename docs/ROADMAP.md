# Roadmap

What is known to be missing in the Go version. This is a list of gaps, not a schedule. Details are in
[Guarantees](concepts/guarantees.md); work already done is in the [changelog](../CHANGELOG.md).

## Before a first Go release

- **Publish v0.4.0** as a pre-release, with checksums. Release signing is not set up yet
  ([releasing](development/releasing.md)).
- **Verify macOS by hand**: the Keychain provider has only automated coverage, and it is incomplete.

## Known gaps

- **OAuth**: the vault stores and sends tokens; it does not refresh them.
- **Approval by policy**: approving uses of a secret is on or off for the whole server.
- **Actions**: HTTP `GET` and `POST` with a bearer token, and OpenAI-compatible chat. Other kinds are only
  [designed](design/actions-beyond-bearer.md).
- **Audit anchoring**: the chain head is not stored outside the database, so whoever can write the database can
  rewrite history ([ADR-0003](adr/ADR-0003-audit-chain-design.md)).
- **Rollback**: restoring a matched old database and keychain is not detected.
- **Independent security audit**: none so far.

## Retiring Python

The Python version is end-of-life. It will be removed once the Go version is confirmed to match it. Its old roadmap is
in the [archive](archive/roadmap-python.md).
