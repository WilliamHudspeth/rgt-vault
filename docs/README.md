# RGT Vault Documentation

Welcome to the RGT Vault documentation. This hub points to the resources for understanding, adopting, and maintaining RGT Vault. The Go binary (`rgt-vault`) is the only developed line; the Python line is end-of-life (see the [top-level README](../README.md)) and its pages are labelled as such. The project is a **security preview**: read [Trust Boundary](concepts/trust-boundary.md) and the [Threat Model](security/threat-model.md) before relying on it.

## Navigation

* **Getting Started**
  * [Installation](getting-started/installation.md)
  * [Quickstart (Go)](getting-started/quickstart.md): from `init` to an agent using a secret it never sees, approvals, audit, backup, honeytokens and MCP; run in CI
  * [Quickstart (Python line, end-of-life)](getting-started/quickstart-python.md)
  * [Demo kit](../examples/demo/README.md): a six-minute browser demo and a longer terminal one, both checked in CI

* **Concepts**
  * [Capabilities](concepts/capabilities.md)
  * [Security Model](concepts/security-model.md)
  * [Schema migrations and recovery](concepts/schema-migrations.md)
  * [Guarantees](concepts/guarantees.md): what is enforced, what is not, and on which platforms it was tested
  * [Trust Boundary](concepts/trust-boundary.md)
  * [Key rotation and crash recovery](concepts/key-rotation-recovery.md)
  * [Threat Model](security/threat-model.md)

* **Architecture**
  * [Overview](architecture/overview.md)
  * [Execution Flow](architecture/execution-flow.md)
  * [Cryptography](architecture/crypto.md)
  * [Egress Proxy Model](architecture/egress-proxy-model.md)
  * [Decisions (ADRs)](adr/README.md)

* **Guides**
  * [CLI Reference](guides/cli.md)
  * [Policies](guides/policies.md)
  * [Providers (master-key storage)](guides/providers.md)
  * [TLS](guides/tls.md)
  * [Logging (operations)](guides/logging.md)
  * [Security hardening: process memory (Go line)](guides/security-hardening.md)
  * [Windows service (SYSTEM task, DPAPI)](guides/windows-service.md)
  * [Python API guide (Python line, end-of-life)](guides/api.md)
  * [Capability tokens](guides/capabilities.md)
  * [MCP Server](guides/mcp.md)
  * [Migration Guide](guides/migration.md)
  * [Python to Go migration](guides/migration-python-to-go.md)
  * [Agent identity migration](guides/agent-identity-migration.md)
  * [Secure buffer patterns (Python line, end-of-life)](guides/secure-buffer-patterns.md)

* **Design notes**
  * [Destination allow-list](design/destinations.md)
  * [File provider](design/file-provider.md)
  * [Asymmetric tokens](design/asymmetric-tokens.md)
  * [Honey capabilities](design/honey-capabilities.md)
  * [Intent verification and risk scoring](design/intent-verification-risk-scoring.md) (design only, not implemented)
  * [Actions beyond bearer-token HTTP](design/actions-beyond-bearer.md) (proposal, not implemented)
  * [Go memory hygiene (research)](research/go-memory-hygiene.md)

* **Project**
  * [Releasing](development/releasing.md): the exact steps to cut a release, and to withdraw one
  * [Roadmap](ROADMAP.md)
  * [Governance](governance/GOVERNANCE.md)
  * [Security assessment of 2026-11-27](archive/assessment-2026-11-27/ASSESSMENT.md) (archived; before the fixes it asked for)

* **Archive**
  * [Historical audits, reviews, and program management docs](archive/)
