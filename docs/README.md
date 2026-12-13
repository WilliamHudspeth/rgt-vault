# RGT Vault Documentation

Welcome to the RGT Vault documentation. This hub points to the resources for understanding, adopting, and maintaining RGT Vault. The Go binary (`rgt-vault`) is the supported line; the Python line is end-of-life and its pages are labelled as such.

## Navigation

* **Getting Started**
  * [Installation](getting-started/installation.md)
  * [Quickstart (Go)](getting-started/quickstart.md): from `init` to an agent using a secret it never sees, approvals, audit, backup, honeytokens and MCP; run in CI
  * [Quickstart (Python line, end-of-life)](getting-started/quickstart-python.md)

* **Concepts**
  * [Capabilities](concepts/capabilities.md)
  * [Security Model](concepts/security-model.md)
  * [Trust Boundary](concepts/trust-boundary.md)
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

* **Project**
  * [Roadmap](ROADMAP.md)
  * [Governance](governance/GOVERNANCE.md)

* **Archive**
  * [Historical audits, reviews, and program management docs](archive/)
