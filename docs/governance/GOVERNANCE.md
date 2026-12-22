# Governance

RGT Vault is an open-source project with one maintainer. This page says what that means for its security. It replaces
an earlier draft that described teams, reviews and approvals the project does not have.

## Who decides

The maintainer ([@WilliamHudspeth](https://github.com/WilliamHudspeth)) decides what is merged and released, and
receives vulnerability reports. There is no separate security team, and no company behind the project.

Much of the code and documentation is written with AI coding agents. It goes through the same pull request checks as
everything else.

## What every change goes through

Pull requests run these checks ([workflows](../../.github/workflows)):

- Go tests with the race detector, `go vet`, and the Python tests while that version remains
- Scans for vulnerable dependencies (govulncheck, pip-audit) and committed secrets (gitleaks)
- Static analysis (CodeQL, Bandit)
- The documented quick start, and the [demos](../../examples/demo/README.md), when the files they cover change

OpenSSF Scorecard runs weekly, and Dependabot proposes dependency updates.

## Security reports

See the [security policy](../../.github/SECURITY.md) for how to report privately and the response targets. No security
advisory has been published so far. Future ones will appear under
[GitHub security advisories](https://github.com/WilliamHudspeth/rgt-vault/security/advisories).

## What does not exist

- An independent security audit or penetration test
- A certification or compliance claim (SOC 2, ISO 27001, PCI DSS, FIPS validation)
- Signed releases
- Guaranteed support or response times

What the software itself does and does not protect is in [Guarantees](../concepts/guarantees.md) and the
[threat model](../security/threat-model.md).
