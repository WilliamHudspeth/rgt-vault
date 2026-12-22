## Summary

<!-- What does this PR change and why? -->

## Type of change

- [ ] Bug fix
- [ ] New feature
- [ ] Security hardening
- [ ] Documentation
- [ ] Refactor / chore

## Security checklist

- [ ] No secret plaintext is logged, returned, or placed in exceptions/audit records
- [ ] Crypto/authorization/audit/storage changes include tests
- [ ] All salts/nonces/keys use `crypto/rand`
- [ ] Docs do not overstate guarantees (partial/best-effort protections are labeled)

## Validation

- [ ] `go vet ./...` and `go test -race ./...` pass in `go/`
- [ ] `CHANGELOG.md` updated under "Unreleased"
- [ ] Relevant docs updated (README, `docs/`, SECURITY)

## Related issues

<!-- e.g. Closes #123 -->
