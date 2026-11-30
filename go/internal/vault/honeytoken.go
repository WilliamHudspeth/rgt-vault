package vault

import (
	"context"
	"errors"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/store"
)

// AddHoneytoken validates and registers (namespace, name) as a decoy secret
// and appends HONEYTOKEN_ADDED. Registering an existing honeytoken leaves
// the table unchanged but is still audited, so the operator's intent is on
// record. A name that already belongs to a secret (any status) is refused:
// the decoy would make that secret unreadable. Honeytokens are checked on read, lease and fingerprint
// (checkHoneytoken), which writes HONEYTOKEN_TRIGGERED and refuses the name.
func (v *Vault) AddHoneytoken(ctx context.Context, namespace, name string) error {
	if err := validateParams(pNamespace(namespace), pName(name)); err != nil {
		return err
	}
	return v.withR(func() error {
		if err := v.store.AddHoneytokenUnlessSecret(ctx, namespace, name); err != nil {
			if errors.Is(err, store.ErrSecretExists) {
				return validationErr("%s/%s is an existing secret; a honeytoken must use a name no real secret has.", namespace, name)
			}
			return err
		}
		return v.logAudit(ctx, "HONEYTOKEN_ADDED", store.Name(name), "Registered honeytoken in "+namespace)
	})
}

// RemoveHoneytoken validates and deletes (namespace, name), appending
// HONEYTOKEN_REMOVED when a row was removed. It reports whether one was.
func (v *Vault) RemoveHoneytoken(ctx context.Context, namespace, name string) (bool, error) {
	if err := validateParams(pNamespace(namespace), pName(name)); err != nil {
		return false, err
	}
	var removed bool
	err := v.withR(func() error {
		var err error
		removed, err = v.store.RemoveHoneytoken(ctx, namespace, name)
		if err != nil || !removed {
			return err
		}
		return v.logAudit(ctx, "HONEYTOKEN_REMOVED", store.Name(name), "Removed honeytoken from "+namespace)
	})
	return removed, err
}

// ListHoneytokens returns every registered decoy, ordered by namespace and
// name.
func (v *Vault) ListHoneytokens(ctx context.Context) ([]store.Honeytoken, error) {
	var out []store.Honeytoken
	err := v.withR(func() error {
		var err error
		out, err = v.store.ListHoneytokens(ctx)
		return err
	})
	return out, err
}
