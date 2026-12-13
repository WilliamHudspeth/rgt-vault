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
// the decoy would make that secret unreadable.
//
// A decoy is checked (checkHoneytoken: write HONEYTOKEN_TRIGGERED, refuse
// the name) on every agent operation that takes a secret name: lease (and
// so use and the secrets.use capability), fingerprint, SetSecret and
// RevokeSecret (RGT-548). Operations without a name (ListSecrets, Simulate,
// Explain, rotation) have nothing to trip, a decoy is never listed, and the
// operator-only Import/Export are not tripwires. See
// docs/concepts/security-model.md ("Honeytokens: what trips the wire") for the per-entry-point table.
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

// RecordHoneytokenAccess writes the same HONEYTOKEN_TRIGGERED row an access
// to (namespace, name) would write, if it is a honeytoken, and reports
// whether it was. The server's kill switch (RGT-540) calls it before
// refusing a frozen request, because a frozen vault refuses before its own
// honeytoken check runs: a tripwire must still fire during a freeze. It
// grants nothing; invalid parameters are simply not a honeytoken. hit is
// reported even when the audit write fails (err != nil), so the caller can
// still raise the alarm.
func (v *Vault) RecordHoneytokenAccess(ctx context.Context, namespace, name, agent, purpose string) (hit bool, err error) {
	if validateParams(pNamespace(namespace), pName(name)) != nil {
		return false, nil
	}
	err = v.withR(func() error {
		var err error
		if hit, err = v.store.IsHoneytoken(ctx, namespace, name); err != nil || !hit {
			return err
		}
		if err := v.checkHoneytoken(ctx, namespace, name, agent, purpose); !errors.Is(err, ErrHoneytoken) {
			return err
		}
		return nil
	})
	return hit, err
}

// IsHoneytoken reports, read-only, whether (namespace, name) is a
// registered honeytoken. It writes nothing; invalid parameters are not one.
func (v *Vault) IsHoneytoken(ctx context.Context, namespace, name string) (bool, error) {
	if validateParams(pNamespace(namespace), pName(name)) != nil {
		return false, nil
	}
	var hit bool
	err := v.withR(func() error {
		var err error
		hit, err = v.store.IsHoneytoken(ctx, namespace, name)
		return err
	})
	return hit, err
}
