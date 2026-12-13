package providers

import "time"

// KeyringBackend is the set of OS keyring operations a KeyringProvider uses. A provider whose Backend
// field is nil uses the OS keyring; a non-nil Backend replaces it, per provider (the CLI tests drive the
// real provider over an in-memory keyring this way, with no process-wide state). Get and Set address the
// shared entry the way Python keyring does; OwnGet, OwnSet and OwnDelete address the per-vault entries.
// A missing entry is reported as ErrKeyringEntryNotFound. Every function must be set: a Backend with a nil function is a programming error and panics at the first use of that operation (a silent fall back to the real keyring would write to the user's keyring from a test).
type KeyringBackend struct {
	Get       func(service, user string) (string, error)
	Set       func(service, user, value string) error
	OwnGet    func(service, account string) (string, error)
	OwnSet    func(service, account, value string) error
	OwnDelete func(service, account string) error
}

// ErrKeyringEntryNotFound is what a KeyringBackend returns for "no such entry".
var ErrKeyringEntryNotFound = errKeyNotFound

func (p *KeyringProvider) kGet(service, user string) (string, error) {
	if p.Backend != nil {
		if p.Backend.Get == nil {
			panic("providers: KeyringBackend.Get is nil")
		}
		return p.Backend.Get(service, user)
	}
	return keyringGet(service, user)
}

func (p *KeyringProvider) kSet(service, user, v string) error {
	if p.Backend != nil {
		if p.Backend.Set == nil {
			panic("providers: KeyringBackend.Set is nil")
		}
		return p.Backend.Set(service, user, v)
	}
	return keyringSet(service, user, v)
}

func (p *KeyringProvider) kOwnGet(service, account string) (string, error) {
	if p.Backend != nil {
		if p.Backend.OwnGet == nil {
			panic("providers: KeyringBackend.OwnGet is nil")
		}
		return p.Backend.OwnGet(service, account)
	}
	return keyringOwnGet(service, account)
}

func (p *KeyringProvider) kOwnSet(service, account, v string) error {
	if p.Backend != nil {
		if p.Backend.OwnSet == nil {
			panic("providers: KeyringBackend.OwnSet is nil")
		}
		return p.Backend.OwnSet(service, account, v)
	}
	return keyringOwnSet(service, account, v)
}

func (p *KeyringProvider) kOwnDelete(service, account string) error {
	if p.Backend != nil {
		if p.Backend.OwnDelete == nil {
			panic("providers: KeyringBackend.OwnDelete is nil")
		}
		return p.Backend.OwnDelete(service, account)
	}
	return keyringOwnDelete(service, account)
}

// lockTimeout is how long a rotation, migrate or restore waits for the vault's keyring lock.
func (p *KeyringProvider) lockTimeout() time.Duration {
	if p.LockTimeout > 0 {
		return p.LockTimeout
	}
	return keyringLockTimeout
}

// confirmLockTimeout is how long an ordinary open waits for it before it keeps :prev.
func (p *KeyringProvider) confirmLockTimeout() time.Duration {
	if p.ConfirmLockTimeout > 0 {
		return p.ConfirmLockTimeout
	}
	return keyringConfirmLockTimeout
}
