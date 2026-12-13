package providers

import "time"

// KeyringBackend is the set of OS keyring operations a KeyringProvider uses. The real backend of each
// OS is installed by default; SetKeyringBackend replaces it so that tests of other packages (the CLI
// drives the real provider) can run against an in-memory keyring. Get and Set address the shared entry
// the way Python keyring does; OwnGet, OwnSet and OwnDelete address the per-vault entries. A missing
// entry is reported as ErrKeyringEntryNotFound.
type KeyringBackend struct {
	Get       func(service, user string) (string, error)
	Set       func(service, user, value string) error
	OwnGet    func(service, account string) (string, error)
	OwnSet    func(service, account, value string) error
	OwnDelete func(service, account string) error
}

// ErrKeyringEntryNotFound is what a KeyringBackend returns for "no such entry".
var ErrKeyringEntryNotFound = errKeyNotFound

// SetKeyringBackend installs b (a nil function keeps the current one) and returns the function that
// puts the previous backend back. It is for tests; the process default is the OS keyring.
func SetKeyringBackend(b KeyringBackend) (restore func()) {
	g, s, og, os_, od := keyringGet, keyringSet, keyringOwnGet, keyringOwnSet, keyringOwnDelete
	if b.Get != nil {
		keyringGet = b.Get
	}
	if b.Set != nil {
		keyringSet = b.Set
	}
	if b.OwnGet != nil {
		keyringOwnGet = b.OwnGet
	}
	if b.OwnSet != nil {
		keyringOwnSet = b.OwnSet
	}
	if b.OwnDelete != nil {
		keyringOwnDelete = b.OwnDelete
	}
	return func() { keyringGet, keyringSet, keyringOwnGet, keyringOwnSet, keyringOwnDelete = g, s, og, os_, od }
}

// SetKeyringLockTimeouts shortens the waits for the vault's keyring lock (rotate: a rotation, migrate or
// restore; confirm: an ordinary open) and returns the function that puts the previous ones back. It is
// for tests.
func SetKeyringLockTimeouts(rotate, confirm time.Duration) (restore func()) {
	a, b := keyringLockTimeout, keyringConfirmLockTimeout
	keyringLockTimeout, keyringConfirmLockTimeout = rotate, confirm
	return func() { keyringLockTimeout, keyringConfirmLockTimeout = a, b }
}
