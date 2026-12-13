package vault

// MasterProvider is the source of the root-of-trust master secret
// (Python: MasterSecretProvider.get_secret). The returned slice is owned by
// the vault, which wipes it once the keys are derived.
//
// go/internal/providers implements it structurally (it does not import this
// package), as do the test providers in providers/providerstest.
type MasterProvider interface {
	GetMasterSecret() ([]byte, error)
}

// Rotator is the optional capability to generate and persist a new master
// secret (Python: rotate_secret). RotateMaster checks for it BEFORE touching
// the key epoch (Python P1-4).
type Rotator interface {
	RotateMasterSecret() ([]byte, error)
}

// TwoPhaseRotator is a Rotator that can generate the new master secret
// without storing it (NewMasterSecret) and store it later (CommitMasterSecret).
// RotateMaster uses it to write keychain.json.new, wrapped under the new
// master, BEFORE the provider switches: a process killed at any point after
// the switch then always leaves a .new that Open completes, and one killed
// before leaves a .new that no master opens, which the next rotation discards
// (RGT-562). CommitMasterSecret keeps the previous secret (MasterRecovery),
// and on an error leaves the stored secret unchanged. A Rotator that is not a
// TwoPhaseRotator is rotated in one call, with the window between the switch
// and the write of .new that Open reports and does not repair.
type TwoPhaseRotator interface {
	Rotator
	NewMasterSecret() ([]byte, error)
	CommitMasterSecret(newMaster []byte) error
}

// Bootstrapper is the optional capability to create the master secret on
// first use (Python: bootstrap_master_secret). Open calls it only when no
// keychain.json exists yet.
type Bootstrapper interface {
	BootstrapMasterSecret() error
}

// VaultBinder is implemented by providers whose storage location depends on
// the vault (RGT-522: the file provider's per-vault key path; RGT-535: the
// per-vault keyring account). Open calls it once, after reading the vault id
// and before Bootstrap/GetMasterSecret.
type VaultBinder interface {
	BindVault(vaultID string) error
}

// VaultPathBinder is implemented by providers that record where the vault
// lives (RGT-535: the keyring provider's advisory registry of the vaults
// sharing one keyring entry). Open calls it just before BindVault with the
// absolute path of keychain.json.
type VaultPathBinder interface {
	BindVaultPath(keychainPath string)
}

// MasterRecovery is implemented by providers that keep the previous master
// secret across a rotation until the vault has proven the new one (RGT-522:
// the file provider's <key>.prev). It closes the window in which a crash
// between the provider's switch and the re-wrapped keychain would leave no
// key that opens the vault.
type MasterRecovery interface {
	// PreviousMasterSecret returns the secret from before the last,
	// unconfirmed rotation; an error (wrapping fs.ErrNotExist) when none is
	// kept.
	PreviousMasterSecret() ([]byte, error)
	// ConfirmMasterSecret is called once master has unwrapped keychain.json
	// of vault vaultID: the provider may drop the previous secret (if it
	// still holds master) and record which vault the key belongs to. An
	// error fails the open.
	ConfirmMasterSecret(vaultID string, master []byte) error
	// RecoveryHint tells the operator how to restore the previous secret.
	RecoveryHint() string
}

// keyLocator is implemented by providers that can name where the master
// secret is kept (never the secret itself).
type keyLocator interface{ Location() string }

// RotationLocker is implemented by providers that need an exclusive lock
// for a master rotation (RGT-522: the file provider's <key>.lock).
// RotateMaster takes it before its database transaction, so a lock held
// elsewhere fails the rotation fast, without the database write lock held.
type RotationLocker interface {
	LockForRotation() (unlock func(), err error)
}

// OrphanCleaner is implemented by providers whose own temp files can be left
// behind by a process killed in the middle of a write (RGT-562: the file
// provider's ".<key>.tmp-*" and ".<key>.prev.vault-id.tmp-*"). Open calls it
// once, with the provider bound and the key in place. The provider takes its
// own key lock and removes only what is provably dead (see
// providers.FileProvider.CleanOrphans); it never fails an open.
type OrphanCleaner interface {
	CleanOrphans() int
}
