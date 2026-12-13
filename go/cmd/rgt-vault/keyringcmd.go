package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/spf13/cobra"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/keychain"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/servecmd"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/server"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/vault"
)

// keyringEntryTool is what `provider keyring` needs from the keyring
// provider (providers.KeyringProvider; a fake in tests).
type keyringEntryTool interface {
	vault.MasterProvider
	MigrateToOwnEntry(verify func() error) error
	RestorePreviousSecret(verify func() error) error
	UsePreviousSecret()
	LockVault() (func(), error)
	PreviousSecretKept() (account string, kept bool)
	ShareLock(other any)
	Mode() string
	Location() string
}

func newKeyringEntryCmd(vf *servecmd.VaultFlags, stdout io.Writer) *cobra.Command {
	kr := &cobra.Command{
		Use:   "keyring",
		Short: "Manage the OS keyring entry of the vault at --db (one entry per vault)",
	}
	migrate := &cobra.Command{
		Use:   "migrate",
		Short: "Give a vault that uses the shared keyring entry its own entry",
		Long: "Vaults created by the Python line, or by Go before v0.4.0, keep their master secret in the\n" +
			"keyring entry rgt_vault/master_key, which every such vault of this OS user shares: rotating one\n" +
			"vault's master key locks the others out. This copies the shared secret, unchanged, to the vault's\n" +
			"own entry rgt_vault/master_key:<vault-id>, checks that the vault opens with it, and from then on\n" +
			"the vault uses only its own entry. The shared entry is never changed or removed (other vaults\n" +
			"may need it). Stop every process using the vault first.\n\n" +
			"After the vault's next master rotation the Python line can no longer open it.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runKeyringMigrate(cmd.Context(), vf, stdout)
		},
	}
	restore := &cobra.Command{
		Use:   "restore-previous",
		Short: "Go back to the previous master secret kept by an interrupted master rotation",
		Long: "A master rotation keeps the previous secret in rgt_vault/master_key:<vault-id>:prev until the\n" +
			"vault has opened with the new one. If a rotation was interrupted and the vault no longer opens,\n" +
			"this checks that the current secret does NOT open it and the previous one DOES, writes the\n" +
			"previous secret back and opens the vault (which removes the :prev entry). Stop every process\n" +
			"using the vault first.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runKeyringRestore(cmd.Context(), vf, stdout)
		},
	}
	kr.AddCommand(migrate, restore)
	return kr
}

// keyringTool builds the keyring provider for the vault selected by vf.
func keyringTool(vf *servecmd.VaultFlags) (servecmd.Resolved, func() (keyringEntryTool, error), error) {
	res, err := vf.Resolve(os.Getenv)
	if err != nil {
		return res, nil, err
	}
	if res.Provider != server.ProviderKeyring {
		return res, nil, fmt.Errorf("`provider keyring` works on the keyring provider, not %q", res.Provider)
	}
	if !vaultFileExists(res.DB) {
		return res, nil, errNoVault(res.DB)
	}
	mk := func() (keyringEntryTool, error) {
		var p vault.MasterProvider
		var err error
		if newProvider != nil {
			p, err = newProvider(res.Provider)
		} else {
			p, err = server.NewProviderWith(res.Provider, res.ProviderOptions())
		}
		if err != nil {
			return nil, err
		}
		t, ok := p.(keyringEntryTool)
		if !ok {
			return nil, fmt.Errorf("the %s provider does not manage keyring entries", res.Provider)
		}
		return t, nil
	}
	return res, mk, nil
}

// openClose opens the vault at res with prov and closes it again.
func openClose(ctx context.Context, res servecmd.Resolved, prov vault.MasterProvider) error {
	if ctx == nil {
		ctx = context.Background()
	}
	stack, err := server.OpenStack(ctx, server.StackOptions{DBPath: res.DB, PolicyFile: res.Policy,
		MasterProvider: prov, KDFParams: kdfParams})
	if err != nil {
		return err
	}
	return stack.Close()
}

func runKeyringMigrate(ctx context.Context, vf *servecmd.VaultFlags, stdout io.Writer) error {
	res, mk, err := keyringTool(vf)
	if err != nil {
		return err
	}
	p, err := mk()
	if err != nil {
		return err
	}
	// Open once: proves the shared entry opens this vault (and binds p).
	if err := openClose(ctx, res, p); err != nil {
		return fmt.Errorf("opening vault %s: %w", res.DB, servecmd.WithKeyringRemedy(err))
	}
	if p.Mode() == "own" {
		fmt.Fprintf(stdout, "Vault %s already has its own keyring entry (%s); nothing to do.\n", res.DB, p.Location())
		return nil
	}
	// Hold the vault's keyring lock for the whole migration: no rotation of
	// the shared entry, restore-previous or :prev removal runs meanwhile.
	unlock, err := p.LockVault()
	if err != nil {
		return err
	}
	defer unlock()
	err = p.MigrateToOwnEntry(func() error {
		q, err := mk()
		if err != nil {
			return err
		}
		p.ShareLock(q)
		if err := openClose(ctx, res, q); err != nil {
			return err
		}
		if q.Mode() != "own" {
			return errors.New("the vault still resolves to the shared entry")
		}
		return nil
	})
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Vault %s now uses its own keyring entry (%s).\n"+
		"The shared entry was left unchanged: other vaults may still use it.\n", res.DB, p.Location())
	return nil
}

func runKeyringRestore(ctx context.Context, vf *servecmd.VaultFlags, stdout io.Writer) error {
	res, mk, err := keyringTool(vf)
	if err != nil {
		return err
	}
	p, err := mk()
	if err != nil {
		return err
	}
	err = openClose(ctx, res, p)
	switch {
	case err == nil:
		fmt.Fprintf(stdout, "The current master secret (%s) opens vault %s: nothing to restore.\n", p.Location(), res.DB)
		// The open removes a leftover previous secret only while it can take the vault's keyring lock:
		// say what is true now, not what usually happens.
		if acct, kept := p.PreviousSecretKept(); kept {
			fmt.Fprintf(stdout, "A previous master secret is still kept in the keyring (account %q): another rgt-vault "+
				"process may be rotating this vault's master key right now. Run this command again once it has finished.\n", acct)
		}
		return nil
	case !errors.Is(err, keychain.ErrUnwrapFailed):
		return fmt.Errorf("opening vault %s: %w", res.DB, servecmd.WithKeyringRemedy(err))
	}
	// From here on hold the vault's keyring lock, and check both
	// preconditions again under it: a rotation that was running a moment
	// ago may have finished (or still hold the lock: then fail fast).
	unlock, err := p.LockVault()
	if err != nil {
		return err
	}
	defer unlock()
	open := func(prev bool) error {
		q, err := mk()
		if err != nil {
			return err
		}
		if prev {
			q.UsePreviousSecret()
		}
		p.ShareLock(q)
		return openClose(ctx, res, q)
	}
	switch err := open(false); {
	case err == nil:
		fmt.Fprintf(stdout, "The current master secret (%s) opens vault %s now: nothing to restore.\n", p.Location(), res.DB)
		return nil
	case !errors.Is(err, keychain.ErrUnwrapFailed):
		return fmt.Errorf("opening vault %s: %w", res.DB, servecmd.WithKeyringRemedy(err))
	}
	if err := open(true); err != nil {
		return fmt.Errorf("the previous master secret does not open vault %s either; nothing was changed: %w", res.DB, err)
	}
	if err := p.RestorePreviousSecret(func() error { return open(false) }); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Restored the previous master secret of vault %s into %s; the vault opens again.\n", res.DB, p.Location())
	return nil
}
