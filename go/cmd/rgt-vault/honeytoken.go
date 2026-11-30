package main

import (
	"fmt"
	"io"

	"github.com/spf13/cobra"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/servecmd"
)

// newHoneytokenCmd is `rgt-vault honeytoken`: manage decoy secret names
// (RGT-538). Like export/import it opens the vault files directly, so only
// an operator with the database, the keychain and the master key can run it.
// The names are never returned by any server route.
func newHoneytokenCmd(vf *servecmd.VaultFlags, stdout io.Writer) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "honeytoken",
		Short: "Create, list and remove honeytokens (decoy secret names)",
		Long: "Honeytokens are decoy (namespace, name) paths: any agent that leases, uses or\n" +
			"fingerprints one is refused and the attempt is written to the audit log as\n" +
			"HONEYTOKEN_TRIGGERED.\n\n" +
			"These commands open the vault files directly (like export), so only someone with\n" +
			"the database, the keychain and the master key can run them. No server route\n" +
			"returns the names.",
	}
	cmd.AddCommand(
		newHoneytokenAddCmd(vf, stdout),
		newHoneytokenListCmd(vf, stdout),
		newHoneytokenRemoveCmd(vf, stdout),
	)
	return cmd
}

func newHoneytokenAddCmd(vf *servecmd.VaultFlags, stdout io.Writer) *cobra.Command {
	var namespace string
	cmd := &cobra.Command{
		Use:   "add NAME",
		Short: "Register NAME as a honeytoken",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runHoneytokenAdd(cmd, vf, namespace, args[0], stdout)
		},
	}
	cmd.Flags().StringVar(&namespace, "namespace", "default", "honeytoken namespace")
	return cmd
}

func runHoneytokenAdd(cmd *cobra.Command, vf *servecmd.VaultFlags, namespace, name string, stdout io.Writer) error {
	ctx := cmd.Context()
	stack, _, err := openStackFor(ctx, vf, false, false)
	if err != nil {
		return err
	}
	defer stack.Close()
	if err := stack.Vault.AddHoneytoken(ctx, namespace, name); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Honeytoken %s/%s registered.\n", namespace, name)
	return nil
}

func newHoneytokenListCmd(vf *servecmd.VaultFlags, stdout io.Writer) *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List the registered honeytokens",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runHoneytokenList(cmd, vf, stdout)
		},
	}
}

func runHoneytokenList(cmd *cobra.Command, vf *servecmd.VaultFlags, stdout io.Writer) error {
	ctx := cmd.Context()
	stack, _, err := openStackFor(ctx, vf, false, false)
	if err != nil {
		return err
	}
	defer stack.Close()
	honeytokens, err := stack.Vault.ListHoneytokens(ctx)
	if err != nil {
		return err
	}
	for _, h := range honeytokens {
		fmt.Fprintf(stdout, "%s/%s\n", h.Namespace, h.Name)
	}
	return nil
}

func newHoneytokenRemoveCmd(vf *servecmd.VaultFlags, stdout io.Writer) *cobra.Command {
	var namespace string
	cmd := &cobra.Command{
		Use:   "remove NAME",
		Short: "Remove NAME from the honeytokens",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runHoneytokenRemove(cmd, vf, namespace, args[0], stdout)
		},
	}
	cmd.Flags().StringVar(&namespace, "namespace", "default", "honeytoken namespace")
	return cmd
}

func runHoneytokenRemove(cmd *cobra.Command, vf *servecmd.VaultFlags, namespace, name string, stdout io.Writer) error {
	ctx := cmd.Context()
	stack, _, err := openStackFor(ctx, vf, false, false)
	if err != nil {
		return err
	}
	defer stack.Close()
	removed, err := stack.Vault.RemoveHoneytoken(ctx, namespace, name)
	if err != nil {
		return err
	}
	if !removed {
		return fmt.Errorf("no honeytoken %s/%s", namespace, name)
	}
	fmt.Fprintf(stdout, "Honeytoken %s/%s removed.\n", namespace, name)
	return nil
}
