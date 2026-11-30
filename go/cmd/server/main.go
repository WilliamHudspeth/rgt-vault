// Command server is the DEPRECATED alias of `rgt-vault serve`.
//
// It is kept so existing deployments (deploy/rgt-vault-go.service runs it as
// rgt-vault-server) keep working. It runs exactly the same code as
// `rgt-vault serve` (internal/servecmd): the real vault on --db with the ABAC
// --policy, the hash-chained audit log and, optionally, the live approval
// broker with TOTP. New installs should run `rgt-vault serve`.
//
// Usage:
//
//	rgt-vault-server [--db PATH] [--policy FILE] [--provider keyring|platform]
//	                 [--host 127.0.0.1] [--port 8765] [--token-file PATH]
//	                 [--operator-token-file PATH] [--require-approval
//	                 [--totp-secret-file PATH] [--approval-timeout 120s]]
//	                 [--harness-key-file PATH] [--allow-private-network]
//	                 [--tls-cert FILE --tls-key FILE [--tls-client-ca FILE
//	                 [--tls-client-auth require|verify-if-given]]]
//	                 [--tls-reload-interval 1m] [--allow-insecure-non-loopback]
//
// See `go doc github.com/WilliamHudspeth/rgt-vault/go/internal/servecmd` for every flag and
// environment variable. Differences from the pre-G10 binary: flags need two
// dashes (--port, not -port), and a non-loopback --host needs TLS
// (--tls-cert/--tls-key) or --allow-insecure-non-loopback (it used to be
// accepted with a warning; --allow-non-loopback is a deprecated alias).
package main

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/servecmd"
)

func main() {
	os.Exit(run(os.Args[1:], servecmd.Env{}))
}

// run executes the alias with env (tests inject providers and streams) and
// returns the process exit code.
func run(args []string, env servecmd.Env) int {
	servecmd.CaptureFreezeSignalsEarly() // RGT-540: this binary only serves
	cmd := servecmd.NewCommand(env, nil)
	cmd.Use = "rgt-vault-server"
	cmd.Short = "DEPRECATED: use `rgt-vault serve`"
	cmd.SilenceUsage = true
	cmd.SilenceErrors = true
	cmd.SetOut(os.Stderr)
	cmd.SetErr(os.Stderr)
	cmd.PreRun = func(*cobra.Command, []string) {
		fmt.Fprintln(os.Stderr, "rgt-vault-server is deprecated: use `rgt-vault serve` (same flags).")
	}
	return servecmd.Main(cmd, args)
}
