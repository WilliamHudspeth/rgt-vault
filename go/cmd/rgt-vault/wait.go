package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

// Client-side deadlines. Quick commands keep the 30 s of newHTTPClient. A
// command that can wait for a human (use, get, and set/revoke/rotate on a
// server started with --require-approval-for) waits as long as the MCP bridge
// does: the server's default --approval-timeout (2m) plus a margin, so the
// server's own "approval timed out" answer arrives instead of a client error.
const (
	defaultApprovalWait = 130 * time.Second
	// waitHintDelay is how long a call may take before a terminal user is told
	// that the command is still waiting.
	waitHintDelay = 3 * time.Second
	// timeoutEnv is the environment form of --timeout.
	timeoutEnv = "RGT_VAULT_TIMEOUT"
)

// waitHintAfter is a variable so tests need not wait 3 s.
var waitHintAfter = waitHintDelay

// addWaitFlag registers --timeout on a command that can wait for approval.
func addWaitFlag(cmd *cobra.Command, d *time.Duration) {
	cmd.Flags().DurationVar(d, "timeout", 0,
		"how long to wait for the server's answer, including a human's approval (env "+timeoutEnv+"; default "+defaultApprovalWait.String()+")")
}

// resolveWait picks the wait: --timeout, else $RGT_VAULT_TIMEOUT, else the
// default. A zero or negative value is an error, never "wait forever".
func resolveWait(flagVal time.Duration, flagSet bool, env string) (time.Duration, error) {
	switch {
	case flagSet:
		if flagVal <= 0 {
			return 0, errors.New("--timeout must be a positive duration, e.g. 5m")
		}
		return flagVal, nil
	case strings.TrimSpace(env) != "":
		d, err := time.ParseDuration(strings.TrimSpace(env))
		if err != nil || d <= 0 {
			return 0, fmt.Errorf("%s=%q: want a positive duration, e.g. 5m", timeoutEnv, env)
		}
		return d, nil
	}
	return defaultApprovalWait, nil
}

// waitFor makes this invocation approval-aware: it sets the client deadline
// and, when stderr is a terminal and the call takes longer than a few seconds,
// prints one line saying the command is still waiting. The returned function
// stops the hint.
func (c *cli) waitFor(cmd *cobra.Command, flagVal time.Duration) (func(), error) {
	d, err := resolveWait(flagVal, cmd.Flags().Changed("timeout"), os.Getenv(timeoutEnv))
	if err != nil {
		return nil, err
	}
	c.client.Timeout = d
	stderr := cmd.ErrOrStderr()
	f, ok := stderr.(*os.File)
	if !ok || !isTerminal(f) {
		return func() {}, nil
	}
	t := time.AfterFunc(waitHintAfter, func() {
		fmt.Fprintf(stderr, "still waiting for the server (an operator may have to approve; gives up after %s, Ctrl-C cancels)\n", d)
	})
	return func() { t.Stop() }, nil
}

// timeoutHint adds the wait and the way to change it to a client timeout.
func (c *cli) timeoutHint(err error) error {
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return fmt.Errorf("%w; no answer within %s (--timeout or %s changes the wait)", err, c.client.Timeout, timeoutEnv)
	}
	return err
}
