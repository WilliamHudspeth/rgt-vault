package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/approval"
)

// pendingRequest is one entry of GET /v1/requests.
type pendingRequest struct {
	ID         string  `json:"request_id"`
	Agent      string  `json:"agent"`
	Namespace  string  `json:"namespace"`
	SecretName string  `json:"secret_name"`
	Purpose    string  `json:"purpose"`
	Action     string  `json:"action"`
	Require2FA bool    `json:"require_2fa"`
	CreatedAt  float64 `json:"created_at"`
	// UseAction and Destination (RGT-543): for a request made through an
	// action, its name and the validated host:port the secret will be sent to
	// (computed by the server; "<invalid>" when the action will be refused).
	// Empty for a plain lease, set, rotate and revoke.
	UseAction   string `json:"use_action,omitempty"`
	Destination string `json:"destination,omitempty"`
	// RequesterTokenID and RequesterAgent (RGT-510): the authenticated
	// identity that made the request (the agent name above is what the
	// request states; in legacy shared-token mode it is self-asserted).
	// ExpiresIn is the seconds left before the request is auto-denied.
	RequesterTokenID string   `json:"requester_token_id,omitempty"`
	RequesterAgent   string   `json:"requester_agent,omitempty"`
	ExpiresIn        *float64 `json:"expires_in,omitempty"`
	// Decoy: the secret named is a honeytoken. Shown to the operator only;
	// the agent that asked sees nothing different (RGT-548).
	Decoy bool `json:"decoy,omitempty"`
	// DecoyUnknown: the server could not tell (shown as DECOY? to the operator).
	DecoyUnknown bool `json:"decoy_unknown,omitempty"`
}

func (c *cli) fetchRequests() ([]pendingRequest, error) {
	body, status, err := c.do(http.MethodGet, c.host+"/v1/requests", nil)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, c.apiErr("requests list", status, body)
	}
	var resp struct {
		Requests []pendingRequest `json:"requests"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("parsing response: %w", err)
	}
	return resp.Requests, nil
}

// runRequestsList prints the pending approval requests, oldest first, one
// per line: id, agent, namespace/secret, action, purpose, 2fa, created.
// Every field is server text (an agent chose the purpose), so all of it
// goes through safeText.
func (c *cli) runRequestsList(stderr io.Writer) error {
	reqs, err := c.fetchRequests()
	if err != nil {
		return err
	}
	if len(reqs) == 0 {
		fmt.Fprintln(stderr, "No pending requests.")
		return nil
	}
	return c.runRequestsListTo(reqs)
}

// runRequestsListTo prints reqs in the list format.
func (c *cli) runRequestsListTo(reqs []pendingRequest) error {
	for _, r := range reqs {
		twoFA := "no"
		if r.Require2FA {
			twoFA = "2fa"
		}
		created := ""
		if r.CreatedAt > 0 {
			created = time.Unix(int64(r.CreatedAt), 0).UTC().Format(time.RFC3339)
		}
		fmt.Fprintf(c.stdout, "%s\t%s\t%s/%s\t%s\t%s\t%s\t%s",
			safeText(r.ID, maxIDCol), safeText(r.Agent, maxNameCol),
			safeText(r.Namespace, maxNameCol), safeText(r.SecretName, maxNameCol),
			safeText(r.Action, maxNameCol), safeText(r.Purpose, maxDescCol), twoFA, created)
		// Only an HTTP action adds a column, so the list of every other
		// request keeps the shape scripts parse.
		if r.Destination != "" {
			fmt.Fprintf(c.stdout, "\t%s", destinationSummary(r))
		}
		switch {
		case r.Decoy:
			fmt.Fprint(c.stdout, "\tDECOY")
		case r.DecoyUnknown:
			fmt.Fprint(c.stdout, "\tDECOY?")
		}
		fmt.Fprintln(c.stdout)
	}
	return nil
}

const maxIDCol = 64

// destinationSummary is "action -> host:port" (or just the action) for the
// list: the server's words, encoded for the terminal.
func destinationSummary(r pendingRequest) string {
	out := safeText(r.UseAction, maxNameCol)
	if r.Destination != "" {
		out += " -> " + safeText(r.Destination, maxDestCol)
	}
	return out
}

const maxDestCol = 270

// onlyPending resolves --latest. It is a convenience for a person at a
// terminal, and it never acts on a request the person has not looked at:
//
//   - it needs a terminal (without one, pass the request id);
//   - it needs exactly one pending request (none, or several: it lists them and
//     refuses), because a request vanishes when its client gives up and another
//     can take its place;
//   - it shows who asks for what and waits for an explicit "y" before it
//     approves or denies THAT id (never "the newest one at the time of the
//     keypress").
func (c *cli) onlyPending(verb string, stderr io.Writer) (pendingRequest, error) {
	if !term.isTerminal(c.stdin) {
		return pendingRequest{}, errors.New("--latest asks you to confirm the request and needs a terminal: pass the request id instead (rgt-vault requests list)")
	}
	reqs, err := c.fetchRequests()
	if err != nil {
		return pendingRequest{}, err
	}
	switch len(reqs) {
	case 0:
		return pendingRequest{}, errors.New("--latest: there is no pending request")
	case 1:
	default:
		_ = c.runRequestsListTo(reqs)
		return pendingRequest{}, fmt.Errorf("--latest needs exactly one pending request but there are %d (listed above): pass the request id", len(reqs))
	}
	r := reqs[0]
	waiting := ""
	if r.CreatedAt > 0 {
		waiting = time.Since(time.Unix(int64(r.CreatedAt), 0)).Round(time.Second).String()
	}
	twoFA := "no"
	if r.Require2FA {
		twoFA = "yes (you will be asked for the code)"
	}
	fmt.Fprintf(stderr, "Request %s\n  agent:        %s\n", safeText(r.ID, maxIDCol), safeText(r.Agent, maxNameCol))
	// RGT-510: who really made it (token id and identity from the server's
	// authentication, not the name the request states).
	if r.RequesterTokenID != "" {
		agent := "unknown" // legacy shared-token mode: the server has no agent for it
		if r.RequesterAgent != "" {
			agent = safeText(r.RequesterAgent, maxNameCol)
		}
		fmt.Fprintf(stderr, "  requested by: token %s (agent: %s)\n", safeText(r.RequesterTokenID, maxNameCol), agent)
	}
	fmt.Fprintf(stderr, "  secret:       %s/%s\n  action:       %s\n",
		safeText(r.Namespace, maxNameCol), safeText(r.SecretName, maxNameCol), safeText(r.Action, maxNameCol))
	// RGT-543: where the secret will be sent, as the server validated it.
	if r.UseAction != "" {
		fmt.Fprintf(stderr, "  runs:         %s\n", safeText(r.UseAction, maxNameCol))
	}
	switch r.Destination {
	case "":
	case approval.DestinationInvalid:
		fmt.Fprintln(stderr, "  destination:  <invalid> (the URL cannot be used: the action will be refused)")
	case approval.DestinationUnknown:
		fmt.Fprintln(stderr, "  destination:  <unknown> (this action does not report where it sends the secret; treat it with suspicion)")
	default:
		fmt.Fprintf(stderr, "  destination:  %s (host and port only; the path and query are not shown)\n", safeText(r.Destination, maxDestCol))
	}
	fmt.Fprintf(stderr, "  purpose:      %s\n  2FA:          %s\n  waiting:      %s\n",
		safeText(r.Purpose, maxDescCol), twoFA, waiting)
	if r.ExpiresIn != nil {
		fmt.Fprintf(stderr, "  expires in:   %s (then it is denied)\n", (time.Duration(*r.ExpiresIn) * time.Second).String())
	}
	if r.DecoyUnknown {
		fmt.Fprintln(stderr, "  DECOY?:       the server could not check whether this name is a honeytoken; treat it with suspicion")
	}
	if r.Decoy {
		fmt.Fprintln(stderr, "  DECOY:        this name is a honeytoken (the alarm has already been raised); approving cannot store or revoke anything")
	}
	ans, err := term.readLine(c.context(), c.stdin, stderr, strings.ToUpper(verb[:1])+verb[1:]+" this request? [y/N] ")
	if err != nil {
		if errors.Is(err, errPromptCancelled) {
			return pendingRequest{}, err
		}
		return pendingRequest{}, fmt.Errorf("reading the answer: %w", err)
	}
	if a := strings.ToLower(strings.TrimSpace(ans)); a != "y" && a != "yes" {
		return pendingRequest{}, errors.New("not confirmed; nothing was changed")
	}
	return r, nil
}

// runRequestsApprove approves request id. totpCode is "" when the user did
// not pass --totp-code; the code is then asked for, without echo, when the
// request needs a second factor and stdin is a terminal. The body carries
// only totp_code: never an "operator" name (the server takes the approver
// from the token and refuses a different name).
func (c *cli) runRequestsApprove(id, totpCode string, stderr io.Writer) error {
	if id == "" {
		return errors.New("request id must not be empty")
	}
	if totpCode == "" {
		reqs, err := c.fetchRequests()
		if err != nil {
			return err
		}
		for _, r := range reqs {
			if r.ID == id && r.Require2FA {
				if totpCode, err = c.askTOTP(r, stderr); err != nil {
					return err
				}
				break
			}
		}
	}
	reqBody := struct {
		TOTPCode string `json:"totp_code,omitempty"`
	}{TOTPCode: strings.TrimSpace(totpCode)}
	body, status, err := c.do(http.MethodPost, c.host+"/v1/requests/"+url.PathEscape(id)+"/approve", reqBody)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return c.apiErr("approve", status, body)
	}
	fmt.Fprintf(c.stdout, "Request %s approved.\n", safeText(id, maxIDCol))
	return nil
}

// runRequestsDeny denies request id; an empty reason lets the server use its
// default. No "operator" name is sent (see runRequestsApprove).
func (c *cli) runRequestsDeny(id, reason string) error {
	if id == "" {
		return errors.New("request id must not be empty")
	}
	reqBody := struct {
		Reason string `json:"reason,omitempty"`
	}{Reason: reason}
	body, status, err := c.do(http.MethodPost, c.host+"/v1/requests/"+url.PathEscape(id)+"/deny", reqBody)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return c.apiErr("deny", status, body)
	}
	fmt.Fprintf(c.stdout, "Request %s denied.\n", safeText(id, maxIDCol))
	return nil
}

func (c *cli) askTOTP(r pendingRequest, stderr io.Writer) (string, error) {
	if !term.isTerminal(c.stdin) {
		return "", fmt.Errorf("request %s needs a TOTP code and stdin is not a terminal: run this on a terminal, or pass --totp-code CODE (visible to other users in the process list)", safeText(r.ID, maxIDCol))
	}
	prompt := fmt.Sprintf("TOTP code to approve %s/%s for %s: ",
		safeText(r.Namespace, maxNameCol), safeText(r.SecretName, maxNameCol), safeText(r.Agent, maxNameCol))
	code, err := term.readSecret(c.context(), c.stdin, stderr, prompt)
	if err != nil {
		if errors.Is(err, errPromptCancelled) {
			return "", err
		}
		return "", fmt.Errorf("reading the TOTP code: %w", err)
	}
	if strings.TrimSpace(code) == "" {
		return "", errors.New("no TOTP code entered")
	}
	return code, nil
}

func newRequestsCmd(newOperatorCLI func() *cli) *cobra.Command {
	root := &cobra.Command{
		Use:   "requests",
		Short: "List, approve or deny pending approval requests (operator)",
		Long: "Work the approval queue of a server started with --require-approval. These commands need an\n" +
			"operator token: --token, $RGT_VAULT_TOKEN, $RGT_VAULT_TOKEN_FILE, or the operator.token that\n" +
			"`rgt-vault init` wrote under ~/.config/rgt-vault.",
	}
	root.AddCommand(&cobra.Command{
		Use:   "list",
		Short: "List the pending requests (id, agent, secret, action, purpose, 2fa, created)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return newOperatorCLI().runRequestsList(cmd.ErrOrStderr())
		},
	})
	var totpCode string
	var approveLatest, denyLatest bool
	approve := &cobra.Command{
		Use:   "approve <id> | --latest [--totp-code CODE]",
		Short: "Approve a pending request (asks for the TOTP code when it needs one)",
		Long: "Approve a pending request. When the request needs a second factor, the code is asked for on the\n" +
			"terminal without echo; with no terminal on stdin the command refuses unless --totp-code is given.\n" +
			"The code is single-use and the approver is the token's agent (no operator name is sent).\n" +
			"--latest (terminal only) shows the one pending request and asks y/N before it approves that id;\n" +
			"it refuses unless exactly one request is pending (so it never picks between two). Scripts pass the id.",
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c := newOperatorCLI()
			id, err := requestIDArg(c, cmd, args, approveLatest, "approve")
			if err != nil {
				return err
			}
			return c.runRequestsApprove(id, totpCode, cmd.ErrOrStderr())
		},
	}
	approve.Flags().BoolVar(&approveLatest, "latest", false, "terminal only: show the one pending request and act on it after a y/N (refuses unless exactly one is pending)")
	approve.Flags().StringVar(&totpCode, "totp-code", "", "TOTP code, for scripts. VISIBLE in the process list (ps) and shell history: on a terminal, leave it out and type the code at the prompt")
	var reason string
	deny := &cobra.Command{
		Use:   "deny <id> | --latest [--reason TEXT]",
		Short: "Deny a pending request",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c := newOperatorCLI()
			id, err := requestIDArg(c, cmd, args, denyLatest, "deny")
			if err != nil {
				return err
			}
			return c.runRequestsDeny(id, reason)
		},
	}
	deny.Flags().BoolVar(&denyLatest, "latest", false, "terminal only: show the one pending request and act on it after a y/N (refuses unless exactly one is pending)")
	deny.Flags().StringVar(&reason, "reason", "", "reason shown to the requester (default: \"denied by operator\")")
	root.AddCommand(approve, deny)
	return root
}

// requestIDArg returns the id to act on: the argument, or with --latest the
// only pending request. An id together with --latest, or neither, is an error.
func requestIDArg(c *cli, cmd *cobra.Command, args []string, latest bool, verb string) (string, error) {
	switch {
	case latest && len(args) > 0:
		return "", errors.New("give a request id or --latest, not both")
	case latest:
		r, err := c.onlyPending(verb, cmd.ErrOrStderr())
		return r.ID, err
	case len(args) == 0:
		return "", errors.New("give a request id (rgt-vault requests list) or --latest")
	}
	return args[0], nil
}
