package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/logging"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/mcp"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/transport"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/tui"
)

// runMCP serves MCP on in/out. out is the protocol channel; backend error
// details go to errOut (the command's stderr), never to out.
func runMCP(host string, rt http.RoundTripper, token, agent string, in io.Reader, out, errOut io.Writer) error {
	s := mcp.NewServer(host, token)
	s.SetTransport(rt)
	if err := s.SetAgent(agent); err != nil {
		return fmt.Errorf("agent label (--agent / RGT_VAULT_MCP_AGENT): %w", err)
	}
	// errOut, never out: stdout is the protocol channel. The hardened logger
	// scrubs credentials and encodes control characters in every line.
	lg, err := logging.New(logging.WithWriter(errOut), logging.WithFormat(logging.FormatText), logging.WithComponent("mcp"))
	if err != nil {
		return err
	}
	s.SetLogger(lg)
	return s.Serve(in, out)
}

func runTUI(host string, rt http.RoundTripper, token, namespace string, requests bool) error {
	client := tui.NewHTTPClient(host, token)
	client.SetTransport(rt)
	tui.DetectBackground()
	m := tui.New(client, namespace)
	if requests {
		m = m.OnRequests()
	}
	p := tea.NewProgram(m, tea.WithAltScreen())
	_, err := p.Run()
	return err
}

func runStatus(host string, rt http.RoundTripper, out io.Writer) error {
	return runStatusToken(host, rt, out, "")
}

// runStatusToken asks /healthz whether the server is up. With a token that
// has the audit or operator scope it also prints the kill switch state
// (RGT-540: "frozen" in the authenticated detail).
func runStatusToken(host string, rt http.RoundTripper, out io.Writer, token string) error {
	client := &http.Client{Timeout: 5 * time.Second, Transport: rt, CheckRedirect: transport.NoRedirect}
	req, err := http.NewRequest(http.MethodGet, host+"/healthz", nil)
	if err != nil {
		return fmt.Errorf("health check: %w", err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		fmt.Fprintf(out, "Server unreachable: %s\n", host)
		return fmt.Errorf("health check: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		fmt.Fprintf(out, "Server OK: %s\n", host)
		var detail struct {
			Frozen     *bool  `json:"frozen"`
			FreezeFile string `json:"freeze_file"`
		}
		_ = json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&detail)
		switch {
		case detail.Frozen == nil:
			fmt.Fprintln(out, "Frozen: unknown (needs an audit or operator token)")
		case *detail.Frozen:
			fmt.Fprintln(out, "Frozen: true (every vault operation is refused)")
		default:
			fmt.Fprintln(out, "Frozen: false")
		}
		if detail.FreezeFile != "" {
			fmt.Fprintf(out, "Freeze file: %q\n", detail.FreezeFile)
		}
		return nil
	}
	fmt.Fprintf(out, "Server unreachable: %s (HTTP %d)\n", host, resp.StatusCode)
	return fmt.Errorf("unexpected status: %d", resp.StatusCode)
}
