package tui

import (
	"errors"
	"io/fs"
	"net/http"
	"os"

	tea "github.com/charmbracelet/bubbletea"
)

// FreezeStatus is the kill switch state the server reports on the
// authenticated /healthz (RGT-540).
type FreezeStatus struct {
	// Known is false when the token cannot see the detail (agent scope) or
	// the server is older than RGT-540.
	Known  bool
	Frozen bool
	// FreezeFile is the server's --freeze-file ("" = none configured).
	FreezeFile string
}

// FreezeClient is implemented by clients that can read the freeze state.
type FreezeClient interface {
	FreezeStatus() (FreezeStatus, error)
}

// FreezeStatus reads "frozen" and "freeze_file" from GET /healthz.
func (c *HTTPClient) FreezeStatus() (FreezeStatus, error) {
	var res struct {
		Frozen     *bool  `json:"frozen"`
		FreezeFile string `json:"freeze_file"`
	}
	if err := c.request("health", http.MethodGet, "/healthz", nil, c.token, nil, &res); err != nil {
		return FreezeStatus{}, err
	}
	if res.Frozen == nil {
		return FreezeStatus{}, nil
	}
	return FreezeStatus{Known: true, Frozen: *res.Frozen, FreezeFile: res.FreezeFile}, nil
}

// freezeHint is shown when the TUI cannot freeze the vault itself.
const freezeHint = "to freeze: start serve with --freeze-file PATH and create that file, or send SIGUSR1 to the serve process (Unix)"

type frozenMsg struct{ status string }

// createFreezeFile creates path exclusively (0600). An existing file (or
// symlink) is left alone: the vault is then frozen already.
func createFreezeFile(path string) (created bool, err error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, fs.ErrExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	_, werr := f.WriteString("frozen by rgt-vault tui\n")
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	return true, werr
}

// freezeCmd asks the server where its freeze file is, creates it, and
// checks that the server now reports itself frozen (the file only works
// when the TUI runs on the server's host).
func (m Model) freezeCmd() tea.Cmd {
	fc, _ := m.client.(FreezeClient)
	create := m.createFreeze
	if create == nil {
		create = createFreezeFile
	}
	return func() tea.Msg {
		if fc == nil {
			return frozenMsg{freezeHint}
		}
		st, err := fc.FreezeStatus()
		if err != nil {
			return frozenMsg{"freeze: cannot read the server state (" + errText(err) + "); " + freezeHint}
		}
		if st.Known && st.Frozen {
			return frozenMsg{"the vault is already frozen"}
		}
		if !st.Known {
			return frozenMsg{"freeze: this token cannot see the freeze state (use an operator token); " + freezeHint}
		}
		if st.FreezeFile == "" {
			return frozenMsg{"freeze: the server has no --freeze-file; " + freezeHint}
		}
		if _, err := create(st.FreezeFile); err != nil {
			return frozenMsg{"freeze: cannot create " + st.FreezeFile + ": " + errText(err) + "; " + freezeHint}
		}
		after, err := fc.FreezeStatus()
		if err != nil || !after.Frozen {
			return frozenMsg{"created " + st.FreezeFile + " but the server does not report frozen: run the TUI on the server's host, or send SIGUSR1 to serve"}
		}
		return frozenMsg{"VAULT FROZEN: every vault operation is refused. Delete " + st.FreezeFile + " to unfreeze"}
	}
}
