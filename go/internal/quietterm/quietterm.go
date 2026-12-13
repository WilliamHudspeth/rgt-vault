// Package quietterm keeps the TUI's libraries from querying the terminal at program start (RGT-554).
//
// bubbletea v1 has an init() that calls lipgloss.HasDarkBackground(). On a terminal stdout that makes
// termenv write an OSC 11 (background colour) and a cursor-position request and wait up to
// termenv.OSCTimeout (5 s) for the answer. A terminal that answers neither (some embedded terminals
// and CI pseudo-terminals) then delayed EVERY command, even `version`, because the CLI links the TUI.
//
// termenv skips the query when TERM starts with "dumb". Import this package for its side effect,
//
//	import _ "github.com/WilliamHudspeth/rgt-vault/go/internal/quietterm"
//
// and its init() sets TERM=dumb before bubbletea's init() runs; the importing package calls Restore()
// from its own init() (which runs after every import's init) to put TERM back.
//
// Why this orders correctly: the Go spec initialises packages one at a time, each time taking the
// first package, sorted by import path, whose imports are all initialised. This package imports only
// "os", and its path sorts before "github.com/charmbracelet/..." ('W' < 'c'), so it runs as soon as
// os is ready, before bubbletea, lipgloss or termenv. If the module path is ever renamed so that it no
// longer sorts first, the pty test in cmd/rgt-vault (TestNonTUICommandsStartFastOnSilentTerminal)
// fails; do not "fix" it by loosening the test.
//
// The TUI itself still wants the terminal's real background colour: use DetectBackground() before
// starting the Bubble Tea program.
package quietterm

import "os"

var (
	savedTerm  string
	hadTerm    bool
	restoreRan bool
)

func init() {
	savedTerm, hadTerm = os.LookupEnv("TERM")
	_ = os.Setenv("TERM", "dumb")
}

// Restore puts TERM back to the value it had at process start. It is idempotent.
func Restore() {
	if restoreRan {
		return
	}
	restoreRan = true
	if hadTerm {
		_ = os.Setenv("TERM", savedTerm)
	} else {
		_ = os.Unsetenv("TERM")
	}
}
