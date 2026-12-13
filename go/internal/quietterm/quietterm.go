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
// "os", so it is ready as soon as os is, long before bubbletea (which needs lipgloss, termenv and
// dozens of other packages first), and its path sorts early. The operative conditions are exactly
// those two: it imports nothing but os, and no TUI library sorts before it among the packages that
// are ready at that moment. (An earlier version of this comment said the module path has to sort
// before "github.com/charmbracelet"; that is not required in practice: a renamed module path was
// observed to work.) Do not add imports to this package.
//
// The guard is TestQuietTermInitializesBeforeTheTUILibraries in cmd/rgt-vault: it builds the binary and
// reads GODEBUG=inittrace=1, so it needs no terminal, no timing and runs on every platform. The pty test
// TestNonTUICommandsStartFastOnSilentTerminal checks the user-visible result on Linux.
//
// Importing this package anywhere else leaves TERM=dumb for the WHOLE process (every child process
// inherits it, and the TUI would run without colours) unless the importer calls Restore() from its own
// init(), which runs after all of its imports. cmd/rgt-vault is the only importer.
//
// bubbletea v2 has no init() query; once the module moves to it this package can be deleted.
//
// The TUI itself still wants the terminal's real background colour: use tui.DetectBackground() before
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
