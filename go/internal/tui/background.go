package tui

import (
	"os"

	"github.com/charmbracelet/lipgloss"
)

// DetectBackground asks the terminal for its background colour and tells lipgloss. bubbletea's own
// init() used to do this at start-up of every command (RGT-554); now only the TUI pays for it, and it
// must run before the Bubble Tea program takes over the terminal.
func DetectBackground() {
	lipgloss.SetHasDarkBackground(lipgloss.NewRenderer(os.Stdout).HasDarkBackground())
}
