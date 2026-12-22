package tui

import (
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

// In a narrow window every key hint and the whole destination stay visible.
func TestNarrowWindowKeepsHintsAndDestination(t *testing.T) {
	f := &fakeApprover{reqs: []PendingRequest{{RequestID: "r1", Agent: "triage-agent", Namespace: "workspace", SecretName: "MAIL_READ",
		Purpose: "phish-triage", Action: "use", UseAction: "http_get_with_auth", Destination: "attacker.demo.localhost:44321"}}}
	m := New(f, "workspace").OnRequests()
	if m.mode != modeRequests || m.Init() == nil {
		t.Fatal("OnRequests does not open the requests view")
	}
	var tm tea.Model = m
	for _, msg := range []tea.Msg{tea.WindowSizeMsg{Width: 76, Height: 30}, loadedMsg{serverOK: true}, requestsLoadedMsg{gen: m.reqGen, reqs: f.reqs}} {
		tm, _ = tm.Update(msg)
	}
	view := tm.View()
	if !strings.Contains(view, "-> attacker.demo.localhost:44321") {
		t.Errorf("destination missing:\n%s", view)
	}
	tm, _ = tm.Update(tea.KeyMsg{Type: tea.KeyTab})
	dash := tm.View()
	for _, hint := range []string{"[P] freeze vault", "[tab] requests", "[q] quit"} {
		if !strings.Contains(dash, hint) {
			t.Errorf("hint %q missing:\n%s", hint, dash)
		}
	}
	for _, line := range strings.Split(view+"\n"+dash, "\n") {
		if lipgloss.Width(strings.TrimRight(line, " ")) > 76 && !strings.Contains(line, "PURPOSE") && !strings.Contains(line, "phish-triage") {
			t.Errorf("line is cut off at 76 columns: %q", line)
		}
	}
}

func TestJoinWrappedUnknownWidth(t *testing.T) {
	if got := joinWrapped([]string{"a", "b", "c"}, 0); got != "a | b | c" {
		t.Errorf("got %q", got)
	}
}
