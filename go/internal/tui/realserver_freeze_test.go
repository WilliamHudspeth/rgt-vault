package tui_test

import (
	"net/http"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/tui"
)

// Against the real router: P + y creates the server's freeze file and the
// vault refuses agent calls; the header shows FROZEN after the reload.
func TestRealServer_FreezeKey(t *testing.T) {
	e := startReal(t)
	c := tui.NewHTTPClient(e.url, e.agentTok) // agent token with audit scope
	if st, err := c.FreezeStatus(); err != nil || st.Frozen || !st.Known || st.FreezeFile != e.freezeFile {
		t.Fatalf("state before: %+v %v", st, err)
	}
	var m tea.Model = tui.New(c, "default")
	m, _ = m.Update(m.Init()().(tea.BatchMsg)[0]()) // the initial load
	m, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("P")})
	m, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("y")})
	m, _ = m.Update(cmd())
	if !strings.Contains(m.View(), "VAULT FROZEN") {
		t.Fatalf("view after P y:\n%s", m.View())
	}
	if code, _ := e.raw(t, http.MethodGet, "/v1/secrets?namespace=default", e.agentTok, nil); code != http.StatusServiceUnavailable {
		t.Fatalf("list after the freeze: %d", code)
	}
	m, _ = m.Update(m.Init()().(tea.BatchMsg)[0]())
	if !strings.Contains(m.View(), "[FROZEN]") {
		t.Fatalf("header:\n%s", m.View())
	}
}
