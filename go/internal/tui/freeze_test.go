package tui

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type fakeFreezeClient struct {
	fakeClient
	states  []FreezeStatus // returned in order; the last one repeats
	err     error
	created []string
}

func (f *fakeFreezeClient) FreezeStatus() (FreezeStatus, error) {
	if f.err != nil {
		return FreezeStatus{}, f.err
	}
	s := f.states[0]
	if len(f.states) > 1 {
		f.states = f.states[1:]
	}
	return s, nil
}

// pressFreeze presses P, then answer, and runs the resulting command.
func pressFreeze(t *testing.T, m Model, answer string) (Model, string) {
	t.Helper()
	m, _ = step(m, key("P"))
	if m.mode != modeFreezeConfirm || !strings.Contains(m.View(), "Freeze the vault?") {
		t.Fatalf("P did not ask for confirmation: mode %v\n%s", m.mode, m.View())
	}
	m, cmd := step(m, key(answer))
	if answer != "y" {
		if cmd != nil {
			t.Fatal("a cancelled freeze ran a command")
		}
		return m, m.status
	}
	msg, ok := runCmd(t, cmd).(frozenMsg)
	if !ok {
		t.Fatal("y did not run the freeze")
	}
	m, _ = step(m, msg)
	return m, m.status
}

func TestFreezeKey(t *testing.T) {
	loaded := func(c Client) Model {
		m := New(c, "default")
		m, _ = step(m, loadedMsg{serverOK: true, auditValid: true})
		return m
	}
	file := filepath.Join(t.TempDir(), "freeze")
	f := &fakeFreezeClient{states: []FreezeStatus{{Known: true, FreezeFile: file}, {Known: true, Frozen: true, FreezeFile: file}}}
	m := loaded(f)
	if _, st := pressFreeze(t, m, "n"); st != "freeze cancelled" {
		t.Fatalf("cancel: %q", st)
	}
	if _, err := os.Stat(file); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a cancelled freeze created the file")
	}
	if _, st := pressFreeze(t, m, "y"); !strings.HasPrefix(st, "VAULT FROZEN") || !strings.Contains(st, file) {
		t.Fatalf("freeze: %q", st)
	}
	if fi, err := os.Lstat(file); err != nil || (fi.Mode().Perm()&0o077 != 0 && os.PathSeparator == '/') {
		t.Fatalf("freeze file: %v %v", fi, err)
	}

	cases := []struct {
		name string
		c    Client
		want string
	}{
		{"no freeze support", &fakeClient{}, "SIGUSR1"},
		{"no freeze file", &fakeFreezeClient{states: []FreezeStatus{{Known: true}}}, "no --freeze-file"},
		{"agent token", &fakeFreezeClient{states: []FreezeStatus{{}}}, "operator token"},
		{"already frozen", &fakeFreezeClient{states: []FreezeStatus{{Known: true, Frozen: true}}}, "already frozen"},
		{"server error", &fakeFreezeClient{err: errors.New("boom")}, "cannot read the server state"},
		{"other host", &fakeFreezeClient{states: []FreezeStatus{{Known: true, FreezeFile: filepath.Join(t.TempDir(), "f2")}, {Known: true}}}, "does not report frozen"},
		{"cannot create", &fakeFreezeClient{states: []FreezeStatus{{Known: true, FreezeFile: filepath.Join(t.TempDir(), "no", "such", "dir")}}}, "cannot create"},
	}
	for _, c := range cases {
		if _, st := pressFreeze(t, loaded(c.c), "y"); !strings.Contains(st, c.want) {
			t.Errorf("%s: status %q, want %q", c.name, st, c.want)
		}
	}

	// The header shows the state the server reports.
	h := New(&fakeClient{}, "default")
	h, _ = step(h, loadedMsg{serverOK: true, auditValid: true, frozen: FreezeStatus{Known: true, Frozen: true}})
	if !strings.Contains(h.View(), "[FROZEN]") {
		t.Fatalf("header:\n%s", h.View())
	}
	h, _ = step(h, key("?"))
	if !strings.Contains(h.View(), "Freeze vault") {
		t.Fatalf("help:\n%s", h.View())
	}
}

// An existing freeze file is left alone (it may be a symlink an attacker
// planted: O_EXCL never follows it).
func TestCreateFreezeFileExclusive(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	link := filepath.Join(dir, "freeze")
	if err := os.Symlink(target, link); err != nil {
		t.Skip("no symlinks:", err)
	}
	created, err := createFreezeFile(link)
	if err != nil || created {
		t.Fatalf("existing symlink: %v %v", created, err)
	}
	if _, err := os.Stat(target); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the symlink target was created")
	}
}
