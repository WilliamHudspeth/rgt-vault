package server

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/providers"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/secfile"
)

// RGT-545: a master rotation that finds the key lock held by another
// process answers 409 KeyLockedError with an actionable text (not a bare 500
// "internal server error"), names no path, and changes nothing.
func TestRotateMasterKeyLockedIs409(t *testing.T) {
	if testing.Short() {
		t.Skip("waits for the provider's 5 s lock bound")
	}
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil { // umask 002 makes it group-writable
		t.Fatal(err)
	}
	keys := filepath.Join(root, "keys")
	if err := os.Mkdir(keys, 0o700); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(keys, "master.key")
	prov, err := NewProviderWith(ProviderFile, ProviderOptions{MasterKeyFile: keyPath})
	if err != nil {
		t.Fatal(err)
	}
	e := newEnv(t, envOpts{provider: prov})
	e.set("default", "k", "v", nil)
	before, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}

	unlock, err := secfile.Lock(providers.LockPath(keyPath)) // "another process"
	if err != nil {
		t.Fatal(err)
	}
	code, m, rec := e.call("POST", "/v1/rotate", e.agentTok, map[string]any{"target": "master"})
	unlock()
	if code != http.StatusConflict || m["error"] != "KeyLockedError" {
		t.Fatalf("rotate with the key locked: %d %s", code, rec.Body.String())
	}
	detail, _ := m["detail"].(string)
	if !strings.Contains(detail, "another rgt-vault process holds the master key lock") || !strings.Contains(detail, "try again later") {
		t.Errorf("no actionable text: %q", detail)
	}
	if strings.Contains(rec.Body.String(), keys) || strings.Contains(rec.Body.String(), ".lock") {
		t.Errorf("the reply names a path: %s", rec.Body.String())
	}
	if m["incident_id"] == "" || m["incident_id"] == nil {
		t.Error("no incident id")
	}
	if after, _ := os.ReadFile(keyPath); string(after) != string(before) {
		t.Error("a refused rotation changed the key")
	}
	// Once the lock is free the same request works.
	if code, m, rec := e.call("POST", "/v1/rotate", e.agentTok, map[string]any{"target": "master"}); code != http.StatusOK {
		t.Fatalf("rotate after the lock was released: %d %v %s", code, m, rec.Body.String())
	}
}
