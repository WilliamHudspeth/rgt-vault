//go:build unix

package servecmd

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/auth"
)

// RGT-540 end to end through `serve`: the freeze file, SIGUSR1/SIGUSR2 and
// their precedence, the authenticated /healthz "frozen" field, the --hook
// log mode and the policy ttl warning.
func TestServeFreezeFileAndSignals(t *testing.T) {
	dir := t.TempDir()
	store := filepath.Join(dir, "tokens.json")
	freeze := filepath.Join(dir, "freeze")
	policy := filepath.Join(dir, "policy.yaml")
	if err := os.WriteFile(policy, []byte("rules:\n  - {effect: allow, agent: \"*\", namespace: \"*\", purpose: \"*\", action: \"*\", ttl: 30}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	st := auth.OpenStore(store)
	agent, _, err := st.Mint(auth.MintOptions{Agent: "bot", Scopes: []auth.Scope{auth.ScopeAgent}})
	if err != nil {
		t.Fatal(err)
	}
	op, _, err := st.Mint(auth.MintOptions{Agent: "ops", Scopes: []auth.Scope{auth.ScopeOperator}})
	if err != nil {
		t.Fatal(err)
	}
	e := map[string]string{"RGT_VAULT_DB": filepath.Join(dir, "vault", "vault.db"), "RGT_VAULT_TOKEN_STORE": store,
		"RGT_VAULT_POLICY": policy}
	logs := &syncBuf{}
	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan string, 1)
	done := make(chan error, 1)
	go func() {
		done <- execute(ctx, []string{"--port", "0", "--hook", "log", "--freeze-file", freeze}, Env{
			Getenv: env(e), Logger: log.New(logs, "", 0), FreezePoll: 10 * time.Millisecond,
			Ready: func(a string) { ready <- a },
		})
	}()
	var addr string
	select {
	case addr = <-ready:
	case err := <-done:
		t.Fatalf("serve exited early: %v\n%s", err, logs)
	case <-time.After(15 * time.Second):
		t.Fatal("server did not start")
	}
	t.Cleanup(func() {
		cancel()
		<-done
	})
	for _, want := range []string{"Hook: log", "Kill switch: create " + freeze, "ttl is ignored by the Go server"} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("log lacks %q:\n%s", want, logs)
		}
	}
	list := func() int {
		req, _ := http.NewRequest("GET", "http://"+addr+"/v1/secrets?namespace=x", nil)
		req.Header.Set("Authorization", "Bearer "+agent)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	frozen := func() any {
		req, _ := http.NewRequest("GET", "http://"+addr+"/healthz", nil)
		req.Header.Set("Authorization", "Bearer "+op)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var m map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&m)
		return m["frozen"]
	}
	waitFor := func(what string, cond func() bool) {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for !cond() {
			if time.Now().After(deadline) {
				t.Fatalf("timed out: %s\n%s", what, logs)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	signal := func(s syscall.Signal) {
		t.Helper()
		if err := syscall.Kill(os.Getpid(), s); err != nil {
			t.Fatal(err)
		}
	}
	if list() != 200 || frozen() != false {
		t.Fatal("not serving at start")
	}

	signal(syscall.SIGUSR1)
	waitFor("SIGUSR1 freezes", func() bool { return list() == 503 && frozen() == true })
	signal(syscall.SIGUSR2)
	waitFor("SIGUSR2 unfreezes", func() bool { return list() == 200 && frozen() == false })

	if err := os.WriteFile(freeze, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if list() != 503 || frozen() != true {
		t.Fatal("the freeze file did not freeze")
	}
	signal(syscall.SIGUSR2)
	waitFor("refusal logged", func() bool { return strings.Contains(logs.String(), "USR2 signal ignored") })
	if list() != 503 {
		t.Fatal("SIGUSR2 lifted the freeze the file asserts")
	}
	if err := os.Remove(freeze); err != nil {
		t.Fatal(err)
	}
	if list() != 200 {
		t.Fatal("removing the freeze file did not restore service")
	}
	waitFor("transitions logged", func() bool {
		return strings.Count(logs.String(), "VAULT FROZEN") == 2 && strings.Count(logs.String(), "vault unfrozen") == 2
	})
}
