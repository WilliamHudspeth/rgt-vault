package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/captoken"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/secfile"
)

// privateDir is a temp directory that passes secfile's directory checks
// whatever the umask (a group-writable parent is refused for a key).
func privateDir(t *testing.T) string {
	t.Helper()
	d := t.TempDir()
	if err := os.Chmod(d, 0o700); err != nil {
		t.Fatal(err)
	}
	return d
}

// keygen runs `captoken keygen` into dir and returns (private, public).
func keygen(t *testing.T, dir, name string) (string, string) {
	t.Helper()
	priv, pub := filepath.Join(dir, name+".key"), filepath.Join(dir, name+".pub")
	code, out, stderr := runCLI(t, "", "captoken", "keygen", "--out-private", priv, "--out-public", pub)
	if code != 0 || !strings.Contains(out, "key id") {
		t.Fatalf("keygen: exit %d out %q err %q", code, out, stderr)
	}
	return priv, pub
}

// mint runs `captoken mint` and returns the token (stdout) and stderr.
func mint(t *testing.T, stdin string, args ...string) (string, string) {
	t.Helper()
	code, out, stderr := runCLI(t, stdin, append([]string{"captoken", "mint"}, args...)...)
	if code != 0 {
		t.Fatalf("mint %v: exit %d err %q", args, code, stderr)
	}
	if strings.Count(out, "\n") != 1 || !strings.HasSuffix(out, "\n") {
		t.Fatalf("mint stdout must be exactly the token and a newline: %q", out)
	}
	tok := strings.TrimSuffix(out, "\n")
	if strings.Contains(stderr, tok) {
		t.Fatal("mint wrote the token to stderr")
	}
	return tok, stderr
}

// serveWith starts `rgt-vault serve` on the env's vault with extra flags and
// returns the base URL, a token for agent "bot" and a stop function.
func serveWith(t *testing.T, e *vaultEnv, extra ...string) (string, string, func()) {
	t.Helper()
	store := filepath.Join(e.dir, "cfg", "tokens.json")
	if _, err := os.Stat(store); err != nil {
		if code, _, stderr := runCLI(t, "", e.args("init", "--token-store", store, "--operator-token-file", "-")...); code != 0 {
			t.Fatalf("init: %s", stderr)
		}
		botFile := filepath.Join(e.dir, "bot.token")
		if code, _, stderr := runCLI(t, "", "token", "mint", "--store", store, "--agent", "bot", "--out", botFile); code != 0 {
			t.Fatalf("token mint: %s", stderr)
		}
	}
	bot := strings.TrimSpace(string(mustRead(t, filepath.Join(e.dir, "bot.token"))))
	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan string, 1)
	done := make(chan int, 1)
	args := e.args(append([]string{"serve", "--port", "0", "--token-store", store}, extra...)...)
	go func() { done <- runServeForTest(ctx, args, ready) }()
	select {
	case addr := <-ready:
		return "http://" + addr, bot, func() { cancel(); <-done }
	case code := <-done:
		cancel()
		t.Fatalf("serve exited early: %d", code)
	}
	return "", "", nil
}

// execute posts one capability call and returns the status and body.
func execute(t *testing.T, url, bearer, capToken string) (int, string) {
	t.Helper()
	body, _ := json.Marshal(map[string]any{
		"capability": "secrets.echo", "capability_token": capToken, "payload": map[string]any{"message": "hi"},
	})
	req, _ := http.NewRequest("POST", url+"/v1/capabilities/execute", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+bearer)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// Acceptance (RGT-519): keygen, mint a v3 token, execute against serve
// --harness-pubkey-file; a replay, a wrong key, an expired token and a v2
// token on a v3-only server are refused.
func TestCapTokenEndToEndV3(t *testing.T) {
	e := newVaultEnv(t)
	keys := privateDir(t)
	priv, pub := keygen(t, keys, "harness")
	otherPriv, _ := keygen(t, keys, "other")

	url, bot, stop := serveWith(t, e, "--harness-pubkey-file", pub)
	defer stop()

	tok, summary := mint(t, "", "--key", priv, "--agent", "bot", "--capability", "secrets.echo")
	if !strings.Contains(summary, "minted v3 capability token id") {
		t.Errorf("summary = %q", summary)
	}
	if code, body := execute(t, url, bot, tok); code != 200 || !strings.Contains(body, `"ok":true`) {
		t.Fatalf("v3 execute: %d %s", code, body)
	}
	// Replay of the same token.
	if code, body := execute(t, url, bot, tok); code != 403 || !strings.Contains(body, "already used") {
		t.Fatalf("replay: %d %s", code, body)
	}
	// A token from a key the server does not trust.
	wrong, _ := mint(t, "", "--key", otherPriv, "--agent", "bot", "--capability", "secrets.echo")
	if code, body := execute(t, url, bot, wrong); code != 403 || !strings.Contains(body, "signature did not verify") {
		t.Fatalf("wrong key: %d %s", code, body)
	}
	// An expired token signed with the trusted key (minted in the past).
	privKey, err := captoken.LoadEd25519PrivateKeyFile(priv)
	if err != nil {
		t.Fatal(err)
	}
	past, err := captoken.NewEd25519Signer(privKey, "", captoken.WithEd25519Clock(func() time.Time { return time.Now().Add(-time.Hour) }))
	if err != nil {
		t.Fatal(err)
	}
	expired, err := past.Sign("bot", "secrets.echo", 1, nil, 60)
	if err != nil {
		t.Fatal(err)
	}
	if code, body := execute(t, url, bot, expired); code != 403 || !strings.Contains(body, "expired") {
		t.Fatalf("expired: %d %s", code, body)
	}
	// A v2 (HMAC) token on a server that trusts only the Ed25519 key.
	hk := filepath.Join(privateDir(t), "harness.hmac")
	if err := os.WriteFile(hk, []byte(strings.Repeat("ab", 32)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	v2, _ := mint(t, "", "--hmac-key-file", hk, "--agent", "bot", "--capability", "secrets.echo")
	if code, body := execute(t, url, bot, v2); code != 403 || !strings.Contains(body, "not supported") {
		t.Fatalf("v2 on a v3-only server: %d %s", code, body)
	}
}

// Both key types configured: a v3 token minted with the Ed25519 key and a v2
// token minted with the HMAC key are each accepted. (That a token labelled
// with the wrong version is never tried on the other key is checked in
// package captoken: TestVersionDispatcherNoCrossRouting.)
func TestCapTokenEndToEndBothVersions(t *testing.T) {
	e := newVaultEnv(t)
	priv, pub := keygen(t, privateDir(t), "harness")
	hk := filepath.Join(privateDir(t), "harness.hmac")
	if err := secfile.CreateSecret(hk, []byte(strings.Repeat("cd", 32)+"\n")); err != nil { // owner-only on every OS (serve refuses a looser ACL)
		t.Fatal(err)
	}
	t.Setenv("RGT_VAULT_HARNESS_PUBKEY_FILE", pub) // the env spelling
	url, bot, stop := serveWith(t, e, "--harness-key-file", hk)
	defer stop()

	v3, _ := mint(t, "", "--key", priv, "--agent", "bot", "--capability", "secrets.echo")
	v2, summary := mint(t, "", "--hmac-key-file", hk, "--agent", "bot", "--capability", "secrets.echo")
	if !strings.Contains(summary, "minted v2") {
		t.Errorf("summary = %q", summary)
	}
	for name, tok := range map[string]string{"v3": v3, "v2": v2} {
		if code, body := execute(t, url, bot, tok); code != 200 {
			t.Fatalf("%s execute: %d %s", name, code, body)
		}
	}
}

func TestCapTokenKeygen(t *testing.T) {
	isolateEnv(t)
	dir := privateDir(t)
	priv, pub := keygen(t, filepath.Join(dir, "k"), "a")
	assertMode0600(t, priv)
	if runtime.GOOS != "windows" {
		if fi, _ := os.Stat(pub); fi.Mode().Perm()&0o022 != 0 {
			t.Errorf("public key mode %o is writable by others", fi.Mode().Perm())
		}
	}
	if !bytes.Contains(mustRead(t, priv), []byte("BEGIN PRIVATE KEY")) || !bytes.Contains(mustRead(t, pub), []byte("BEGIN PUBLIC KEY")) {
		t.Fatal("unexpected key file contents")
	}
	if _, err := captoken.LoadEd25519PublicKeyFile(priv); err == nil {
		t.Error("the private key loads as a public key")
	}
	// Never overwrites either file; nothing is created on refusal.
	before := mustRead(t, priv)
	for _, args := range [][]string{
		{"--out-private", priv, "--out-public", filepath.Join(dir, "new.pub")},
		{"--out-private", filepath.Join(dir, "new.key"), "--out-public", pub},
		{"--out-private", filepath.Join(dir, "same"), "--out-public", filepath.Join(dir, "same")},
	} {
		if code, _, stderr := runCLI(t, "", append([]string{"captoken", "keygen"}, args...)...); code == 0 {
			t.Errorf("%v: accepted", args)
		} else if stderr == "" {
			t.Errorf("%v: no error", args)
		}
	}
	if !bytes.Equal(before, mustRead(t, priv)) {
		t.Error("private key changed")
	}
	for _, p := range []string{"new.pub", "new.key", "same"} {
		if _, err := os.Stat(filepath.Join(dir, p)); err == nil {
			t.Errorf("%s was created by a refused keygen", p)
		}
	}
	if code, _, _ := runCLI(t, "", "captoken", "keygen", "--out-private", filepath.Join(dir, "x")); code == 0 {
		t.Error("keygen without --out-public accepted")
	}
	if code, out, _ := runCLI(t, "", "captoken"); code != 0 || !strings.Contains(out, "keygen") {
		t.Errorf("captoken help: %d %q", code, out)
	}
}

// Acceptance (RGT-519): a private key readable by group/other is refused.
func TestCapTokenMintRefusesLooseKey(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX modes")
	}
	isolateEnv(t)
	dir := privateDir(t)
	priv, _ := keygen(t, dir, "a")
	if err := os.Chmod(priv, 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, stderr := runCLI(t, "", "captoken", "mint", "--key", priv, "--agent", "a", "--capability", "c")
	if code == 0 || out != "" || !strings.Contains(stderr, "accessible by group/other") || !strings.Contains(stderr, "chmod 600") {
		t.Fatalf("0644 private key: exit %d out %q err %q", code, out, stderr)
	}
	// The same for the v2 HMAC key file.
	hk := filepath.Join(dir, "hmac")
	if err := os.WriteFile(hk, []byte(strings.Repeat("ab", 32)), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, out, _ := runCLI(t, "", "captoken", "mint", "--hmac-key-file", hk, "--agent", "a", "--capability", "c"); code == 0 || out != "" {
		t.Fatalf("0644 HMAC key: exit %d out %q", code, out)
	}
}

func TestCapTokenMintOptions(t *testing.T) {
	isolateEnv(t)
	dir := privateDir(t)
	priv, pub := keygen(t, dir, "a")
	v, err := captoken.NewEd25519VerifierFromFiles([]string{pub})
	if err != nil {
		t.Fatal(err)
	}
	params := filepath.Join(dir, "params.json")
	if err := os.WriteFile(params, []byte(`{"namespace":"prod","n":1.50,"nested":{"k":[1,2]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	tok, _ := mint(t, "", "--key", priv, "--agent", "a", "--capability", "c", "--capability-version", "2", "--ttl", "90s", "--params-json", params)
	claims, err := v.Verify(tok)
	if err != nil {
		t.Fatal(err)
	}
	if claims.AgentID != "a" || claims.Capability != "c" || claims.CapabilityVersion != 2 ||
		claims.ContextBindings["namespace"] != "prod" || claims.ExpiresAt > time.Now().Unix()+90 || claims.ExpiresAt < time.Now().Unix()+80 {
		t.Fatalf("claims = %+v", claims)
	}
	if n := fmt.Sprint(claims.ContextBindings["n"]); n != "1.5" {
		t.Errorf("number binding = %#v", claims.ContextBindings["n"])
	}
	// --params-json - reads stdin.
	tok, _ = mint(t, `{"x":"y"}`, "--key", priv, "--agent", "a", "--capability", "c", "--params-json", "-")
	if claims, err := v.Verify(tok); err != nil || claims.ContextBindings["x"] != "y" {
		t.Fatalf("stdin params: %+v %v", claims, err)
	}

	bad := map[string][]string{
		"no key":         {"--agent", "a", "--capability", "c"},
		"both keys":      {"--key", priv, "--hmac-key-file", priv, "--agent", "a", "--capability", "c"},
		"no agent":       {"--key", priv, "--capability", "c"},
		"no capability":  {"--key", priv, "--agent", "a"},
		"ttl zero":       {"--key", priv, "--agent", "a", "--capability", "c", "--ttl", "0s"},
		"ttl fraction":   {"--key", priv, "--agent", "a", "--capability", "c", "--ttl", "1500ms"},
		"ttl too long":   {"--key", priv, "--agent", "a", "--capability", "c", "--ttl", "25h"},
		"version 0":      {"--key", priv, "--agent", "a", "--capability", "c", "--capability-version", "0"},
		"public as key":  {"--key", pub, "--agent", "a", "--capability", "c"},
		"missing key":    {"--key", filepath.Join(dir, "nope"), "--agent", "a", "--capability", "c"},
		"missing hmac":   {"--hmac-key-file", filepath.Join(dir, "nope"), "--agent", "a", "--capability", "c"},
		"missing params": {"--key", priv, "--agent", "a", "--capability", "c", "--params-json", filepath.Join(dir, "nope")},
	}
	for _, p := range []struct{ name, content string }{
		{"array", `[1]`}, {"null", `null`}, {"trailing", `{"a":1} {}`}, {"dup", `{"a":1,"a":2}`},
		{"nested dup", `{"a":{"b":1,"b":1}}`}, {"dup in array", `{"a":[{"b":1,"b":2}]}`}, {"broken", `{"a":`},
		{"huge", `{"a":"` + strings.Repeat("x", maxParamsJSON) + `"}`},
	} {
		f := filepath.Join(dir, "p-"+strings.ReplaceAll(p.name, " ", "-")+".json")
		if err := os.WriteFile(f, []byte(p.content), 0o600); err != nil {
			t.Fatal(err)
		}
		bad["params "+p.name] = []string{"--key", priv, "--agent", "a", "--capability", "c", "--params-json", f}
	}
	short := filepath.Join(dir, "short.hmac")
	if err := os.WriteFile(short, []byte("too-short\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	bad["short hmac"] = []string{"--hmac-key-file", short, "--agent", "a", "--capability", "c"}
	empty := filepath.Join(dir, "empty.hmac")
	if err := os.WriteFile(empty, []byte(" \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	bad["empty hmac"] = []string{"--hmac-key-file", empty, "--agent", "a", "--capability", "c"}
	for name, args := range bad {
		t.Run(name, func(t *testing.T) {
			code, out, stderr := runCLI(t, "", append([]string{"captoken", "mint"}, args...)...)
			if code == 0 || out != "" || stderr == "" {
				t.Fatalf("exit %d out %q err %q", code, out, stderr)
			}
		})
	}
}
