package main

import (
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/auth"
)

// scopeSet turns "agent, operator, audit" (help text) or the minted scopes
// into a sorted, comparable list.
func scopeSet(names []string) string {
	out := make([]string, 0, len(names))
	for _, n := range names {
		if n = strings.TrimSpace(n); n != "" {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return strings.Join(out, ",")
}

// `init --help` names the scopes of the operator token; they must be the
// scopes `init` really mints (RGT-524: the text once claimed a lease scope the
// token does not have, and the quickstart's `get` failed because of it).
func TestInitHelpScopesMatchMintedScopes(t *testing.T) {
	e := newVaultEnv(t)
	store := filepath.Join(e.dir, "cfg", "tokens.json")
	opTok := filepath.Join(e.dir, "cfg", "operator.token")
	e.mustCLI("", "init", "--token-store", store, "--operator-token-file", opTok)

	infos, err := auth.OpenStore(store).List()
	if err != nil {
		t.Fatal(err)
	}
	var minted []string
	for _, ti := range infos {
		if ti.Agent != "operator" {
			continue
		}
		for _, s := range ti.Scopes {
			minted = append(minted, string(s))
		}
	}
	if len(minted) == 0 {
		t.Fatalf("init minted no operator token: %+v", infos)
	}

	code, help, stderr := runCLI(t, "", "init", "--help")
	if code != 0 {
		t.Fatalf("init --help: exit %d: %s", code, stderr)
	}
	m := regexp.MustCompile(`\(scopes ([a-z, ]+)\)`).FindStringSubmatch(help)
	if m == nil {
		t.Fatalf("init --help no longer says which scopes the operator token has:\n%s", help)
	}
	if got, want := scopeSet(strings.Split(m[1], ",")), scopeSet(minted); got != want {
		t.Fatalf("init --help says the operator token has scopes %q, init mints %q", got, want)
	}
	// The quickstart relies on this: no lease scope on the operator token.
	if strings.Contains(scopeSet(minted), "lease") {
		t.Fatalf("operator token unexpectedly has the lease scope: %v", minted)
	}
}

// The command `enroll-2fa` tells the operator to run must be accepted by
// `serve` as it is: no legacy-only flag, no placeholder (RGT-524: it once
// printed --operator-token-file, which now needs --legacy-shared-token).
func TestEnroll2FAServeHintIsAValidServeCommand(t *testing.T) {
	e := newVaultEnv(t)
	out := filepath.Join(e.dir, "sec", "totp.secret")
	code, stdout, stderr := runCLI(t, "", "enroll-2fa", "--out", out)
	if code != 0 {
		t.Fatalf("enroll-2fa: exit %d: %s", code, stderr)
	}
	const marker = "Start the daemon with:  rgt-vault serve "
	i := strings.Index(stdout, marker)
	if i < 0 {
		t.Fatalf("no serve hint in output:\n%s", stdout)
	}
	line := strings.TrimSpace(strings.SplitN(stdout[i+len(marker):], "\n", 2)[0])
	args := strings.Fields(line)
	if strings.ContainsAny(line, "<>") {
		t.Fatalf("hint has a placeholder: %q", line)
	}

	serve, _, err := newRootCmd(strings.NewReader(""), &strings.Builder{}).Find([]string{"serve"})
	if err != nil {
		t.Fatal(err)
	}
	if err := serve.ParseFlags(args); err != nil {
		t.Fatalf("serve does not accept the hint %q: %v", line, err)
	}
	for _, flag := range []string{"require-approval", "totp-secret-file", "policy"} {
		if f := serve.Flags().Lookup(flag); f == nil || !f.Changed {
			t.Errorf("hint %q does not set --%s", line, flag)
		}
	}
	for _, flag := range []string{"legacy-shared-token", "operator-token-file"} {
		if f := serve.Flags().Lookup(flag); f != nil && f.Changed {
			t.Errorf("hint %q uses the legacy-only --%s", line, flag)
		}
	}
	if f := serve.Flags().Lookup("totp-secret-file"); f == nil || f.Value.String() != out {
		t.Errorf("hint points at %v, want %s", f, out)
	}
}

// The hint is a complete command: it carries the policy (without one every
// request is denied), the provider the operator selected, and a path with a
// space is quoted so it can be pasted into a shell.
func TestEnroll2FAServeHintIsComplete(t *testing.T) {
	e := newVaultEnv(t)
	out := filepath.Join(e.dir, "my sec", "totp.secret")
	code, stdout, stderr := runCLI(t, "", "--provider", "file", "--master-key-file", filepath.Join(e.dir, "k key"),
		"--policy", "/etc/rgt/p.yaml", "enroll-2fa", "--out", out)
	if code != 0 {
		t.Fatalf("enroll-2fa: exit %d: %s", code, stderr)
	}
	for _, want := range []string{
		"--provider file", "--master-key-file '" + filepath.Join(e.dir, "k key") + "'",
		"--policy /etc/rgt/p.yaml", "--require-approval", "--totp-secret-file '" + out + "'",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("hint lacks %q:\n%s", want, stdout)
		}
	}
}

func TestShellQuote(t *testing.T) {
	for in, want := range map[string]string{
		"/x/y.z-1": "/x/y.z-1",
		"a b":      "'a b'",
		"it's":     `'it'\''s'`,
		"":         "''",
		"$HOME/x":  "'$HOME/x'",
	} {
		if got := shellQuote(in); got != want {
			t.Errorf("shellQuote(%q) = %q, want %q", in, got, want)
		}
	}
}
