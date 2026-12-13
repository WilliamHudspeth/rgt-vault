package main

// Tests for RGT-538: create, list and remove honeytokens from the CLI, and
// the guarantee that a registered decoy is refused by the real server stack
// with the honeytoken audit row, while no API route exposes the names.

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/providers/providerstest"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/server"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/server/handlers"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/store"
)

// httpDo performs one request and returns its status and body.
func httpDo(t *testing.T, method, reqURL, token, body string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(method, reqURL, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(b)
}

func decodeAPIError(t *testing.T, body string) apiErrorBody {
	t.Helper()
	var e apiErrorBody
	if err := json.Unmarshal([]byte(body), &e); err != nil {
		t.Fatalf("error body is not JSON: %q: %v", body, err)
	}
	return e
}

// TestHoneytokenAddTriggersOnServer registers a decoy with the CLI, then
// checks that lease and fingerprint through a real server.New stack refuse
// it like an ordinary refusal (RGT-555: a decoy is not told apart by its
// message) and write HONEYTOKEN_TRIGGERED. Removing the registration makes the same name
// answer like a missing secret, so a bypassed check fails the test.
func TestHoneytokenAddTriggersOnServer(t *testing.T) {
	e := newVaultEnv(t)
	e.seed("prod", "seed", "value")
	if got := e.mustCLI("", "honeytoken", "add", "--namespace", "prod", "AWS_ROOT_KEY"); !strings.Contains(got, "prod/AWS_ROOT_KEY") {
		t.Fatalf("add output %q", got)
	}
	url, tok := e.startServer()
	leaseURL := func(name string) string { return url + "/v1/secrets/prod/" + name + "/lease" }
	fpURL := func(name string) string { return url + "/v1/secrets/prod/" + name }

	// lease of the decoy: 403, the answer of a policy denial.
	status, body := httpDo(t, http.MethodPost, leaseURL("AWS_ROOT_KEY"), tok, "{}")
	if status != http.StatusForbidden {
		t.Fatalf("lease decoy: status %d body %s", status, body)
	}
	if got := decodeAPIError(t, body); got.Error != "PolicyDeniedError" || got.Detail != "Agent 'cli' denied read access to 'AWS_ROOT_KEY' (prod/cli get)" {
		t.Fatalf("lease decoy: %+v", got)
	}

	// A really missing name takes the other path: 404 SecretNotFoundError.
	// If checkHoneytoken were bypassed the decoy would answer this way and
	// the assertion above would fail.
	mStatus, mBody := httpDo(t, http.MethodPost, leaseURL("NO_SUCH_SECRET"), tok, "{}")
	if mStatus != http.StatusNotFound {
		t.Fatalf("lease missing: status %d body %s", mStatus, mBody)
	}
	if got := decodeAPIError(t, mBody); got.Error != "SecretNotFoundError" {
		t.Fatalf("lease missing: %+v", got)
	}

	// fingerprint of the decoy triggers the same check and answers like a
	// secret that does not exist.
	status, body = httpDo(t, http.MethodGet, fpURL("AWS_ROOT_KEY"), tok, "")
	if status != http.StatusNotFound {
		t.Fatalf("fingerprint decoy: status %d body %s", status, body)
	}
	if got := decodeAPIError(t, body); got.Error != "SecretNotFoundError" || strings.Contains(got.Detail, "oneytoken") {
		t.Fatalf("fingerprint decoy: %+v", got)
	}

	// Both attempts are in the audit log.
	st, err := store.Open(context.Background(), e.db)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	rows, err := st.GetAuditLog(context.Background(), 100)
	if err != nil {
		t.Fatal(err)
	}
	triggers := 0
	for _, r := range rows {
		if r.Action == "HONEYTOKEN_TRIGGERED" && r.SecretName.String == "AWS_ROOT_KEY" {
			triggers++
		}
	}
	if triggers < 2 {
		t.Fatalf("HONEYTOKEN_TRIGGERED rows = %d, want >= 2", triggers)
	}

	// After removal the name is an ordinary missing secret.
	if got := e.mustCLI("", "honeytoken", "remove", "--namespace", "prod", "AWS_ROOT_KEY"); !strings.Contains(got, "removed") {
		t.Fatalf("remove output %q", got)
	}
	status, body = httpDo(t, http.MethodPost, leaseURL("AWS_ROOT_KEY"), tok, "{}")
	if status != http.StatusNotFound {
		t.Fatalf("lease after remove: status %d body %s", status, body)
	}
	if got := decodeAPIError(t, body); got.Error != "SecretNotFoundError" {
		t.Fatalf("lease after remove: %+v", got)
	}
}

// TestHoneytokenListAndNoAPIRoute checks that list prints the names and that
// the router has no honeytoken route (names never leave the vault files).
func TestHoneytokenListAndNoAPIRoute(t *testing.T) {
	e := newVaultEnv(t)
	e.seed("prod", "real-secret", "value")
	e.mustCLI("", "honeytoken", "add", "--namespace", "prod", "AWS_ROOT_KEY")
	e.mustCLI("", "honeytoken", "add", "--namespace", "default", "canary")

	out := e.mustCLI("", "honeytoken", "list")
	for _, want := range []string{"prod/AWS_ROOT_KEY", "default/canary"} {
		if !strings.Contains(out, want) {
			t.Errorf("list lacks %q:\n%s", want, out)
		}
	}

	// No route of the server mentions honeytokens.
	r := server.NewRouter(&handlers.Handlers{}, server.NewMiddleware(nil))
	err := chi.Walk(r, func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		if strings.Contains(strings.ToLower(route), "honeytoken") {
			t.Errorf("route %s %s exposes honeytokens", method, route)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	// The secret list does not include the decoy either.
	url, tok := e.startServer()
	status, body := httpDo(t, http.MethodGet, url+"/v1/secrets?namespace=prod", tok, "")
	if status != http.StatusOK {
		t.Fatalf("list secrets: status %d body %s", status, body)
	}
	if strings.Contains(body, "AWS_ROOT_KEY") {
		t.Fatalf("GET /v1/secrets leaked a honeytoken name: %s", body)
	}
	if !strings.Contains(body, "real-secret") {
		t.Fatalf("GET /v1/secrets lost the real secret: %s", body)
	}
}

// TestHoneytokenExportImport checks that export -> import keeps honeytokens.
func TestHoneytokenExportImport(t *testing.T) {
	e := newVaultEnv(t)
	e.seed("prod", "seed", "value")
	e.mustCLI("", "honeytoken", "add", "--namespace", "prod", "AWS_ROOT_KEY")
	e.mustCLI("", "honeytoken", "add", "--namespace", "default", "canary")
	backup := filepath.Join(e.dir, "backup.b64")
	e.mustCLI("", "export", "--out", backup)

	// Remove them, then restore the export: import must bring them back.
	e.mustCLI("", "honeytoken", "remove", "--namespace", "prod", "AWS_ROOT_KEY")
	e.mustCLI("", "honeytoken", "remove", "--namespace", "default", "canary")
	if out := e.mustCLI("", "honeytoken", "list"); strings.Contains(out, "AWS_ROOT_KEY") || strings.Contains(out, "canary") {
		t.Fatalf("honeytokens survived removal:\n%s", out)
	}

	e.mustCLI("", "import", "--in", backup, "--yes")
	out := e.mustCLI("", "honeytoken", "list")
	for _, want := range []string{"prod/AWS_ROOT_KEY", "default/canary"} {
		if !strings.Contains(out, want) {
			t.Errorf("list after import lacks %q:\n%s", want, out)
		}
	}
}

// TestHoneytokenPythonFixture adds and removes a honeytoken on a vault made
// by the Python line, and keeps the audit chain valid.
func TestHoneytokenPythonFixture(t *testing.T) {
	isolateEnv(t)
	dir := copyTree(t, filepath.Join(pyvaultDir, "small"))
	master := mustRead(t, filepath.Join(dir, "master.bin"))
	useProvider(t, providerstest.NewMemoryFixed(master))
	db, policy := filepath.Join(dir, "vault.db"), filepath.Join(dir, "policy.yaml")
	args := func(a ...string) []string { return append([]string{"--db", db, "--policy", policy}, a...) }

	if code, out, stderr := runCLI(t, "", args("honeytoken", "add", "--namespace", "default", "PY_CANARY")...); code != 0 {
		t.Fatalf("add on fixture: exit %d out %q err %q", code, out, stderr)
	}
	if code, out, stderr := runCLI(t, "", args("honeytoken", "list")...); code != 0 || !strings.Contains(out, "default/PY_CANARY") {
		t.Fatalf("list on fixture: exit %d out %q err %q", code, out, stderr)
	}
	// The ADD row keeps the Python-built chain valid.
	if code, out, stderr := runCLI(t, "", args("verify-audit", "--offline")...); code != 0 || out != "OK\n" {
		t.Fatalf("verify-audit after add: exit %d out %q err %q", code, out, stderr)
	}
	if code, out, stderr := runCLI(t, "", args("honeytoken", "remove", "--namespace", "default", "PY_CANARY")...); code != 0 {
		t.Fatalf("remove on fixture: exit %d out %q err %q", code, out, stderr)
	}
	if code, out, _ := runCLI(t, "", args("honeytoken", "list")...); code != 0 || strings.Contains(out, "PY_CANARY") {
		t.Fatalf("list after remove: exit %d out %q", code, out)
	}
}

// TestHoneytokenErrors covers validation and the missing-remove error.
func TestHoneytokenErrors(t *testing.T) {
	e := newVaultEnv(t)
	e.seed("prod", "seed", "value")
	if code, _, stderr := e.cli("", "honeytoken", "add", "--namespace", "prod", "bad/name"); code != 1 {
		t.Errorf("invalid name: exit %d err %q", code, stderr)
	}
	// A name that already holds a real secret is refused and nothing is registered.
	if code, _, stderr := e.cli("", "honeytoken", "add", "--namespace", "prod", "seed"); code != 1 || !strings.Contains(stderr, "existing secret") {
		t.Errorf("add over a real secret: exit %d err %q", code, stderr)
	}
	if code, out, _ := e.cli("", "honeytoken", "list"); code != 0 || out != "" {
		t.Errorf("list after refused add: exit %d out %q", code, out)
	}
	if code, _, stderr := e.cli("", "honeytoken", "remove", "--namespace", "prod", "nope"); code != 1 || !strings.Contains(stderr, "no honeytoken") {
		t.Errorf("remove missing: exit %d err %q", code, stderr)
	}
	if code, out, _ := e.cli("", "honeytoken", "list"); code != 0 || out != "" {
		t.Errorf("empty list: exit %d out %q", code, out)
	}
}
