package main

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// directives returns the non-comment lines of a unit, with line
// continuations joined.
func directives(t *testing.T, name string) []string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "deploy", name))
	if err != nil {
		t.Fatal(err)
	}
	text := strings.ReplaceAll(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\\\n", " ")
	var out []string
	for _, l := range strings.Split(text, "\n") {
		l = strings.Join(strings.Fields(l), " ")
		if l != "" && !strings.HasPrefix(l, "#") && !strings.HasPrefix(l, ";") {
			out = append(out, l)
		}
	}
	return out
}

// RGT-541: deploy/rgt-vault-go-file.service is the --provider file variant of
// the unit. It differs from the TPM unit in the provider lines only, so the
// hardening that deploy/verify-linux-service.sh exercised on real hosts is the
// hardening of both.
func TestFileUnitDiffersFromTPMUnitOnlyInTheProvider(t *testing.T) {
	tpm, file := directives(t, "rgt-vault-go.service"), directives(t, "rgt-vault-go-file.service")
	tpmOnly := func(l string) bool {
		return strings.HasPrefix(l, "Environment=VAULT_TPM_") || strings.HasPrefix(l, "SupplementaryGroups=tss") ||
			strings.HasPrefix(l, "BindPaths=") || strings.HasPrefix(l, "DeviceAllow=") || strings.HasPrefix(l, "Description=")
	}
	var a, b []string
	for _, l := range tpm {
		if !tpmOnly(l) {
			a = append(a, strings.ReplaceAll(l, "--provider platform", "--provider PROVIDER"))
		}
	}
	for _, l := range file {
		if !strings.HasPrefix(l, "LoadCredentialEncrypted=") && !strings.HasPrefix(l, "Description=") {
			b = append(b, strings.ReplaceAll(l, "--provider file", "--provider PROVIDER"))
		}
	}
	sort.Strings(a)
	sort.Strings(b)
	if strings.Join(a, "\n") != strings.Join(b, "\n") {
		t.Errorf("the two units differ beyond the provider lines:\nTPM unit:\n%s\n\nfile unit:\n%s", strings.Join(a, "\n"), strings.Join(b, "\n"))
	}

	joined := strings.Join(file, "\n")
	for _, want := range []string{
		"LoadCredentialEncrypted=rgt-vault-master:/etc/credstore.encrypted/rgt-vault-master",
		"--provider file", "PrivateDevices=true", "User=rgtvault", "Environment=APP_ENV=production",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("file unit lacks %q", want)
		}
	}
	for _, bad := range []string{"VAULT_TPM_", "tpmrm0", "SupplementaryGroups", "--provider platform", "--master-key-file"} {
		if strings.Contains(joined, bad) {
			t.Errorf("file unit contains %q", bad)
		}
	}
}
