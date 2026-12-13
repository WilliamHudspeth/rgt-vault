package server

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/captoken"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/providers/providerstest"
)

// writeEd25519Pair writes a generated key pair (public 0644, private 0600).
func writeEd25519Pair(t *testing.T, dir string) (privPath, pubPath string, priv ed25519.PrivateKey) {
	t.Helper()
	_ = os.Chmod(dir, 0o700) // folder checks: t.TempDir() is group-writable under umask 002
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubDER, _ := x509.MarshalPKIXPublicKey(pub)
	privDER, _ := x509.MarshalPKCS8PrivateKey(priv)
	pubPath, privPath = filepath.Join(dir, "h.pub"), filepath.Join(dir, "h.key")
	if err := os.WriteFile(pubPath, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(privPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return privPath, pubPath, priv
}

func openCapStack(t *testing.T, o StackOptions) (*Stack, error) {
	t.Helper()
	if o.DBPath == "" {
		o.DBPath = filepath.Join(t.TempDir(), "v", "vault.db")
	}
	o.MasterProvider = providerstest.NewMemory()
	o.KDFParams = testKDF
	s, err := OpenStack(context.Background(), o)
	if err == nil {
		t.Cleanup(func() { _ = s.Close() })
	}
	return s, err
}

// Acceptance (RGT-519): a server configured with only the public key cannot
// mint a v3 token, with or without the HMAC key next to it.
func TestStackVerifierOnlyCannotMint(t *testing.T) {
	dir := t.TempDir()
	_, pub, priv := writeEd25519Pair(t, dir)
	hk := writeFile(t, filepath.Join(dir, "harness.key"), strings.Repeat("ab", 32)+"\n")
	signer, err := captoken.NewEd25519Signer(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	for name, o := range map[string]StackOptions{
		"pubkey only":  {HarnessPubKeyFiles: []string{pub}},
		"pubkey+hmac":  {HarnessPubKeyFiles: []string{pub}, HarnessKeyFile: hk},
		"pubkey twice": {HarnessPubKeyFiles: []string{pub, pub}},
	} {
		t.Run(name, func(t *testing.T) {
			s, err := openCapStack(t, o)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(s.TokenFormats, signer.KeyID()) {
				t.Errorf("TokenFormats = %q", s.TokenFormats)
			}
			v := s.Vault.TokenVerifier()
			if _, err := v.Sign("bot", "secrets.echo", 1, nil, 60); !errors.Is(err, captoken.ErrNoSigningKey) {
				t.Fatalf("server-side Sign: %v", err)
			}
			// It does verify what the issuer mints.
			tok, err := signer.Sign("bot", "secrets.echo", 1, nil, 60)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := v.Verify(tok); err != nil {
				t.Fatalf("verify issuer token: %v", err)
			}
		})
	}
}

func TestStackCapabilityVerifierConfig(t *testing.T) {
	dir := t.TempDir()
	privPath, pub, _ := writeEd25519Pair(t, dir)
	hk := writeFile(t, filepath.Join(dir, "harness.key"), strings.Repeat("ab", 32)+"\n")

	// No key at all: no verifier (capability execution fails closed).
	s, err := openCapStack(t, StackOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if s.Vault.TokenVerifier() != nil || s.TokenFormats != "" {
		t.Fatalf("no keys: verifier %v formats %q", s.Vault.TokenVerifier(), s.TokenFormats)
	}
	// HMAC only keeps the previous behaviour.
	s, err = openCapStack(t, StackOptions{HarnessKeyFile: hk})
	if err != nil {
		t.Fatal(err)
	}
	if s.TokenFormats != "v2 (HMAC)" {
		t.Fatalf("hmac only: %q", s.TokenFormats)
	}
	if !strings.Contains(mustOpen(t, StackOptions{HarnessKeyFile: hk, HarnessPubKeyFiles: []string{pub}}).TokenFormats, "chosen by token version") {
		t.Error("both keys: not dispatched by version")
	}

	looseDir := t.TempDir()
	loose := filepath.Join(looseDir, "loose.pub")
	if err := os.WriteFile(loose, mustReadFile(t, pub), 0o666); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(loose, 0o666)
	for name, o := range map[string]StackOptions{
		// The private key handed to the server as a "public" key is refused.
		"private key as pubkey": {HarnessPubKeyFiles: []string{privPath}},
		"missing pubkey":        {HarnessPubKeyFiles: []string{filepath.Join(dir, "nope.pub")}},
		"empty path":            {HarnessPubKeyFiles: []string{""}},
		"HMAC file as pubkey":   {HarnessPubKeyFiles: []string{hk}},
		"pubkey as HMAC key":    {HarnessKeyFile: pub},
	} {
		if _, err := openCapStack(t, o); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if runtime.GOOS != "windows" {
		if _, err := openCapStack(t, StackOptions{HarnessPubKeyFiles: []string{loose}}); err == nil {
			t.Error("group/other-writable public key accepted")
		}
	}
}

func mustOpen(t *testing.T, o StackOptions) *Stack {
	t.Helper()
	s, err := openCapStack(t, o)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func mustReadFile(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
