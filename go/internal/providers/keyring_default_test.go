//go:build !windows && !darwin

package providers

import (
	"bytes"
	"errors"
	"testing"

	"github.com/zalando/go-keyring"
)

// Exercises the real go-keyring wiring against go-keyring's in-memory mock.
func TestGoKeyringBackendWiring(t *testing.T) {
	keyring.MockInit()
	if _, err := platformKeyringGet("svc", "u"); !errors.Is(err, errKeyNotFound) {
		t.Fatalf("missing entry must map to errKeyNotFound, got %v", err)
	}
	if err := platformKeyringSet("svc", "u", "v"); err != nil {
		t.Fatal(err)
	}
	if v, err := platformKeyringGet("svc", "u"); err != nil || v != "v" {
		t.Fatalf("%q %v", v, err)
	}

	keyring.MockInitWithError(errors.New("no secret service"))
	if _, err := platformKeyringGet("svc", "u"); err == nil || errors.Is(err, errKeyNotFound) {
		t.Fatalf("backend failure must not look like a missing entry: %v", err)
	}
}

func TestKeyringProviderEndToEndOnMock(t *testing.T) {
	keyring.MockInit()
	p := NewKeyringProvider("", "")
	if _, err := p.GetMasterSecret(); !errors.Is(err, ErrMasterSecretUnavailable) {
		t.Fatalf("fresh keyring must fail closed: %v", err)
	}
	if err := Bootstrap(p); err != nil {
		t.Fatal(err)
	}
	a, err := p.GetMasterSecret()
	if err != nil || len(a) != 32 {
		t.Fatalf("%x %v", a, err)
	}
	// A value written the way Python keyring does is readable as-is.
	if err := keyring.Set("rgt_vault", "master_key", pyVector); err != nil {
		t.Fatal(err)
	}
	if got, err := p.GetMasterSecret(); err != nil || !bytes.Equal(got, seq32()) {
		t.Fatalf("python-written value: %x %v", got, err)
	}
	b, err := Rotate(p)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := p.GetMasterSecret(); !bytes.Equal(got, b) {
		t.Fatal("rotated secret not stored")
	}
}

// The per-vault entries are Secret Service items of the same service with
// the account "<user>:<vault-id>": distinct from the shared item.
func TestGoKeyringOwnEntryWiring(t *testing.T) {
	keyring.MockInit()
	if err := platformKeyringSet("rgt_vault", "master_key", "shared"); err != nil {
		t.Fatal(err)
	}
	acct := OwnAccount("master_key", "vault-1")
	if _, err := platformOwnGet("rgt_vault", acct); !errors.Is(err, errKeyNotFound) {
		t.Fatalf("missing own entry: %v", err)
	}
	if err := platformOwnSet("rgt_vault", acct, "own"); err != nil {
		t.Fatal(err)
	}
	if v, _ := platformOwnGet("rgt_vault", acct); v != "own" {
		t.Fatal(v)
	}
	if v, _ := platformKeyringGet("rgt_vault", "master_key"); v != "shared" {
		t.Fatal("the shared entry changed")
	}
	if err := platformOwnDelete("rgt_vault", acct); err != nil {
		t.Fatal(err)
	}
	if err := platformOwnDelete("rgt_vault", acct); err != nil {
		t.Fatalf("deleting a missing entry: %v", err)
	}
	if _, err := platformOwnGet("rgt_vault", acct); !errors.Is(err, errKeyNotFound) {
		t.Fatal("not deleted")
	}
}
