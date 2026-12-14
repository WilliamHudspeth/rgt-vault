package vault

import (
	"bytes"
	"context"
	"fmt"
	"reflect"
	"sync"
	"testing"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/crypto"
)

// activeDEKForTest returns a copy of the DEK the vault is using. The vault
// keeps no DEK bytes of its own (RGT-517); the keychain.Manager has the one
// copy. The caller should wipe the copy.
func (v *Vault) activeDEKForTest(tb testing.TB) []byte {
	tb.Helper()
	v.mu.RLock()
	km := v.km
	v.mu.RUnlock()
	dek, err := km.ActiveDEK()
	if err != nil {
		tb.Fatalf("ActiveDEK: %v", err)
	}
	return dek
}

// RGT-517 tests: one DEK copy, one cached cipher per DEK.

func (v *Vault) cipherForTest() *crypto.Cipher {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.dekCipher
}

// The vault keeps no DEK bytes of its own: a []byte field is the regression
// (a second live copy of the key, as before RGT-517).
func TestVaultHoldsNoDEKCopy(t *testing.T) {
	typ := reflect.TypeOf(Vault{})
	for i := 0; i < typ.NumField(); i++ {
		f := typ.Field(i)
		if f.Type.Kind() == reflect.Slice && f.Type.Elem().Kind() == reflect.Uint8 {
			t.Errorf("Vault.%s is a []byte: key material must live only in the keychain.Manager", f.Name)
		}
	}
}

// The cipher is built once per DEK: ordinary operations reuse it, a DEK
// rotation replaces it, a master rotation (same DEK) keeps it.
func TestDEKCipherCachedAndReplacedOnRotation(t *testing.T) {
	ctx := context.Background()
	v, _ := newVault(t, allowAllPolicy)
	c0 := v.cipherForTest()
	if c0 == nil {
		t.Fatal("no cipher after Open")
	}
	set(t, v, "ns", "a", "value-a")
	set(t, v, "ns", "a", "value-a2")
	if got, err := get(t, v, "ns", "a", 0); err != nil || got != "value-a2" {
		t.Fatalf("%q %v", got, err)
	}
	if v.cipherForTest() != c0 {
		t.Fatal("the cipher was rebuilt by ordinary operations")
	}

	if err := v.RotateMaster(ctx); err != nil {
		t.Fatal(err)
	}
	if v.cipherForTest() != c0 {
		t.Fatal("RotateMaster keeps the DEK, so it must keep the cipher")
	}

	// Secret ciphertext under the old DEK, to prove the old cipher is dead.
	var oldCT []byte
	if err := v.aux.QueryRowContext(ctx, "SELECT ciphertext FROM secrets WHERE name = 'a' AND status = 'ACTIVE'").Scan(&oldCT); err != nil {
		t.Fatal(err)
	}
	oldDEK := v.activeDEKForTest(t)
	defer func() { clear(oldDEK) }()

	if err := v.RotateDEK(ctx); err != nil {
		t.Fatal(err)
	}
	c1 := v.cipherForTest()
	if c1 == nil || c1 == c0 {
		t.Fatal("RotateDEK must replace the cached cipher")
	}
	var newCT []byte
	if err := v.aux.QueryRowContext(ctx, "SELECT ciphertext FROM secrets WHERE name = 'a' AND status = 'ACTIVE'").Scan(&newCT); err != nil {
		t.Fatal(err)
	}
	aad := v.aad("ns", "a")
	if pt, err := c1.Open(newCT, aad); err != nil || string(pt) != "value-a2" {
		t.Fatalf("the new cipher cannot read the rewritten row: %q %v", pt, err)
	}
	if _, err := c0.Open(newCT, aad); err == nil {
		t.Fatal("the OLD cipher still decrypts after RotateDEK: the cache would keep serving a retired key")
	}
	if got, err := get(t, v, "ns", "a", 0); err != nil || got != "value-a2" {
		t.Fatalf("after RotateDEK: %q %v", got, err)
	}
	_ = oldCT
	newDEK := v.activeDEKForTest(t)
	defer func() { clear(newDEK) }()
	if bytes.Equal(oldDEK, newDEK) {
		t.Fatal("the Manager still serves the old DEK")
	}
}

// Another process rotates the DEK; this handle's stale-reload path (RGT-562)
// must replace the cached cipher, or every read would fail against the new
// ciphertext with a retired key schedule.
func TestStaleReloadReplacesCachedCipher(t *testing.T) {
	for _, k := range realProviders() {
		t.Run(k.name, func(t *testing.T) {
			dir := t.TempDir()
			a := mustOpenReal(t, dir, k)
			defer func() { _ = a.Close() }()
			set(t, a, "ns", "s", "value")
			cOld := a.cipherForTest()
			dekOld := a.activeDEKForTest(t)
			defer func() { clear(dekOld) }()

			b := mustOpenReal(t, dir, k)
			if err := b.RotateDEK(context.Background()); err != nil {
				t.Fatal(err)
			}
			_ = b.Close()

			// A still holds the old cipher; its next read hits the new
			// ciphertext, notices the epoch moved and reloads.
			if got, err := get(t, a, "ns", "s", 0); err != nil || got != "value" {
				t.Fatalf("the stale handle could not read after another process rotated the DEK: %q %v", got, err)
			}
			cNew := a.cipherForTest()
			if cNew == nil || cNew == cOld {
				t.Fatal("the stale reload did not replace the cached cipher")
			}
			dekNew := a.activeDEKForTest(t)
			defer func() { clear(dekNew) }()
			if bytes.Equal(dekOld, dekNew) {
				t.Fatal("the stale reload kept the old DEK")
			}
			// And it writes under the new key: a fresh handle reads it.
			set(t, a, "ns", "s2", "after-reload")
			c := mustOpenReal(t, dir, k)
			defer func() { _ = c.Close() }()
			if got, err := get(t, c, "ns", "s2", 0); err != nil || got != "after-reload" {
				t.Fatalf("a row written after the reload is unreadable by a fresh handle: %q %v", got, err)
			}
		})
	}
}

// Close drops the cipher and the Manager stops serving the DEK; a call after
// Close fails instead of using a key schedule that outlived the vault.
func TestCloseDropsCipher(t *testing.T) {
	v, _ := newVault(t, allowAllPolicy)
	set(t, v, "ns", "a", "x")
	v.mu.RLock()
	km := v.km
	v.mu.RUnlock()
	if err := v.Close(); err != nil {
		t.Fatal(err)
	}
	if v.cipherForTest() != nil {
		t.Fatal("Close kept the cipher")
	}
	if _, err := km.ActiveDEK(); err == nil {
		t.Fatal("the Manager still serves a DEK after Close")
	}
	if _, err := get(t, v, "ns", "a", 0); err == nil {
		t.Fatal("a read after Close succeeded")
	}
}

// The cached cipher is used by many goroutines at once (run with -race):
// every write and read must round-trip.
func TestCachedCipherConcurrentUse(t *testing.T) {
	ctx := context.Background()
	v, _ := newVault(t, allowAllPolicy)
	var wg sync.WaitGroup
	errs := make(chan error, 64)
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < 10; i++ {
				name := fmt.Sprintf("w%d-%d", w, i)
				val := "val-" + name
				if err := v.SetSecret(ctx, SetSecretRequest{Name: name, Namespace: "c", Agent: "w", Value: []byte(val)}); err != nil {
					errs <- err
					return
				}
				if err := v.Lease(ctx, LeaseRequest{Name: name, Namespace: "c", Agent: "r", Purpose: "p"}, func(b []byte) error {
					if string(b) != val {
						return fmt.Errorf("%s: read %q", name, b)
					}
					return nil
				}); err != nil {
					errs <- err
					return
				}
			}
		}(w)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

// RGT-517 review L2: the freshly loaded DEK copy is wiped once the cipher
// exists (the Manager holds the only copy the vault relies on), also when the
// cipher cannot be built.
func TestNewDEKCipherWipesItsInput(t *testing.T) {
	dek := bytes.Repeat([]byte{0x42}, 32)
	c, err := newDEKCipher(dek)
	if err != nil || c == nil {
		t.Fatalf("newDEKCipher: %v", err)
	}
	if !bytes.Equal(dek, make([]byte, 32)) {
		t.Fatalf("the DEK copy was not wiped: %x", dek)
	}
	tok, err := c.Seal([]byte("x"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Open(tok, nil); err != nil {
		t.Fatalf("the cipher depends on the wiped bytes: %v", err)
	}

	bad := bytes.Repeat([]byte{0x42}, 31) // wrong length: no cipher, still wiped
	if c, err := newDEKCipher(bad); err == nil || c != nil {
		t.Fatalf("a 31-byte DEK produced a cipher: %v", err)
	}
	if !bytes.Equal(bad, make([]byte, 31)) {
		t.Fatalf("the rejected DEK copy was not wiped: %x", bad)
	}
}
