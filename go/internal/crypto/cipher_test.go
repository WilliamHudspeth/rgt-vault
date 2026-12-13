package crypto

import (
	"bytes"
	"errors"
	"sync"
	"testing"
)

func testDEK() []byte { return bytes.Repeat([]byte{0x42}, dekSize) }

// RGT-517: a Cipher and the package-level functions are the same wire format
// in both directions.
func TestCipherInteroperatesWithPackageFunctions(t *testing.T) {
	dek, aad := testDEK(), []byte("ns:name")
	c, err := NewCipher(dek)
	if err != nil {
		t.Fatal(err)
	}
	for _, pt := range [][]byte{{}, []byte("x"), bytes.Repeat([]byte("secret"), 1000)} {
		tok, err := c.Encrypt(pt, aad)
		if err != nil {
			t.Fatal(err)
		}
		if len(tok) != nonceSize+len(pt)+tagSize {
			t.Fatalf("token is %d bytes for a %d-byte plaintext", len(tok), len(pt))
		}
		got, err := Decrypt(tok, dek, aad)
		if err != nil || !bytes.Equal(got, pt) {
			t.Fatalf("Decrypt(Cipher.Encrypt) = %q, %v", got, err)
		}
		tok2, err := Encrypt(pt, dek, aad)
		if err != nil {
			t.Fatal(err)
		}
		got, err = c.Decrypt(tok2, aad)
		if err != nil || !bytes.Equal(got, pt) {
			t.Fatalf("Cipher.Decrypt(Encrypt) = %q, %v", got, err)
		}
	}
}

func TestCipherErrors(t *testing.T) {
	if _, err := NewCipher(make([]byte, 16)); !errors.Is(err, ErrInvalidDEKLength) {
		t.Fatalf("16-byte DEK: %v", err)
	}
	if _, err := NewCipher(nil); !errors.Is(err, ErrInvalidDEKLength) {
		t.Fatalf("nil DEK: %v", err)
	}
	c, _ := NewCipher(testDEK())
	tok, _ := c.Encrypt([]byte("hello"), []byte("aad"))
	if _, err := c.Decrypt(tok[:minTokenSize-1], []byte("aad")); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("short token: %v", err)
	}
	if _, err := c.Decrypt(tok, []byte("other")); !errors.Is(err, ErrDecryptionFailed) {
		t.Fatalf("wrong AAD: %v", err)
	}
	bad := bytes.Clone(tok)
	bad[len(bad)-1] ^= 1
	if _, err := c.Decrypt(bad, []byte("aad")); !errors.Is(err, ErrDecryptionFailed) {
		t.Fatalf("tampered: %v", err)
	}
	other, _ := NewCipher(bytes.Repeat([]byte{7}, dekSize))
	if _, err := other.Decrypt(tok, []byte("aad")); !errors.Is(err, ErrDecryptionFailed) {
		t.Fatalf("wrong key: %v", err)
	}
}

// The key is consumed by NewCipher: wiping the caller's copy afterwards does
// not change what the Cipher does.
func TestCipherDoesNotAliasDEK(t *testing.T) {
	dek := testDEK()
	c, _ := NewCipher(dek)
	tok, _ := c.Encrypt([]byte("hello"), nil)
	clear(dek)
	got, err := c.Decrypt(tok, nil)
	if err != nil || string(got) != "hello" {
		t.Fatalf("Cipher depends on the caller's DEK bytes: %q %v", got, err)
	}
}

// Many goroutines share one Cipher (run with -race); every token round-trips
// and no two share a nonce.
func TestCipherConcurrentUse(t *testing.T) {
	c, _ := NewCipher(testDEK())
	const workers, per = 16, 200
	nonces := make(chan string, workers*per)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			pt := bytes.Repeat([]byte{byte(w)}, 64)
			for i := 0; i < per; i++ {
				tok, err := c.Encrypt(pt, []byte("aad"))
				if err != nil {
					t.Error(err)
					return
				}
				got, err := c.Decrypt(tok, []byte("aad"))
				if err != nil || !bytes.Equal(got, pt) {
					t.Errorf("round trip: %v", err)
					return
				}
				nonces <- string(tok[:nonceSize])
			}
		}(w)
	}
	wg.Wait()
	close(nonces)
	seen := map[string]bool{}
	for n := range nonces {
		if seen[n] {
			t.Fatal("nonce reused across goroutines")
		}
		seen[n] = true
	}
}

// The cached Cipher does less work per call than the package-level function,
// which expands the key schedule every time.
func TestCipherAllocatesLessThanPackageEncrypt(t *testing.T) {
	dek, pt, aad := testDEK(), []byte("some secret value"), []byte("ns:name")
	c, _ := NewCipher(dek)
	cached := testing.AllocsPerRun(50, func() { _, _ = c.Encrypt(pt, aad) })
	fresh := testing.AllocsPerRun(50, func() { _, _ = Encrypt(pt, dek, aad) })
	if cached >= fresh {
		t.Fatalf("Cipher.Encrypt allocs/op = %v, package Encrypt = %v: the cache saves nothing", cached, fresh)
	}
	cachedD := testing.AllocsPerRun(50, func() { tok, _ := c.Encrypt(pt, aad); _, _ = c.Decrypt(tok, aad) })
	freshD := testing.AllocsPerRun(50, func() { tok, _ := Encrypt(pt, dek, aad); _, _ = Decrypt(tok, dek, aad) })
	if cachedD >= freshD {
		t.Fatalf("round trip allocs: cached %v, fresh %v", cachedD, freshD)
	}
}

func BenchmarkEncryptPackage(b *testing.B) {
	dek, pt, aad := testDEK(), bytes.Repeat([]byte("s"), 256), []byte("ns:name")
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := Encrypt(pt, dek, aad); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkEncryptCipher(b *testing.B) {
	c, _ := NewCipher(testDEK())
	pt, aad := bytes.Repeat([]byte("s"), 256), []byte("ns:name")
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := c.Encrypt(pt, aad); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkDecryptPackage(b *testing.B) {
	dek, pt, aad := testDEK(), bytes.Repeat([]byte("s"), 256), []byte("ns:name")
	tok, _ := Encrypt(pt, dek, aad)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := Decrypt(tok, dek, aad); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkDecryptCipher(b *testing.B) {
	c, _ := NewCipher(testDEK())
	pt, aad := bytes.Repeat([]byte("s"), 256), []byte("ns:name")
	tok, _ := c.Encrypt(pt, aad)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := c.Decrypt(tok, aad); err != nil {
			b.Fatal(err)
		}
	}
}
