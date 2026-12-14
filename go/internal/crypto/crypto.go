// Package crypto provides AES-256-GCM encryption and decryption primitives
// for rgt-vault-server, matching the wire format of the Python rgt_vault.crypto
// module so that the two implementations are byte-for-byte compatible.
//
// Wire format:
//
//	+----------------+----------------+----------+
//	| nonce (12 B)   | ciphertext     | tag (16) |
//	+----------------+----------------+----------+
//
// The nonce is randomly generated per Encrypt() call. The DEK must be exactly
// 32 bytes. The AAD is bound into the authentication tag, so tampering with the
// AAD, the key, or the ciphertext all cause Decrypt() to return an error of
// type *DecryptionError.
package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
)

// Sentinel errors. Callers should use errors.Is to check.
var (
	// ErrInvalidDEKLength is returned when the DEK is not exactly 32 bytes.
	ErrInvalidDEKLength = errors.New("crypto: DEK must be exactly 32 bytes")

	// ErrInvalidToken is returned when the ciphertext token is too short to
	// contain the 12-byte nonce + 16-byte tag, or is otherwise malformed.
	ErrInvalidToken = errors.New("crypto: ciphertext is too short to be valid")

	// ErrDecryptionFailed is returned when the AES-GCM authentication tag
	// check fails. The cause (wrong key, wrong AAD, tampered ciphertext) is
	// intentionally NOT surfaced to callers, to avoid leaking which dimension
	// of the input was wrong.
	ErrDecryptionFailed = errors.New("crypto: decryption failed: ciphertext is invalid or tampered with")
)

// minTokenSize is the smallest valid ciphertext: 12 (nonce) + 0 (empty PT) + 16 (tag) = 28 bytes.
const minTokenSize = 12 + 16

// nonceSize is the AES-GCM nonce length in bytes (96 bits, per NIST SP 800-38D).
const nonceSize = 12

// tagSize is the AES-GCM authentication tag length in bytes (128 bits).
const tagSize = 16

// dekSize is the required DEK length in bytes (AES-256 = 32 bytes).
const dekSize = 32

// Cipher is an AES-256-GCM cipher bound to one DEK. Building it runs the AES
// key expansion; Seal and Open then reuse it (RGT-517), where the package-level
// Encrypt and Decrypt below build a fresh cipher on every call.
//
// A Cipher is safe for concurrent use: it holds only the cipher.AEAD that
// cipher.NewGCM returned, whose Seal and Open are documented as usable from
// several goroutines (the GCM value is read-only after construction; each
// call takes its own nonce and output buffer). It does not keep the DEK
// bytes, so the caller may wipe its copy as soon as NewCipher returns.
//
// What it cannot do: an AES-256 key schedule contains the raw key, it lives
// inside stdlib values and cannot be zeroed from here. NewCipher leaves TWO of
// them: aes.NewCipher builds one and cipher.NewGCM copies it by value into the
// GCM, so the first becomes garbage that is not wiped until the allocator reuses
// it. A live process therefore holds the keychain Manager's DEK copy plus one
// live schedule, and every build (open, DEK rotation, stale reload) adds one
// garbage schedule (measured: the DEK appears 3 times). That is a bounded
// number per DEK instead of two per Encrypt/Decrypt call, not erasure.
type Cipher struct {
	aead cipher.AEAD
}

// NewCipher builds a Cipher for dek, which must be exactly 32 bytes. It does not
// keep dek (the key is expanded into the stdlib cipher's schedule).
func NewCipher(dek []byte) (*Cipher, error) {
	if len(dek) != dekSize {
		return nil, ErrInvalidDEKLength
	}
	block, err := aes.NewCipher(dek)
	if err != nil {
		// aes.NewCipher only fails if len(dek) != 16/24/32, which we've already
		// checked, but guard against future changes in the stdlib.
		return nil, fmt.Errorf("crypto: aes.NewCipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("crypto: cipher.NewGCM: %w", err)
	}
	return &Cipher{aead: gcm}, nil
}

// Seal encrypts plaintext under the Cipher's DEK with the given AAD; see
// the package-level Encrypt for the wire format. Each call draws a fresh
// random 12-byte nonce from crypto/rand.
func (c *Cipher) Seal(plaintext, aad []byte) ([]byte, error) {
	nonce := make([]byte, nonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("crypto: read nonce: %w", err)
	}
	// Seal(dst, nonce, plaintext, aad) appends the ciphertext+tag to dst.
	// Go's stdlib does NOT prepend the nonce, it expects the caller to store
	// it separately and pass it back to Open. To match the Python
	// rgt_vault.crypto.Encrypt wire format (nonce || ciphertext || tag) we
	// preallocate a slice of the exact final size and Seal into it.
	sealed := make([]byte, nonceSize, nonceSize+len(plaintext)+tagSize)
	copy(sealed, nonce)
	return c.aead.Seal(sealed, nonce, plaintext, aad), nil
}

// Open decrypts a token produced by Seal or Encrypt; see the package-level Decrypt
// for the error contract.
func (c *Cipher) Open(token, aad []byte) ([]byte, error) {
	if len(token) < minTokenSize {
		return nil, ErrInvalidToken
	}
	plaintext, err := c.aead.Open(nil, token[:nonceSize], token[nonceSize:], aad)
	if err != nil {
		// Intentionally do not leak err (which is *cipher.MessageAuthenticationError
		// or similar) to the caller; that would be a useful oracle for an attacker.
		return nil, ErrDecryptionFailed
	}
	return plaintext, nil
}

// Encrypt encrypts plaintext using AES-256-GCM with the given 32-byte DEK and
// additional authenticated data (AAD). The output is nonce || ciphertext || tag.
//
// plaintext may be empty (zero-length) or any byte slice; the AAD may be empty
// but must be a non-nil byte slice (use []byte{} for "no AAD"). The DEK must be
// exactly 32 bytes.
//
// Each call generates a fresh random 12-byte nonce via crypto/rand.
func Encrypt(plaintext, dek, aad []byte) ([]byte, error) {
	c, err := NewCipher(dek)
	if err != nil {
		return nil, err
	}
	return c.Seal(plaintext, aad)
}

// Decrypt decrypts a token produced by Encrypt and returns the original plaintext.
// The DEK and AAD must match those used during encryption, or Decrypt returns
// an *DecryptionError-equivalent (ErrDecryptionFailed, satisfying errors.Is).
//
// On any failure (wrong key, wrong AAD, truncated input, tampered ciphertext),
// Decrypt returns ErrDecryptionFailed. The underlying GCM error is NOT exposed.
func Decrypt(token, dek, aad []byte) ([]byte, error) {
	if len(dek) != dekSize {
		return nil, ErrInvalidDEKLength
	}
	if len(token) < minTokenSize {
		return nil, ErrInvalidToken
	}
	c, err := NewCipher(dek)
	if err != nil {
		return nil, err
	}
	return c.Open(token, aad)
}
