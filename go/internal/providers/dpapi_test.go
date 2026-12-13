package providers

import (
	"bytes"
	"encoding/base64"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/secfile"
)

// useFakeDPAPI installs reversible fake protect/unprotect functions that also
// check the entropy, recording the calls.
func useFakeDPAPI(t *testing.T) {
	t.Helper()
	oldP, oldU := dpapiProtect, dpapiUnprotect
	dpapiProtect = func(secret, entropy []byte) ([]byte, error) {
		return append(append([]byte("BLOB|"), entropy...), append([]byte("|"), secret...)...), nil
	}
	dpapiUnprotect = func(blob, entropy []byte) ([]byte, error) {
		prefix := append(append([]byte("BLOB|"), entropy...), '|')
		if !bytes.HasPrefix(blob, prefix) {
			return nil, errors.New("DPAPI decryption failed: wrong entropy")
		}
		return bytes.Clone(blob[len(prefix):]), nil
	}
	t.Cleanup(func() { dpapiProtect, dpapiUnprotect = oldP, oldU })
}

func TestDPAPISealAndGet(t *testing.T) {
	useFakeDPAPI(t)
	path := filepath.Join(secureDir(t), "sub", "sealed.bin")
	secret := seq32()
	if err := SealDPAPI(secret, path, nil); err != nil {
		t.Fatal(err)
	}
	text, _ := os.ReadFile(path)
	if _, err := base64.StdEncoding.DecodeString(string(text)); err != nil {
		t.Fatalf("blob file must be plain base64: %v", err)
	}
	p, err := NewDPAPIProvider(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	got, err := p.GetMasterSecret()
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("got %x %v", got, err)
	}
}

func TestDPAPIBase64WhitespaceTolerated(t *testing.T) {
	useFakeDPAPI(t)
	path := filepath.Join(secureDir(t), "b.bin")
	b64 := base64.StdEncoding.EncodeToString([]byte("BLOB||hello"))
	// Python's b64decode ignores newlines and spaces.
	if err := os.WriteFile(path, []byte(b64[:4]+"\r\n "+b64[4:]+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	p, _ := NewDPAPIProvider(path, nil)
	got, err := p.GetMasterSecret()
	if err != nil || string(got) != "hello" {
		t.Fatalf("got %q %v", got, err)
	}
}

func TestDPAPIEntropyAndFailures(t *testing.T) {
	useFakeDPAPI(t)
	dir := secureDir(t)
	path := filepath.Join(dir, "sealed.bin")
	if err := SealDPAPI([]byte("s"), path, []byte("pepper")); err != nil {
		t.Fatal(err)
	}
	good, _ := NewDPAPIProvider(path, []byte("pepper"))
	if got, err := good.GetMasterSecret(); err != nil || string(got) != "s" {
		t.Fatalf("with entropy: %q %v", got, err)
	}
	bad, _ := NewDPAPIProvider(path, nil)
	if _, err := bad.GetMasterSecret(); !errors.Is(err, ErrMasterSecretUnavailable) {
		t.Fatalf("wrong entropy: %v", err)
	}

	if _, err := NewDPAPIProvider(filepath.Join(dir, "nope"), nil); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing blob: %v", err)
	}
	if _, err := NewDPAPIProvider(dir, nil); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("directory is not a blob: %v", err)
	}

	junk := filepath.Join(dir, "junk.bin")
	_ = os.WriteFile(junk, []byte("***not base64***"), 0o600)
	jp, _ := NewDPAPIProvider(junk, nil)
	if _, err := jp.GetMasterSecret(); !errors.Is(err, ErrMasterSecretUnavailable) {
		t.Fatalf("invalid base64: %v", err)
	}

	// File vanishes after construction.
	gone := filepath.Join(dir, "gone.bin")
	_ = os.WriteFile(gone, []byte("QQ=="), 0o600)
	gp, _ := NewDPAPIProvider(gone, nil)
	_ = os.Remove(gone)
	if _, err := gp.GetMasterSecret(); err == nil {
		t.Fatal("read of vanished file succeeded")
	}
}

func TestDPAPIEmptyUnsealRejected(t *testing.T) {
	useFakeDPAPI(t)
	dpapiUnprotect = func(_, _ []byte) ([]byte, error) { return []byte{}, nil }
	path := filepath.Join(secureDir(t), "b.bin")
	_ = os.WriteFile(path, []byte("QQ=="), 0o600)
	p, _ := NewDPAPIProvider(path, nil)
	if _, err := p.GetMasterSecret(); !errors.Is(err, ErrMasterSecretUnavailable) {
		t.Fatalf("empty secret: %v", err)
	}
	_ = os.Remove(path)
	if _, err := p.GetMasterSecret(); !errors.Is(err, ErrMasterSecretUnavailable) {
		t.Fatalf("vanished blob must also be 'unavailable': %v", err)
	}
}

func TestSealDPAPIRejectsEmptySecret(t *testing.T) {
	useFakeDPAPI(t)
	if err := SealDPAPI(nil, filepath.Join(secureDir(t), "b"), nil); err == nil {
		t.Fatal("empty secret sealed")
	}
}

func TestStatRegularPermissionIsNotNotFound(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("chmod 000 does not deny access on Windows (Unix-only permission semantics)")
	}
	if os.Geteuid() == 0 {
		t.Skip("root bypasses directory permissions")
	}
	dir := secureDir(t)
	locked := filepath.Join(dir, "locked")
	_ = os.Mkdir(locked, 0o000)
	t.Cleanup(func() { _ = os.Chmod(locked, 0o700) })
	err := statRegular(filepath.Join(locked, "blob"), "x")
	if err == nil || errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("permission error must not be reported as not-found: %v", err)
	}
}

func TestDPAPIRotate(t *testing.T) {
	useFakeDPAPI(t)
	dir := secureDir(t)
	path := filepath.Join(dir, "sealed.bin")
	_ = SealDPAPI([]byte("old"), path, nil)
	p, _ := NewDPAPIProvider(path, nil)
	nw, err := p.RotateMasterSecret()
	if err != nil || len(nw) != MasterSecretSize {
		t.Fatalf("rotate: %x %v", nw, err)
	}
	got, _ := p.GetMasterSecret()
	if !bytes.Equal(got, nw) {
		t.Fatal("blob was not replaced with the new secret")
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("temp files left behind: %v", entries)
	}

	dpapiProtect = func(_, _ []byte) ([]byte, error) { return nil, errors.New("seal boom") }
	if _, err := p.RotateMasterSecret(); err == nil {
		t.Fatal("seal failure must propagate")
	}
	after, _ := p.GetMasterSecret()
	if !bytes.Equal(after, nw) {
		t.Fatal("failed rotation must leave the old blob intact")
	}
}

func TestSealDPAPIFileErrors(t *testing.T) {
	useFakeDPAPI(t)
	dir := secureDir(t)
	file := filepath.Join(dir, "f")
	_ = os.WriteFile(file, nil, 0o600)
	// Parent is a regular file → MkdirAll fails.
	if err := SealDPAPI([]byte("x"), filepath.Join(file, "x", "blob"), nil); err == nil {
		t.Fatal("expected mkdir failure")
	}
	// Target is an existing directory → rename fails and temp file is cleaned.
	target := filepath.Join(dir, "d")
	_ = os.Mkdir(target, 0o700)
	if err := SealDPAPI([]byte("x"), target, nil); err == nil {
		t.Fatal("expected rename failure")
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if e.Name() != "f" && e.Name() != "d" {
			t.Fatalf("leftover %s", e.Name())
		}
	}
	// A read-only directory denies file creation (Unix permission semantics;
	// on Windows the 0o500 mode bits do not restrict anything).
	if os.Geteuid() != 0 && runtime.GOOS != "windows" {
		ro := filepath.Join(dir, "ro")
		_ = os.Mkdir(ro, 0o500)
		if err := SealDPAPI([]byte("x"), filepath.Join(ro, "blob"), nil); err == nil {
			t.Fatal("expected create-temp failure")
		}
	}
	dpapiProtect = func(_, _ []byte) ([]byte, error) { return nil, errors.New("x") }
	if err := SealDPAPI([]byte("x"), filepath.Join(dir, "z"), nil); err == nil {
		t.Fatal("protect failure must propagate")
	}
}

func TestDPAPIUnsupportedOffWindows(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("real DPAPI on Windows; see dpapi_windows_test.go")
	}
	if _, err := platformDPAPIProtect(nil, nil); !errors.Is(err, ErrUnsupportedPlatform) {
		t.Fatalf("got %v", err)
	}
	if _, err := platformDPAPIUnprotect(nil, nil); !errors.Is(err, ErrUnsupportedPlatform) {
		t.Fatalf("got %v", err)
	}
}

// RGT-551: the blob is read through secfile, so one that other accounts can
// read (here: group/other permission bits; on Windows an ACL, see
// dpapi_windows_test.go) is refused, and the diagnosis escape accepts it
// with a warning.
func TestDPAPIRefusesLooseBlob(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix permission bits; see dpapi_windows_test.go for the ACL")
	}
	useFakeDPAPI(t)
	path := filepath.Join(secureDir(t), "sealed.bin")
	if err := SealDPAPI([]byte("s3cret"), path, nil); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	p, err := NewDPAPIProvider(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = p.GetMasterSecret()
	if !errors.Is(err, ErrMasterSecretUnavailable) || !errors.Is(err, secfile.ErrInsecure) ||
		!strings.Contains(err.Error(), EnvInsecureKeyACL) {
		t.Fatalf("a group/other-readable blob must be refused with the escape named: %v", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := p.GetMasterSecret(); err != nil || string(got) != "s3cret" {
		t.Fatalf("after chmod 600: %q %v", got, err)
	}
}

// The ACL escape is for Windows ACLs only; this pins that the platform
// provider passes the option through and that a blob over the size limit is
// refused.
func TestDPAPIBlobSizeLimit(t *testing.T) {
	useFakeDPAPI(t)
	path := filepath.Join(secureDir(t), "big.bin")
	if err := os.WriteFile(path, bytes.Repeat([]byte("A"), maxDPAPIBlobFile+1), 0o600); err != nil {
		t.Fatal(err)
	}
	p, err := NewDPAPIProvider(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.GetMasterSecret(); !errors.Is(err, secfile.ErrTooLarge) {
		t.Fatalf("oversized blob: %v", err)
	}
}
