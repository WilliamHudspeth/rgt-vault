package secfile

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// keyDir returns a fresh 0700 directory under t.TempDir().
func keyDir(t *testing.T) string {
	t.Helper()
	d := filepath.Join(secureTemp(t), "keys")
	if err := os.Mkdir(d, 0o700); err != nil {
		t.Fatal(err)
	}
	return d
}

// secureTemp is t.TempDir() made 0700: with a umask of 002 the temp dir is
// group-writable and (rightly) refused as an ancestor.
func secureTemp(t *testing.T) string {
	t.Helper()
	d := t.TempDir()
	if err := os.Chmod(d, 0o700); err != nil {
		t.Fatal(err)
	}
	return d
}

func TestCreateOpenReplace(t *testing.T) {
	d := keyDir(t)
	p := filepath.Join(d, "a.key")
	if err := CreateSecret(p, []byte("one\n")); err != nil {
		t.Fatalf("CreateSecret: %v", err)
	}
	got, err := OpenSecret(p, Options{})
	if err != nil || string(got) != "one\n" {
		t.Fatalf("OpenSecret = %q, %v", got, err)
	}
	// Never overwritten.
	err = CreateSecret(p, []byte("two\n"))
	if !errors.Is(err, fs.ErrExist) {
		t.Fatalf("second CreateSecret = %v, want fs.ErrExist", err)
	}
	if got, _ := OpenSecret(p, Options{}); string(got) != "one\n" {
		t.Fatalf("file was overwritten: %q", got)
	}
	if err := ReplaceSecret(p, []byte("three\n")); err != nil {
		t.Fatalf("ReplaceSecret: %v", err)
	}
	if got, err := OpenSecret(p, Options{}); err != nil || string(got) != "three\n" {
		t.Fatalf("after replace = %q, %v", got, err)
	}
	ents, _ := os.ReadDir(d)
	if len(ents) != 1 {
		t.Fatalf("temp file left behind: %v", ents)
	}
}

func TestOpenMissing(t *testing.T) {
	_, err := OpenSecret(filepath.Join(keyDir(t), "nope.key"), Options{})
	if !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("err = %v, want fs.ErrNotExist", err)
	}
}

func TestSizeLimit(t *testing.T) {
	d := keyDir(t)
	p := filepath.Join(d, "big.key")
	if err := CreateSecret(p, bytes.Repeat([]byte("x"), 129)); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenSecret(p, Options{MaxSize: 128}); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("129 bytes with limit 128: err = %v, want ErrTooLarge", err)
	}
	if _, err := OpenSecret(p, Options{MaxSize: 129}); err != nil {
		t.Fatalf("129 bytes with limit 129: %v", err)
	}
	if got := (Options{}).maxSize(); got != DefaultMaxSize {
		t.Fatalf("default max size = %d", got)
	}
}

func TestCreateNeedsParent(t *testing.T) {
	err := CreateSecret(filepath.Join(t.TempDir(), "missing", "a.key"), []byte("x"))
	if err == nil || !strings.Contains(err.Error(), "does not exist") {
		t.Fatalf("err = %v, want 'does not exist'", err)
	}
	err = ReplaceSecret(filepath.Join(t.TempDir(), "missing", "a.key"), []byte("x"))
	if err == nil {
		t.Fatal("ReplaceSecret without a parent succeeded")
	}
}

func TestEnsureDir(t *testing.T) {
	d := filepath.Join(secureTemp(t), "a", "b", "keys")
	if err := EnsureDir(d); err != nil {
		t.Fatalf("EnsureDir: %v", err)
	}
	if fi, err := os.Stat(d); err != nil || !fi.IsDir() {
		t.Fatalf("not created: %v", err)
	}
	if err := EnsureDir(d); err != nil { // idempotent
		t.Fatalf("EnsureDir again: %v", err)
	}
	if err := CheckDir(filepath.Join(d, "missing")); err == nil {
		t.Fatal("CheckDir of a missing dir succeeded")
	}
	f := filepath.Join(d, "file")
	if err := CreateSecret(f, []byte("x")); err != nil {
		t.Fatal(err)
	}
	if err := EnsureDir(f); err == nil {
		t.Fatal("EnsureDir over a file succeeded")
	}
}

func TestOptionsWarn(t *testing.T) {
	var got string
	Options{Warn: func(s string) { got = s }}.warn("hi")
	Options{}.warn("ignored") // nil Warn is fine
	if got != "hi" {
		t.Fatalf("warn = %q", got)
	}
}

func TestLockAndTryLock(t *testing.T) {
	p := filepath.Join(keyDir(t), "k.lock")
	unlock, err := Lock(p)
	if err != nil {
		t.Fatal(err)
	}
	// A second handle (same process) cannot take it.
	if _, err := TryLock(p, 0); !errors.Is(err, ErrLockTimeout) {
		t.Fatalf("TryLock while held: %v", err)
	}
	start := time.Now()
	if _, err := TryLock(p, 100*time.Millisecond); !errors.Is(err, ErrLockTimeout) || time.Since(start) < 100*time.Millisecond {
		t.Fatalf("TryLock with a deadline: %v after %v", err, time.Since(start))
	}
	// Lock blocks until the holder releases.
	got := make(chan func(), 1)
	go func() {
		u, err := Lock(p)
		if err != nil {
			t.Error(err)
		}
		got <- u
	}()
	select {
	case <-got:
		t.Fatal("Lock did not block")
	case <-time.After(100 * time.Millisecond):
	}
	unlock()
	select {
	case u := <-got:
		u()
	case <-time.After(5 * time.Second):
		t.Fatal("Lock did not get the released lock")
	}
	u, err := TryLock(p, 0)
	if err != nil {
		t.Fatalf("TryLock of a free lock: %v", err)
	}
	u()
	if _, err := Lock(filepath.Join(t.TempDir(), "missing", "x.lock")); err == nil {
		t.Fatal("Lock in a missing directory succeeded")
	}
	if _, err := TryLock(filepath.Join(t.TempDir(), "missing", "x.lock"), 0); err == nil || errors.Is(err, ErrLockTimeout) {
		t.Fatalf("TryLock in a missing directory: %v", err)
	}
}

// Platform-neutral parts of CheckCreatable (the permission rows are in the
// Unix tests).
func TestCheckCreatableNeutral(t *testing.T) {
	base := keyDir(t)
	deep := filepath.Join(base, "a", "b")
	if err := CheckCreatable(deep); err != nil {
		t.Fatalf("CheckCreatable: %v", err)
	}
	if _, err := os.Stat(filepath.Join(base, "a")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("CheckCreatable created a directory")
	}
	if err := CheckCreatable(base); err != nil {
		t.Fatalf("existing dir: %v", err)
	}
	f := filepath.Join(base, "file")
	if err := CreateSecret(f, []byte("x")); err != nil {
		t.Fatal(err)
	}
	if err := CheckCreatable(filepath.Join(f, "x")); err == nil {
		t.Fatal("CheckCreatable under a regular file succeeded")
	}
	if err := CheckDir(f); err == nil {
		t.Fatal("CheckDir(regular file) succeeded")
	}
}

// ReplaceSecret over a non-empty directory: the rename fails and the temp
// file is removed (all platforms).
func TestReplaceSecretRenameFails(t *testing.T) {
	d := keyDir(t)
	sub := filepath.Join(d, "sub")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "x"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ReplaceSecret(sub, []byte("x")); err == nil {
		t.Fatal("ReplaceSecret over a non-empty directory succeeded")
	}
	ents, _ := os.ReadDir(d)
	for _, e := range ents {
		if strings.Contains(e.Name(), ".tmp-") {
			t.Fatalf("temp file left behind: %s", e.Name())
		}
	}
	if err := ReplaceSecret(filepath.Join(d, "missing", "k"), []byte("x")); err == nil {
		t.Fatal("ReplaceSecret into a missing dir succeeded")
	}
}

// RGT-515 (review L4): OpenSecret reads into ONE buffer sized from the file,
// so no chunk copies are left behind that the caller cannot wipe. io.ReadAll
// grows in steps and ends with a differently sized slice.
func TestOpenSecretSingleBuffer(t *testing.T) {
	d := keyDir(t)
	for _, n := range []int{1, 100, 481, 3000, 4096} {
		p := filepath.Join(d, fmt.Sprintf("big%d.key", n))
		want := bytes.Repeat([]byte{'k'}, n)
		if err := CreateSecret(p, want); err != nil {
			t.Fatal(err)
		}
		got, err := OpenSecret(p, Options{MaxSize: 4096})
		if err != nil {
			t.Fatalf("%d bytes: %v", n, err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("%d bytes: content differs", n)
		}
		if cap(got) != n+1 {
			t.Errorf("%d bytes: capacity %d, want exactly %d (one buffer sized from the file)", n, cap(got), n+1)
		}
	}
	// An empty file is still read (and still an empty result, not an error).
	p := filepath.Join(d, "empty.key")
	if err := CreateSecret(p, nil); err != nil {
		t.Fatal(err)
	}
	if got, err := OpenSecret(p, Options{MaxSize: 4096}); err != nil || len(got) != 0 {
		t.Fatalf("empty file: %q %v", got, err)
	}
	// One byte over the limit is refused.
	p = filepath.Join(d, "over.key")
	if err := CreateSecret(p, bytes.Repeat([]byte{'k'}, 4097)); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenSecret(p, Options{MaxSize: 4096}); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("oversize: %v", err)
	}
}
