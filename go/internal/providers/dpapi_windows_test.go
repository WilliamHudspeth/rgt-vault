//go:build windows

package providers

import (
	"bytes"
	"errors"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/secfile"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/winacltest"
)

// Real CryptProtectData/CryptUnprotectData round trip (flags=4).
func TestDPAPIRealRoundTrip(t *testing.T) {
	secret := seq32()
	path := filepath.Join(t.TempDir(), "sealed.bin")
	if err := SealDPAPI(secret, path, nil); err != nil {
		t.Fatal(err)
	}
	p, err := NewDPAPIProvider(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	got, err := p.GetMasterSecret()
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("round trip: %x %v", got, err)
	}
}

func TestDPAPIRealEntropy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sealed.bin")
	if err := SealDPAPI([]byte("s3cret"), path, []byte("pepper")); err != nil {
		t.Fatal(err)
	}
	good, _ := NewDPAPIProvider(path, []byte("pepper"))
	if got, err := good.GetMasterSecret(); err != nil || string(got) != "s3cret" {
		t.Fatalf("%q %v", got, err)
	}
	bad, _ := NewDPAPIProvider(path, []byte("wrong"))
	if _, err := bad.GetMasterSecret(); err == nil {
		t.Fatal("wrong entropy must fail")
	}
	none, _ := NewDPAPIProvider(path, nil)
	if _, err := none.GetMasterSecret(); err == nil {
		t.Fatal("missing entropy must fail")
	}
}

func TestDPAPIRealRotate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sealed.bin")
	if err := SealDPAPI([]byte("old"), path, nil); err != nil {
		t.Fatal(err)
	}
	p, _ := NewDPAPIProvider(path, nil)
	nw, err := p.RotateMasterSecret()
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := p.GetMasterSecret(); !bytes.Equal(got, nw) {
		t.Fatal("rotate did not persist")
	}
}

func TestDPAPIRealGarbageBlob(t *testing.T) {
	if _, err := platformDPAPIUnprotect([]byte("not a dpapi blob"), nil); err == nil {
		t.Fatal("garbage must fail")
	}
}

// RGT-551: a blob whose ACL names another account (or Everyone, or Users) is
// refused, because the machine-scope seal lets that account unseal it; the
// insecure-ACL escape accepts it with a warning (diagnosis only).
func TestDPAPIRealRefusesLooseBlobACL(t *testing.T) {
	secret := seq32()
	path := filepath.Join(t.TempDir(), "sealed.bin")
	if err := SealDPAPI(secret, path, nil); err != nil {
		t.Fatal(err)
	}
	winacltest.AssertOwnerOnly(t, path) // SealDPAPI itself makes it owner-only
	p, _ := NewDPAPIProvider(path, nil)
	if got, err := p.GetMasterSecret(); err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("owner-only blob: %x %v", got, err)
	}

	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	me := "(A;;FA;;;" + u.User.Sid.String() + ")" // the test must still be able to read it
	for name, sddl := range map[string]string{
		"everyone": "D:P" + me + "(A;;FA;;;WD)",
		"users":    "D:P" + me + "(A;;FA;;;SY)(A;;FR;;;BU)",
		"guest":    "D:P" + me + "(A;;FA;;;SY)(A;;FR;;;LG)",
	} {
		sd, err := windows.SecurityDescriptorFromString(sddl)
		if err != nil {
			t.Fatal(err)
		}
		dacl, _, _ := sd.DACL()
		if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
			windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		_, err = p.GetMasterSecret()
		if !errors.Is(err, ErrMasterSecretUnavailable) || !errors.Is(err, secfile.ErrInsecure) {
			t.Errorf("%s: a loose blob must be refused: %v", name, err)
		}
		var warned []string
		lax, _ := NewDPAPIProviderWithOptions(path, nil, secfile.Options{InsecureACL: true, Warn: func(s string) { warned = append(warned, s) }})
		if got, err := lax.GetMasterSecret(); err != nil || !bytes.Equal(got, secret) || len(warned) != 1 {
			t.Errorf("%s: escape: %x %v warned=%v", name, got, err, warned)
		}
	}
}

// The platform provider passes RGT_VAULT_INSECURE_KEY_ACL=1 on to the blob
// read, and without it refuses a loose blob (review LOW-3, mutant W7).
func TestPlatformProviderInsecureACLEscape(t *testing.T) {
	secret := seq32()
	path := filepath.Join(t.TempDir(), "sealed.bin")
	if err := SealDPAPI(secret, path, nil); err != nil {
		t.Fatal(err)
	}
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;" + u.User.Sid.String() + ")(A;;FA;;;SY)(A;;FR;;;BU)")
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, _ := sd.DACL()
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
	lookup := func(escape string) func(string) (string, bool) {
		return func(k string) (string, bool) {
			switch k {
			case EnvDPAPIBlob:
				return path, true
			case EnvInsecureKeyACL:
				return escape, escape != ""
			}
			return "", false
		}
	}
	p, err := platformProviderFor("windows", lookup(""))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.GetMasterSecret(); !errors.Is(err, secfile.ErrInsecure) {
		t.Fatalf("without the escape: %v", err)
	}
	p, err = platformProviderFor("windows", lookup("1"))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := p.GetMasterSecret(); err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("with the escape: %x %v", got, err)
	}
}
