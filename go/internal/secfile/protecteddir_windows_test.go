//go:build windows

package secfile

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/winacltest"
)

func TestSDDLRights(t *testing.T) {
	for in, want := range map[string]uint32{
		"":         0,
		"FA":       0x1f01ff,
		"0x1301bf": 0x1301bf,
		"GA":       0x10000000,
		"FRFX":     0x120089 | 0x1200a0,
		"SDWDWO":   0x10000 | 0x40000 | 0x80000,
		"DT":       0x40,
	} {
		got, err := sddlRights(in)
		if err != nil || got != want {
			t.Errorf("%q: got %#x %v, want %#x", in, got, err, want)
		}
	}
	for _, bad := range []string{"F", "ZZ", "0xZZ", "FAX"} {
		if _, err := sddlRights(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestWriterACE(t *testing.T) {
	me, _ := windows.StringToSid("S-1-5-21-1-2-3-1001")
	trusted, err := protectedDirTrusted()
	if err != nil {
		t.Fatal(err)
	}
	trusted = append(trusted, me)
	for _, c := range []struct {
		name string
		ace  string
		mask uint32
		bad  bool
	}{
		{"users full", "A;OICI;FA;;;BU", dirWriteMask, true},
		{"users modify", "A;OICI;0x1301bf;;;BU", dirWriteMask, true},
		{"users add file", "A;;0x2;;;BU", dirWriteMask, true},
		{"users add file, ancestor", "A;;0x2;;;BU", ancestorWriteMask, false},
		{"users delete child, ancestor", "A;;0x40;;;BU", ancestorWriteMask, true},
		{"users write dac", "A;;0x40000;;;WD", ancestorWriteMask, true},
		{"generic all", "A;;GA;;;AU", ancestorWriteMask, true},
		{"users read", "A;OICI;FRFX;;;BU", dirWriteMask, false},
		{"inherit-only modify", "A;OICIIO;0x1301bf;;;BU", dirWriteMask, false},
		{"deny", "D;;FA;;;BU", dirWriteMask, false},
		{"system", "A;OICI;FA;;;SY", dirWriteMask, false},
		{"administrators", "A;OICI;FA;;;BA", dirWriteMask, false},
		{"me", "A;OICI;FA;;;S-1-5-21-1-2-3-1001", dirWriteMask, false},
		{"trustedinstaller", "A;OICI;FA;;;S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464", dirWriteMask, false},
		{"creator owner", "A;OICI;FA;;;CO", dirWriteMask, false},
	} {
		who, err := writerACE(c.ace, c.mask, trusted)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if (who != "") != c.bad {
			t.Errorf("%s: got %q, bad=%v", c.name, who, c.bad)
		}
	}
	if _, err := writerACE("A;;ZZ;;;BU", dirWriteMask, trusted); err == nil {
		t.Error("unknown right accepted")
	}
	if _, err := writerACE("A;;FA", dirWriteMask, trusted); err == nil {
		t.Error("short ACE accepted")
	}
}

// CheckProtectedDir on real directories (the directory and its owner and
// ACL; the ancestors are the test machine's own, so the per-directory check
// is called directly).
func TestCheckDirACL(t *testing.T) {
	trusted, err := protectedDirTrusted()
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "freeze")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	me := meSID(t)
	setDACL(t, dir, "D:P(A;OICI;FA;;;"+me+")(A;OICI;FA;;;SY)")
	if err := checkDirACL(dir, dirWriteMask, true, trusted); err != nil {
		t.Fatalf("owner-only directory refused: %v", err)
	}
	winacltest.Loosen(t, dir) // Everyone: full control
	err = checkDirACL(dir, dirWriteMask, true, trusted)
	if err == nil || !strings.Contains(err.Error(), "Everyone") || !strings.Contains(err.Error(), "icacls") {
		t.Fatalf("Everyone full control accepted or unhelpful: %v", err)
	}
	setDACL(t, dir, "D:P(A;OICI;FA;;;"+me+")(A;OICI;FA;;;SY)(A;OICI;0x1301bf;;;BU)")
	if err := checkDirACL(dir, dirWriteMask, true, trusted); err == nil || !strings.Contains(err.Error(), "Users") {
		t.Fatalf("Users modify accepted: %v", err)
	}
	setDACL(t, dir, "D:P(A;OICI;FA;;;"+me+")(A;OICI;FA;;;SY)(A;OICI;FRFX;;;BU)")
	if err := checkDirACL(dir, dirWriteMask, true, trusted); err != nil {
		t.Fatalf("Users read-only refused: %v", err)
	}
	// The whole chain: a directory somewhere else on the volume that the
	// whole of CheckProtectedDir walks is checked against the real ACLs; a
	// loose leaf is refused whatever the ancestors are.
	setDACL(t, dir, "D:P(A;OICI;FA;;;"+me+")(A;OICI;FA;;;SY)(A;OICI;FA;;;WD)")
	if err := CheckProtectedDir(dir); err == nil || !strings.Contains(err.Error(), "Everyone") {
		t.Fatalf("CheckProtectedDir accepted a loose leaf: %v", err)
	}
}
