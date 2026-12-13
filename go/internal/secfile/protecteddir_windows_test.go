//go:build windows

package secfile

import (
	"os"
	"os/exec"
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
		// files is the mask for files made in the directory (the freeze folder itself)
		files uint32
	}{
		{"users full", "A;OICI;FA;;;BU", dirWriteMask, true, 0},
		{"users modify", "A;OICI;0x1301bf;;;BU", dirWriteMask, true, 0},
		{"users add file", "A;;0x2;;;BU", dirWriteMask, true, 0},
		{"users add file, ancestor", "A;;0x2;;;BU", ancestorWriteMask, false, 0},
		{"users delete child, ancestor", "A;;0x40;;;BU", ancestorWriteMask, true, 0},
		{"users write dac", "A;;0x40000;;;WD", ancestorWriteMask, true, 0},
		{"generic all", "A;;GA;;;AU", ancestorWriteMask, true, 0},
		{"users read", "A;OICI;FRFX;;;BU", dirWriteMask, false, 0},
		// An inherit-only entry does not apply to the folder, but the freeze file made in it inherits
		// it (RGT-553 review MED-2): it matters for the folder being checked, not for an ancestor.
		{"inherit-only modify, files inherit it", "A;OIIO;0x1301bf;;;BU", dirWriteMask, true, fileRemoveMask},
		{"inherit-only modify, ancestor", "A;OICIIO;0x1301bf;;;BU", ancestorWriteMask, false, 0},
		{"inherit-only modify, subfolders only", "A;CIIO;0x1301bf;;;BU", dirWriteMask, false, fileRemoveMask},
		{"inherit-only add file only", "A;OIIO;0x2;;;BU", dirWriteMask, false, fileRemoveMask},
		{"inherit-only delete on files", "A;OIIO;0x10000;;;AU", dirWriteMask, true, fileRemoveMask},
		{"inherited into a drive root child", "A;OICIID;0x1301bf;;;AU", dirWriteMask, true, fileRemoveMask},
		// A conditional allow entry grants like an allow entry (RGT-553 review LOW-1).
		{"conditional allow", "XA;OICI;FA;;;WD;(Member_of {SID(WD)})", dirWriteMask, true, fileRemoveMask},
		{"audit entry", "AU;SA;FA;;;WD", dirWriteMask, false, fileRemoveMask},
		{"deny", "D;;FA;;;BU", dirWriteMask, false, 0},
		{"system", "A;OICI;FA;;;SY", dirWriteMask, false, 0},
		{"administrators", "A;OICI;FA;;;BA", dirWriteMask, false, 0},
		{"me", "A;OICI;FA;;;S-1-5-21-1-2-3-1001", dirWriteMask, false, 0},
		{"trustedinstaller", "A;OICI;FA;;;S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464", dirWriteMask, false, 0},
		{"creator owner", "A;OICI;FA;;;CO", dirWriteMask, false, 0},
	} {
		who, err := writerACE(c.ace, c.mask, c.files, trusted)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if (who != "") != c.bad {
			t.Errorf("%s: got %q, bad=%v", c.name, who, c.bad)
		}
	}
	if _, err := writerACE("A;;ZZ;;;BU", dirWriteMask, 0, trusted); err == nil {
		t.Error("unknown right accepted")
	}
	if _, err := writerACE("A;;FA", dirWriteMask, 0, trusted); err == nil {
		t.Error("short ACE accepted")
	}
	if _, err := writerACE("QQ;;FA;;;BU", dirWriteMask, 0, trusted); err == nil {
		t.Error("unknown ACE type accepted: a check must fail closed")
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
	if err := checkDirACL(dir, dirWriteMask, fileRemoveMask, true, trusted); err != nil {
		t.Fatalf("owner-only directory refused: %v", err)
	}
	winacltest.Loosen(t, dir) // Everyone: full control
	err = checkDirACL(dir, dirWriteMask, fileRemoveMask, true, trusted)
	if err == nil || !strings.Contains(err.Error(), "Everyone") || !strings.Contains(err.Error(), "icacls") {
		t.Fatalf("Everyone full control accepted or unhelpful: %v", err)
	}
	setDACL(t, dir, "D:P(A;OICI;FA;;;"+me+")(A;OICI;FA;;;SY)(A;OICI;0x1301bf;;;BU)")
	if err := checkDirACL(dir, dirWriteMask, fileRemoveMask, true, trusted); err == nil || !strings.Contains(err.Error(), "Users") {
		t.Fatalf("Users modify accepted: %v", err)
	}
	setDACL(t, dir, "D:P(A;OICI;FA;;;"+me+")(A;OICI;FA;;;SY)(A;OICI;FRFX;;;BU)")
	if err := checkDirACL(dir, dirWriteMask, fileRemoveMask, true, trusted); err != nil {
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

// evalDirACL on its own, so that each leg is pinned: the owner (an owner can
// always rewrite the ACL), a missing or NULL DACL, a loose entry.
func TestEvalDirACL(t *testing.T) {
	me, _ := windows.StringToSid("S-1-5-21-1-2-3-1001")
	foreign, _ := windows.StringToSid("S-1-5-21-1-2-3-4242")
	trusted, err := protectedDirTrusted()
	if err != nil {
		t.Fatal(err)
	}
	trusted = append(trusted, me)
	const owner = "O:S-1-5-21-1-2-3-1001" // the SDDL text is only used for its D: part
	good := owner + "D:P(A;OICI;FA;;;SY)"
	if err := evalDirACL("directory", `C:\x`, me, true, nil, good, dirWriteMask, fileRemoveMask, true, trusted); err != nil {
		t.Fatalf("trusted owner and DACL refused: %v", err)
	}
	if err := evalDirACL("directory", `C:\x`, foreign, true, nil, good, dirWriteMask, fileRemoveMask, true, trusted); err == nil ||
		!strings.Contains(err.Error(), "owned by") {
		t.Errorf("an untrusted owner was accepted: %v", err)
	}
	if err := evalDirACL("directory", `C:\x`, nil, true, nil, good, dirWriteMask, fileRemoveMask, true, trusted); err == nil {
		t.Error("an unreadable owner was accepted")
	}
	if err := evalDirACL("directory", `C:\x`, me, false, nil, good, dirWriteMask, fileRemoveMask, true, trusted); err == nil {
		t.Error("a NULL DACL was accepted")
	}
	if err := evalDirACL("directory", `C:\x`, me, true, os.ErrInvalid, good, dirWriteMask, fileRemoveMask, true, trusted); err == nil {
		t.Error("an unreadable DACL was accepted")
	}
	if err := evalDirACL("directory", `C:\x`, me, true, nil, owner+"D:P(A;OICI;FA;;;WD)", dirWriteMask, fileRemoveMask, true, trusted); err == nil {
		t.Error("Everyone was accepted")
	}
}

func TestMasks(t *testing.T) {
	if ancestorWriteMask == 0 || dirWriteMask == 0 || fileRemoveMask == 0 {
		t.Fatal("a mask is empty: nothing would be checked")
	}
}

// The ancestors are really walked: a leaf with a perfect ACL under a folder
// that lets Users delete or rename it is refused.
func TestCheckProtectedDirWalksAncestors(t *testing.T) {
	// The check reports resolved (long) names; the runner's TEMP is an 8.3
	// short name (C:\Users\RUNNER~1\...), so compare against the resolved path.
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(base, "outer")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	me := meSID(t)
	leaf := filepath.Join(root, "freeze")
	if err := os.Mkdir(leaf, 0o700); err != nil {
		t.Fatal(err)
	}
	setDACL(t, leaf, "D:P(A;OICI;FA;;;"+me+")(A;OICI;FA;;;SY)")
	setDACL(t, root, "D:P(A;OICI;FA;;;"+me+")(A;OICI;FA;;;SY)")
	if err := CheckProtectedDir(leaf); err != nil {
		t.Fatalf("clean chain refused: %v", err)
	}
	// Users may create files and folders in an ancestor (ProgramData does): fine.
	setDACL(t, root, "D:P(A;OICI;FA;;;"+me+")(A;OICI;FA;;;SY)(A;;0x6;;;BU)")
	if err := CheckProtectedDir(leaf); err != nil {
		t.Fatalf("create-only ancestor refused: %v", err)
	}
	// ...but not delete files in it, which would let them rename the leaf away.
	setDACL(t, root, "D:P(A;OICI;FA;;;"+me+")(A;OICI;FA;;;SY)(A;;0x40;;;BU)")
	if err := CheckProtectedDir(leaf); err == nil || !strings.Contains(err.Error(), "Users") || !strings.Contains(err.Error(), root) {
		t.Fatalf("an ancestor that Users may delete from was accepted: %v", err)
	}
	setDACL(t, root, "D:P(A;OICI;FA;;;"+me+")(A;OICI;FA;;;SY)(A;;0x40000;;;AU)")
	if err := CheckProtectedDir(leaf); err == nil {
		t.Fatal("an ancestor whose ACL Authenticated Users may change was accepted")
	}
}

// RGT-553 review MED-2: an inherit-only entry does not apply to the folder
// but the freeze file made in it inherits it, so it counts.
func TestCheckProtectedDirInheritOnlyEntries(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "freeze")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	me := meSID(t)
	base := "D:P(A;OICI;FA;;;" + me + ")(A;OICI;FA;;;SY)"
	for name, extra := range map[string]string{
		"inherit-only modify for users":   "(A;OIIO;0x1301bf;;;BU)",
		"inherit-only modify, both flags": "(A;OICIIO;0x1301bf;;;AU)",
		"inherit-only delete":             "(A;OIIO;0x10000;;;BU)",
		"inherit-only write dac":          "(A;OIIO;0x40000;;;BU)",
		"conditional allow for everyone":  "(XA;OICI;FA;;;WD;(Member_of {SID(WD)}))",
		"conditional inherit-only modify": "(XA;OIIO;0x1301bf;;;WD;(Member_of {SID(WD)}))",
	} {
		setDACL(t, dir, base+extra)
		if err := CheckProtectedDir(dir); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for name, extra := range map[string]string{
		"inherit-only for subfolders only": "(A;CIIO;0x1301bf;;;BU)",
		"inherit-only read":                "(A;OIIO;FRFX;;;BU)",
		"inherit-only creator owner":       "(A;OICIIO;FA;;;CO)",
		"deny":                             "(D;OICI;FA;;;BU)",
	} {
		setDACL(t, dir, base+extra)
		if err := CheckProtectedDir(dir); err != nil {
			t.Errorf("%s: refused: %v", name, err)
		}
	}
}

func TestCheckProtectedFile(t *testing.T) {
	dir := t.TempDir()
	me := meSID(t)
	f := filepath.Join(dir, "frozen")
	if err := CheckProtectedFile(f); err != nil {
		t.Fatalf("a missing file must be fine: %v", err)
	}
	if err := os.WriteFile(f, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	setDACL(t, f, "D:P(A;;FA;;;"+me+")(A;;FA;;;SY)")
	if err := CheckProtectedFile(f); err != nil {
		t.Fatalf("owner-only freeze file refused: %v", err)
	}
	for name, extra := range map[string]string{
		"users modify":  "(A;;0x1301bf;;;BU)",
		"users delete":  "(A;;0x10000;;;BU)",
		"auth users ac": "(A;;0x40000;;;AU)",
		"everyone full": "(A;;FA;;;WD)",
	} {
		setDACL(t, f, "D:P(A;;FA;;;"+me+")(A;;FA;;;SY)"+extra)
		if err := CheckProtectedFile(f); err == nil || !strings.Contains(err.Error(), "freeze file") {
			t.Errorf("%s: accepted or unclear: %v", name, err)
		}
	}
	setDACL(t, f, "D:P(A;;FA;;;"+me+")(A;;FA;;;SY)(A;;FR;;;BU)(A;;0x2;;;BU)")
	if err := CheckProtectedFile(f); err != nil {
		t.Errorf("read and overwrite do not lift a freeze: %v", err)
	}
}

// CheckWriteProtectedFile also refuses an entry that lets another account
// write or append (RGT-510 review); reading, and the checks of the freeze file,
// still hold. Mutation check: using fileRemoveMask lets "users write" pass.
func TestCheckWriteProtectedFile(t *testing.T) {
	dir := t.TempDir()
	me := meSID(t)
	f := filepath.Join(dir, "state")
	if err := CheckWriteProtectedFile(f); err != nil {
		t.Fatalf("a missing file must be fine: %v", err)
	}
	if err := os.WriteFile(f, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	base := "D:P(A;;FA;;;" + me + ")(A;;FA;;;SY)"
	setDACL(t, f, base+"(A;;FR;;;BU)")
	if err := CheckWriteProtectedFile(f); err != nil {
		t.Fatalf("read access for others is not a write: %v", err)
	}
	for name, extra := range map[string]string{
		"users write data": "(A;;0x2;;;BU)",
		"users append":     "(A;;0x4;;;BU)",
		"users generic w":  "(A;;GW;;;BU)",
		"users modify":     "(A;;0x1301bf;;;BU)",
		"users delete":     "(A;;0x10000;;;BU)",
		"everyone full":    "(A;;FA;;;WD)",
	} {
		setDACL(t, f, base+extra)
		if err := CheckWriteProtectedFile(f); err == nil || !strings.Contains(err.Error(), "state file") {
			t.Errorf("%s: accepted or unclear: %v", name, err)
		}
	}
}

// RealPath resolves 8.3 short names and a subst drive (RGT-553 review LOW-5).
func TestRealPathShortNames(t *testing.T) {
	base := t.TempDir()
	long := filepath.Join(base, "A Long Directory Name Here")
	if err := os.Mkdir(long, 0o700); err != nil {
		t.Fatal(err)
	}
	want, err := filepath.EvalSymlinks(long)
	if err != nil {
		t.Fatal(err)
	}
	short := shortPath(t, long)
	got, err := RealPath(short)
	if err != nil || !strings.EqualFold(got, want) || strings.Contains(got, "~") {
		t.Fatalf("RealPath(%s) = %q %v, want %q", short, got, err, want)
	}
	if got, err := RealPath(filepath.Join(long, "..")); err != nil || !strings.EqualFold(got, filepath.Dir(want)) {
		t.Fatalf("parent: %q %v", got, err)
	}
	if _, err := RealPath(filepath.Join(long, "missing")); err == nil {
		t.Error("a missing directory resolved")
	}
}

func shortPath(t *testing.T, p string) string {
	t.Helper()
	in, err := windows.UTF16PtrFromString(p)
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]uint16, 520)
	n, err := windows.GetShortPathName(in, &buf[0], uint32(len(buf)))
	if err != nil || n == 0 {
		t.Skipf("no 8.3 names on this volume: %v", err)
	}
	return windows.UTF16ToString(buf[:n])
}

// A subst drive hides the real ancestors from filepath.EvalSymlinks: the
// check must walk the real ones. outer lets Users rename inner; X:\ is
// subst'ed to inner.
func TestCheckProtectedDirThroughSubst(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	outer := filepath.Join(base, "outer")
	inner := filepath.Join(outer, "inner")
	if err := os.MkdirAll(filepath.Join(inner, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	me := meSID(t)
	own := "D:P(A;OICI;FA;;;" + me + ")(A;OICI;FA;;;SY)"
	setDACL(t, filepath.Join(inner, "sub"), own)
	setDACL(t, inner, own)
	setDACL(t, outer, own+"(A;;0x40;;;BU)") // Users may delete from outer: rename inner away
	var letter string
	for _, l := range "QRSTUVWXYZ" {
		if _, err := os.Stat(string(l) + `:\`); err != nil {
			if out, err := exec.Command("subst", string(l)+":", inner).CombinedOutput(); err == nil {
				letter = string(l)
				break
			} else {
				t.Logf("subst %c: %v %s", l, err, out)
			}
		}
	}
	if letter == "" {
		t.Skip("no free drive letter or no subst")
	}
	defer exec.Command("subst", letter+":", "/D").Run()
	drive := letter + `:\sub`
	if got, err := RealPath(drive); err != nil || !strings.EqualFold(got, filepath.Join(inner, "sub")) {
		t.Fatalf("RealPath(%s) = %q %v, want the real directory", drive, got, err)
	}
	if err := CheckProtectedDir(drive); err == nil || !strings.Contains(err.Error(), "Users") {
		t.Fatalf("a folder above the subst'ed directory that Users may rename was not seen: %v", err)
	}
	setDACL(t, outer, own)
	if err := CheckProtectedDir(drive); err != nil {
		t.Fatalf("clean real chain refused: %v", err)
	}
}
