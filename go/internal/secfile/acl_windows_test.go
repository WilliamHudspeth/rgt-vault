//go:build windows

package secfile

import (
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/winacltest"
)

// Run as SYSTEM, serve keeps SYSTEM and Administrators (so the administrator
// who ran init keeps access from an elevated prompt); any other account runs
// with itself and SYSTEM.
func TestDesiredSDDL(t *testing.T) {
	system, _ := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	admins, _ := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	user, _ := windows.StringToSid("S-1-5-21-1-2-3-1001")
	if got, want := desiredSDDL(system, system, admins, false), "D:P(A;;FA;;;S-1-5-18)(A;;FA;;;S-1-5-32-544)"; got != want {
		t.Errorf("as SYSTEM: %s, want %s", got, want)
	}
	if got, want := desiredSDDL(user, system, admins, false), "D:P(A;;FA;;;S-1-5-18)(A;;FA;;;S-1-5-21-1-2-3-1001)"; got != want {
		t.Errorf("as a user: %s, want %s", got, want)
	}
}

func TestSDDLACEs(t *testing.T) {
	aces, ok := sddlACEs("O:BAG:SYD:P(A;;FA;;;SY)(A;;FR;;;WD)S:(AU;;FA;;;WD)")
	if !ok || len(aces) != 2 || aces[1] != "A;;FR;;;WD" {
		t.Errorf("got %v %v", aces, ok)
	}
	for _, bad := range []string{"no dacl", "D:P(A;;FA;;;SY", "D:P)A;;FA;;;SY("} {
		if _, ok := sddlACEs(bad); ok {
			t.Errorf("%q accepted", bad)
		}
	}
}

// aclTrusted is the decision, tested on its own so that every leg is pinned:
// protection, owner, allow-only, no inherited entry, trusted trustees.
func TestACLTrusted(t *testing.T) {
	sid := func(s string) *windows.SID {
		x, err := windows.StringToSid(s)
		if err != nil {
			t.Fatal(err)
		}
		return x
	}
	me, system, admins := sid("S-1-5-21-1-2-3-1001"), sid("S-1-5-18"), sid("S-1-5-32-544")
	foreign := sid("S-1-5-21-1-2-3-4242")
	trusted := []*windows.SID{me, system, admins}
	good := []string{"A;;FA;;;S-1-5-21-1-2-3-1001", "A;;FA;;;SY"}
	for _, c := range []struct {
		name      string
		protected bool
		owner     *windows.SID
		aces      []string
		want      bool
	}{
		{"user + SYSTEM", true, me, good, true},
		{"owned by Administrators", true, admins, good, true},
		{"not protected", false, me, good, false},
		{"foreign owner", true, foreign, good, false},
		{"no owner", true, nil, good, false},
		{"no ACEs", true, me, nil, false},
		{"deny of a trusted SID", true, me, append([]string{"D;;FA;;;SY"}, good...), false},
		{"inherited entry of a trusted SID", true, me, []string{"A;ID;FA;;;SY"}, false},
		{"foreign trustee (also the owner)", true, foreign, []string{"A;;FA;;;S-1-5-21-1-2-3-4242"}, false},
		{"foreign trustee, trusted owner", true, me, append([]string{"A;;FR;;;S-1-5-21-1-2-3-4242"}, good...), false},
		{"unparseable ACE", true, me, []string{"A;;FA"}, false},
		{"unknown SID", true, me, []string{"A;;FA;;;ZZ"}, false},
	} {
		if got := aclTrusted(c.protected, c.owner, c.aces, trusted, false); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

func TestDesiredSDDLDir(t *testing.T) {
	system, _ := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	admins, _ := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	user, _ := windows.StringToSid("S-1-5-21-1-2-3-1001")
	if got, want := desiredSDDL(user, system, admins, true), "D:P(A;OICI;FA;;;S-1-5-18)(A;OICI;FA;;;S-1-5-21-1-2-3-1001)"; got != want {
		t.Errorf("dir as a user: %s, want %s", got, want)
	}
	if got, want := desiredSDDL(system, system, admins, true), "D:P(A;OICI;FA;;;S-1-5-18)(A;OICI;FA;;;S-1-5-32-544)"; got != want {
		t.Errorf("dir as SYSTEM: %s, want %s", got, want)
	}
}

// A directory's entries must be inheritable, or a file made later (SQLite's
// -wal, a rotated log) would not get them.
func TestACLTrustedDirNeedsInheritableEntries(t *testing.T) {
	me, _ := windows.StringToSid("S-1-5-21-1-2-3-1001")
	system, _ := windows.StringToSid("S-1-5-18")
	admins, _ := windows.StringToSid("S-1-5-32-544")
	trusted := []*windows.SID{me, system, admins}
	for _, c := range []struct {
		name string
		ace  string
		want bool
	}{
		{"OICI", "A;OICI;FA;;;SY", true},
		{"no inheritance flags", "A;;FA;;;SY", false},
		{"object inherit only", "A;OI;FA;;;SY", false},
		{"inherit only", "A;OICIIO;FA;;;SY", false},
		{"no propagate", "A;OICINP;FA;;;SY", false},
		{"inherited from the parent", "A;OICIID;FA;;;SY", false},
	} {
		if got := aclTrusted(true, me, []string{c.ace}, trusted, true); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

// TightenDir gives a directory the protected owner+SYSTEM DACL, and a file
// made in it afterwards (what SQLite does with -wal and -shm) inherits
// exactly that and nobody else: no Users, no Everyone.
func TestTightenDirNewFilesInherit(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	winacltest.Loosen(t, dir) // Everyone: full control, as a world-writable folder
	if err := TightenDir(dir); err != nil {
		t.Fatal(err)
	}
	winacltest.AssertOwnerOnlyDir(t, dir)
	f := filepath.Join(dir, "vault.db-wal")
	if err := os.WriteFile(f, []byte("x"), 0o600); err != nil { // plain create: inherits
		t.Fatal(err)
	}
	winacltest.AssertInheritedOwnerOnly(t, f)
	sub := filepath.Join(dir, "sub")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	winacltest.AssertInheritedOwnerOnly(t, sub)

	// Already trusted: left alone (same DACL string before and after).
	before := dacl(t, dir)
	if err := TightenDir(dir); err != nil {
		t.Fatal(err)
	}
	if after := dacl(t, dir); after != before {
		t.Errorf("DACL changed from %s to %s", before, after)
	}
}

// MkdirAllPrivate protects the directories it creates, not the ones that
// were already there.
func TestMkdirAllPrivate(t *testing.T) {
	root := t.TempDir()
	existing := filepath.Join(root, "shared")
	if err := os.Mkdir(existing, 0o700); err != nil {
		t.Fatal(err)
	}
	before := dacl(t, existing)
	leaf := filepath.Join(existing, "a", "b")
	if err := MkdirAllPrivate(leaf); err != nil {
		t.Fatal(err)
	}
	if after := dacl(t, existing); after != before {
		t.Errorf("existing directory's DACL changed: %s -> %s", before, after)
	}
	winacltest.AssertOwnerOnlyDir(t, filepath.Join(existing, "a"))
	winacltest.AssertOwnerOnlyDir(t, leaf)
	if err := MkdirAllPrivate(leaf); err != nil { // idempotent
		t.Fatal(err)
	}
}

// A file made by CreateSecret and by a plain create in a protected dir both
// end with owner-only access; TightenFile repairs a loosened one.
func TestTightenFileRepairsLooseFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "vault.db")
	if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := TightenFile(p); err != nil {
		t.Fatal(err)
	}
	winacltest.AssertOwnerOnly(t, p)
	winacltest.Loosen(t, p)
	if err := TightenFile(p); err != nil {
		t.Fatal(err)
	}
	winacltest.AssertOwnerOnly(t, p)
}

func dacl(t *testing.T, path string) string {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	return sd.String()
}

// CreateEmpty: exclusive, owner-only, and the file can be opened for
// reading and writing by others at once (SQLite openers race on a new vault).
func TestCreateEmpty(t *testing.T) {
	p := filepath.Join(t.TempDir(), "vault.db")
	if err := CreateEmpty(p); err != nil {
		t.Fatal(err)
	}
	winacltest.AssertOwnerOnly(t, p)
	if err := CreateEmpty(p); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("second create: %v", err)
	}
	f, err := os.OpenFile(p, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
}

// RGT-551 review HIGH-1: when the process runs as SYSTEM (the scheduled
// task) the account that sealed the blob is "another account" and is
// refused; SYSTEM and Administrators are fine.
func TestTrustSetWhenRunningAsSystem(t *testing.T) {
	system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		t.Fatal(err)
	}
	old := currentUserSID
	currentUserSID = func() (*windows.SID, error) { return system.Copy() }
	defer func() { currentUserSID = old }()
	trusted, err := trustedSIDs()
	if err != nil {
		t.Fatal(err)
	}
	tester := "A;;FA;;;S-1-5-21-1-2-3-1001"
	if err := checkACE(tester, trusted); err == nil {
		t.Error("an ACE for the sealing user was accepted under SYSTEM")
	}
	for _, ok := range []string{"A;;FA;;;SY", "A;;FA;;;BA"} {
		if err := checkACE(ok, trusted); err != nil {
			t.Errorf("%s refused: %v", ok, err)
		}
	}
	// And the layout the repair writes under SYSTEM is exactly that.
	admins, _ := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if got, want := desiredSDDL(system, system, admins, false), "D:P(A;;FA;;;S-1-5-18)(A;;FA;;;S-1-5-32-544)"; got != want {
		t.Errorf("%s, want %s", got, want)
	}
}

func aclSIDs(t *testing.T, path string) []string {
	t.Helper()
	aces, ok := sddlACEs(dacl(t, path))
	if !ok {
		t.Fatal("cannot parse the DACL of " + path)
	}
	var out []string
	for _, a := range aces {
		f := strings.Split(a, ";")
		sid, err := windows.StringToSid(f[5])
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, sid.String())
	}
	return out
}

// RGT-551 review MED-1: `icacls /inheritance:r` leaves the explicit entry
// for the sealing user; RepairACL replaces the whole DACL.
func TestRepairACLDropsExplicitEntries(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sealed.bin")
	if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	me := meSID(t)
	// the state after seal (tester + SYSTEM, protected) plus a hand-added Users entry
	setDACL(t, p, "D:P(A;;FA;;;"+me+")(A;;FA;;;SY)(A;;FR;;;BU)")
	if err := RepairACL(p, false); err != nil {
		t.Fatal(err)
	}
	winacltest.AssertOwnerOnly(t, p)

	// ...for a SYSTEM service: SYSTEM and Administrators, and NOT the user.
	setDACL(t, p, "D:P(A;;FA;;;"+me+")(A;;FA;;;SY)")
	if err := RepairACL(p, true); err != nil {
		t.Fatal(err)
	}
	got := aclSIDs(t, p)
	if len(got) != 2 || got[0] != "S-1-5-18" || got[1] != "S-1-5-32-544" {
		t.Fatalf("SYSTEM-service layout: %v", got)
	}
	// the repaired file reads for a SYSTEM reader (trust set under SYSTEM)
	system, _ := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	old := currentUserSID
	currentUserSID = func() (*windows.SID, error) { return system.Copy() }
	defer func() { currentUserSID = old }()
	trusted, _ := trustedSIDs()
	aces, _ := sddlACEs(dacl(t, p))
	for _, a := range aces {
		if err := checkACE(a, trusted); err != nil {
			t.Errorf("SYSTEM refuses %s: %v", a, err)
		}
	}
}

func TestRepairACLOnDirectory(t *testing.T) {
	d := filepath.Join(t.TempDir(), "d")
	if err := os.Mkdir(d, 0o700); err != nil {
		t.Fatal(err)
	}
	winacltest.Loosen(t, d)
	if err := RepairACL(d, false); err != nil {
		t.Fatal(err)
	}
	winacltest.AssertOwnerOnlyDir(t, d)
}

// The ACL is set on the handle that was checked: a symlink or junction is
// refused instead of its target being re-ACLed (review hardening note).
func TestTightenRefusesReparsePoint(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	winacltest.Loosen(t, target)
	link := filepath.Join(dir, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("cannot create a symlink here: %v", err)
	}
	for _, fn := range []func() error{
		func() error { return TightenFile(link) },
		func() error { return RepairACL(link, false) },
	} {
		if err := fn(); err == nil || !errors.Is(err, ErrInsecure) {
			t.Errorf("a symlink was followed: %v", err)
		}
	}
	// the target keeps its loose ACL: nothing was changed through the link
	found := false
	for _, sid := range aclSIDs(t, target) {
		found = found || sid == "S-1-1-0" // Everyone is still there
	}
	if !found {
		t.Errorf("the target's ACL was rewritten through the link: %v", aclSIDs(t, target))
	}
}

func ownerSID(t *testing.T, path string) string {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	o, _, err := sd.Owner()
	if err != nil || o == nil {
		t.Fatalf("owner of %s: %v", path, err)
	}
	return o.String()
}

// setForeignOwner makes a well-known service account the owner, with icacls
// (it enables the restore privilege that an elevated administrator holds);
// the test is skipped where that is not possible.
func setForeignOwner(t *testing.T, path string) {
	t.Helper()
	out, err := exec.Command("icacls", path, "/setowner", `NT AUTHORITY\LOCAL SERVICE`).CombinedOutput()
	if err != nil {
		t.Skipf("cannot make another account the owner here (not an elevated administrator?): %v %s", err, out)
	}
	if got := ownerSID(t, path); got != "S-1-5-19" {
		t.Skipf("owner is %s, not LOCAL SERVICE", got)
	}
}

// RGT-551 review LOW-3: a hard link to another file is refused, and the other
// file's ACL is untouched.
func TestTightenRefusesHardLinks(t *testing.T) {
	dir := t.TempDir()
	victim := filepath.Join(dir, "victim.txt")
	if err := os.WriteFile(victim, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	winacltest.Loosen(t, victim)
	before := dacl(t, victim)
	link := filepath.Join(dir, "link.bin")
	if err := os.Link(victim, link); err != nil {
		t.Skipf("no hard links here: %v", err)
	}
	for name, fn := range map[string]func() error{
		"TightenFile": func() error { return TightenFile(link) },
		"RepairACL":   func() error { return RepairACL(link, false) },
		"service":     func() error { return RepairACL(link, true) },
	} {
		if err := fn(); err == nil || !errors.Is(err, ErrInsecure) || !strings.Contains(err.Error(), "hard links") {
			t.Errorf("%s followed a hard link: %v", name, err)
		}
	}
	if after := dacl(t, victim); after != before {
		t.Errorf("the other name's ACL changed: %s -> %s", before, after)
	}
}

// RGT-551 review LOW-1: with the service layout the owner must become
// Administrators (SYSTEM refuses a file owned by anyone else), or the call
// must fail; it never succeeds on a blob SYSTEM will refuse.
func TestRepairACLServiceMakesAdministratorsTheOwner(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sealed.bin")
	if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	setForeignOwner(t, p)
	setDACL(t, p, "D:P(A;;FA;;;"+meSID(t)+")(A;;FA;;;SY)")
	// Without the service flag the foreign owner is reported (after the ACL is replaced).
	if err := RepairACL(p, false); err == nil || !strings.Contains(err.Error(), "owned by") {
		t.Fatalf("a foreign owner was accepted: %v", err)
	}
	setForeignOwner(t, p)
	if err := RepairACL(p, true); err != nil {
		if !errors.Is(err, errNeedElevation) {
			t.Fatalf("unexpected: %v", err)
		}
		t.Skipf("this account cannot take ownership for Administrators: %v", err)
	}
	if got := ownerSID(t, p); got != "S-1-5-32-544" {
		t.Fatalf("owner is %s, not Administrators", got)
	}
	got := aclSIDs(t, p)
	if len(got) != 2 || got[0] != "S-1-5-18" || got[1] != "S-1-5-32-544" {
		t.Fatalf("layout: %v", got)
	}
}

// RGT-551 review LOW-2: a NULL DACL does not hide a foreign owner.
func TestRepairACLNullDACLForeignOwner(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sealed.bin")
	if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	setDACL(t, p, "") // NULL DACL: everyone has full access
	setForeignOwner(t, p)
	if err := RepairACL(p, false); err == nil || !strings.Contains(err.Error(), "owned by") {
		t.Fatalf("a NULL DACL hid the foreign owner: %v", err)
	}
	if err := TightenFile(p); err == nil || !strings.Contains(err.Error(), "owned by") {
		t.Fatalf("TightenFile: %v", err)
	}
}
