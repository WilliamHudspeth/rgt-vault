//go:build unix

package secfile

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// RGT-546 (review): every link on the way is checked, not only the folder
// named in the path and the folder of the final target.
func TestResolveLinksChecksEveryHop(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses the ownership rules under test")
	}
	root := keyDir(t)
	mk := func(parent, name string, mode os.FileMode) string {
		t.Helper()
		d := filepath.Join(parent, name)
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(d, mode); err != nil {
			t.Fatal(err)
		}
		return d
	}
	safe := mk(root, "safe", 0o700)
	key := filepath.Join(safe, "k")
	writeKey(t, key, 0o600)
	ww := mk(root, "ww", 0o777)
	safe2 := mk(root, "safe2", 0o700)

	// A plain path and a chain whose links all live in safe folders resolve.
	okLink := filepath.Join(safe2, "ok")
	if err := os.Symlink(key, okLink); err != nil {
		t.Fatal(err)
	}
	if got, err := ResolveLinks(okLink); err != nil || got != resolveReal(t, key) {
		t.Fatalf("link in a safe folder: %q, %v", got, err)
	}
	if _, err := ResolveLinks(filepath.Join(safe, "missing")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing: %v", err)
	}

	// A directory symlink living in a world-writable folder (ww/keysdir ->
	// safe), used in the middle of the path.
	if err := os.Symlink(safe, filepath.Join(ww, "keysdir")); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveLinks(filepath.Join(ww, "keysdir", "k")); !errors.Is(err, ErrInsecure) || !strings.Contains(err.Error(), "world-writable") {
		t.Errorf("directory link in a 0777 folder: %v", err)
	}
	// A chain safe2/a -> ww/b -> safe/k whose MIDDLE hop sits in a 0777 folder.
	if err := os.Symlink(key, filepath.Join(ww, "b")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(ww, "b"), filepath.Join(safe2, "a")); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveLinks(filepath.Join(safe2, "a")); !errors.Is(err, ErrInsecure) || !strings.Contains(err.Error(), "re-point") {
		t.Errorf("chain with a hop in a 0777 folder: %v", err)
	}
	// A relative link and a ".." in the target are resolved against the
	// link's folder.
	rel := filepath.Join(safe2, "rel")
	if err := os.Symlink(filepath.Join("..", "safe", "k"), rel); err != nil {
		t.Fatal(err)
	}
	if got, err := ResolveLinks(rel); err != nil || got != resolveReal(t, key) {
		t.Errorf("relative link: %q, %v", got, err)
	}
	// A loop is bounded.
	a, b := filepath.Join(safe2, "la"), filepath.Join(safe2, "lb")
	_ = os.Symlink(b, a)
	_ = os.Symlink(a, b)
	loop := make(chan error, 1)
	go func() { _, err := ResolveLinks(a); loop <- err }()
	select {
	case err := <-loop:
		if err == nil || !strings.Contains(err.Error(), "symbolic links") {
			t.Errorf("link loop: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("ResolveLinks does not stop on a link loop (hop limit broken)")
	}

	// OpenSecret goes through the same walk: a private key reached through
	// a link in a 0777 folder is refused, and the safe chain works.
	if _, err := OpenSecret(filepath.Join(safe2, "a"), Options{}); !errors.Is(err, ErrInsecure) {
		t.Errorf("OpenSecret through a link in a 0777 folder: %v", err)
	}
	if _, err := OpenSecret(filepath.Join(ww, "keysdir", "k"), Options{}); !errors.Is(err, ErrInsecure) {
		t.Errorf("OpenSecret through a directory link in a 0777 folder: %v", err)
	}
	if b, err := OpenSecret(okLink, Options{}); err != nil || string(b) != "k\n" {
		t.Errorf("OpenSecret through a safe link: %q, %v", b, err)
	}
}

func resolveReal(t *testing.T, p string) string {
	t.Helper()
	r, err := filepath.EvalSymlinks(p)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// A root-owned sticky folder (/tmp here, the root of a Kubernetes secret
// mount in a pod) holds a link its owner made: nobody else can remove or
// re-point it, so the folder is accepted for it. A sticky folder that merely
// belongs to the user is not.
func TestResolveLinksStickyRootFolder(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses the ownership rules under test")
	}
	if !stickyRootFolder("/tmp") {
		t.Skip("/tmp is not a root-owned sticky folder here")
	}
	if err := checkDirChain("/"); err != nil {
		t.Skipf("/ does not pass the folder checks here: %v", err)
	}
	safe := keyDir(t)
	key := filepath.Join(safe, "k")
	writeKey(t, key, 0o600)

	link, err := os.MkdirTemp("/tmp", "rgt-links-")
	if err != nil {
		t.Skip(err)
	}
	defer os.RemoveAll(link)
	l := filepath.Join(link, "k")
	// link is a user-owned dir under /tmp, mode 0700 by MkdirTemp: widen it
	// to a user-owned sticky 1777 folder, which must NOT be accepted.
	if err := os.Chmod(link, 0o777|os.ModeSticky); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(key, l); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveLinks(l); !errors.Is(err, ErrInsecure) {
		t.Errorf("link in a user-owned sticky 1777 folder: %v", err)
	}
	// Directly in /tmp (root-owned, sticky), owned by us: accepted.
	direct := filepath.Join("/tmp", filepath.Base(link)+"-link")
	if err := os.Symlink(key, direct); err != nil {
		t.Fatal(err)
	}
	defer os.Remove(direct)
	if got, err := ResolveLinks(direct); err != nil || got != resolveReal(t, key) {
		t.Errorf("link in /tmp: %q, %v", got, err)
	}
	// The same link, if it belonged to SOMEONE ELSE (the sticky bit stops
	// others from re-pointing a link only when its owner is root or us): the
	// process pretends to run as another uid, so the link looks foreign.
	realEuid := geteuid
	geteuid = func() int { return realEuid() + 1 }
	_, ferr := ResolveLinks(direct)
	geteuid = realEuid
	if !errors.Is(ferr, ErrInsecure) {
		t.Errorf("a link owned by another user in a sticky folder: %v", ferr)
	}
	// CheckEntryDir: a public-key-like file directly in /tmp owned by us.
	f := filepath.Join("/tmp", filepath.Base(link)+"-pub")
	if err := os.WriteFile(f, []byte("p"), 0o644); err != nil {
		t.Fatal(err)
	}
	defer os.Remove(f)
	if err := CheckEntryDir(f); err != nil {
		t.Errorf("file in /tmp: %v", err)
	}
	// ...but OpenSecret keeps refusing a SECRET in a sticky own folder.
	s := filepath.Join("/tmp", filepath.Base(link)+"-secret")
	if err := os.WriteFile(s, []byte("p"), 0o600); err != nil {
		t.Fatal(err)
	}
	defer os.Remove(s)
	if _, err := OpenSecret(s, Options{}); !errors.Is(err, ErrInsecure) {
		t.Errorf("secret directly in /tmp: %v", err)
	}
}

// The sticky folder's own parents must still pass: a "root-owned sticky"
// folder inside a world-writable one (the seam stands in for root ownership)
// is refused, so the exception cannot be reached through an unsafe parent.
func TestStickyRootFolderParentsStillChecked(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses the ownership rules under test")
	}
	root := keyDir(t)
	parent := filepath.Join(root, "shared")
	sticky := filepath.Join(parent, "mount")
	for _, d := range []string{parent, sticky} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(parent, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sticky, 0o777|os.ModeSticky); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(root, "k")
	writeKey(t, key, 0o600)
	link := filepath.Join(sticky, "k")
	if err := os.Symlink(key, link); err != nil {
		t.Fatal(err)
	}
	realSticky := resolveReal(t, sticky)
	old := stickyRootFolderFn
	stickyRootFolderFn = func(d string) bool { return d == realSticky }
	defer func() { stickyRootFolderFn = old }()
	if _, err := ResolveLinks(link); !errors.Is(err, ErrInsecure) {
		t.Fatalf("sticky folder under a world-writable parent: %v", err)
	}
	// With a safe parent the same layout is accepted (the seam test itself works).
	if err := os.Chmod(parent, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveLinks(link); err != nil {
		t.Fatalf("sticky folder under a safe parent: %v", err)
	}
}

// RGT-546 review LOW-2: a folder that does not exist yet is judged by its
// nearest existing parent AS A PARENT: a root-owned sticky world-writable one
// (/tmp) passes, a world-writable non-sticky one does not, and the refusal
// never tells you to chmod the shared parent.
func TestCheckCreatableNewFolderUnderSharedParent(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses the ownership rules under test")
	}
	if stickyRootFolder("/tmp") && checkDirChain("/") == nil {
		missing := filepath.Join("/tmp", "rgt-new-"+filepath.Base(t.TempDir()), "sub")
		if err := CheckCreatable(missing); err != nil {
			t.Errorf("a new folder under /tmp: %v", err)
		}
		if err := CheckCreatable("/tmp"); !errors.Is(err, ErrInsecure) {
			t.Errorf("/tmp itself as the key folder: %v", err)
		}
	}
	root := keyDir(t)
	for _, mode := range []os.FileMode{0o777, 0o775, 0o757} {
		shared := filepath.Join(root, "shared"+mode.String())
		if err := os.Mkdir(shared, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(shared, mode); err != nil {
			t.Fatal(err)
		}
		err := CheckCreatable(filepath.Join(shared, "new", "deeper"))
		if !errors.Is(err, ErrInsecure) {
			t.Errorf("a new folder under a %v non-sticky parent: %v", mode, err)
			continue
		}
		if strings.Contains(err.Error(), "chmod") || strings.Contains(err.Error(), "chown") || !strings.Contains(err.Error(), "writable") {
			t.Errorf("the refusal advises changing the shared parent, or lost its reason: %v", err)
		}
	}
}

// RGT-546 review LOW-3: CheckDir and CheckCreatable look at the folder of
// every symlink on the way (gw2/link -> a 0700 folder: gw2 is group-writable,
// so anyone in the group can re-point link).
func TestCheckDirChecksLinkFolders(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses the ownership rules under test")
	}
	root := keyDir(t)
	safe := filepath.Join(root, "safe")
	gw := filepath.Join(root, "gw2")
	for _, d := range []string{safe, gw} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(gw, 0o775); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(gw, "link")
	if err := os.Symlink(safe, link); err != nil {
		t.Fatal(err)
	}
	if err := CheckDir(link); !errors.Is(err, ErrInsecure) {
		t.Errorf("CheckDir through a link in a group-writable folder: %v", err)
	}
	if err := CheckCreatable(filepath.Join(link, "new")); !errors.Is(err, ErrInsecure) {
		t.Errorf("CheckCreatable through a link in a group-writable folder: %v", err)
	}
	if err := EnsureDir(filepath.Join(link, "made")); !errors.Is(err, ErrInsecure) {
		t.Errorf("EnsureDir through a link in a group-writable folder: %v", err)
	}
	if err := CreateSecret(filepath.Join(link, "s"), []byte("x")); !errors.Is(err, ErrInsecure) {
		t.Errorf("CreateSecret through a link in a group-writable folder: %v", err)
	}
	// A link in a safe folder is fine.
	ok := filepath.Join(root, "oklink")
	if err := os.Symlink(safe, ok); err != nil {
		t.Fatal(err)
	}
	if err := CheckDir(ok); err != nil {
		t.Errorf("CheckDir through a link in a safe folder: %v", err)
	}
	if err := CheckCreatable(filepath.Join(ok, "new")); err != nil {
		t.Errorf("CheckCreatable through a link in a safe folder: %v", err)
	}
}

// The "cannot create ... there" refusal takes the reason from the structured
// refusal, not from its text: changing the wording of the fix must not leak
// the fix (advice to chmod a shared parent) into it, nor cut the reason.
func TestParentRefusalUsesStructuredReason(t *testing.T) {
	odd := &dirRefusal{
		Reason: "directory /srv/shared is world-writable (mode 0777)",
		Fix:    "frobnicate /srv/shared (this wording contains neither of the old cut markers)",
		sep:    " -- ",
	}
	for name, err := range map[string]error{"direct": odd, "wrapped": fmt.Errorf("outer: %w", odd)} {
		got := parentRefusal(err, "/srv/shared/new")
		if !errors.Is(got, ErrInsecure) {
			t.Errorf("%s: %v does not wrap ErrInsecure", name, got)
		}
		msg := got.Error()
		if !strings.Contains(msg, "directory /srv/shared is world-writable (mode 0777)") || strings.Contains(msg, "frobnicate") ||
			!strings.Contains(msg, "cannot create /srv/shared/new") {
			t.Errorf("%s: %q", name, msg)
		}
	}
	// The real refusals keep their exact text (reason + fix).
	root := keyDir(t)
	d := filepath.Join(root, "w")
	if err := os.Mkdir(d, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(d, 0o777); err != nil {
		t.Fatal(err)
	}
	err := checkDirChain(d)
	var dr *dirRefusal
	if !errors.As(err, &dr) || dr.Fix != "run chmod 700 "+d || !strings.Contains(dr.Reason, "world-writable") {
		t.Fatalf("checkDirChain refusal: %#v", err)
	}
	if want := "insecure secret file: directory " + d + " is world-writable (mode 0777): run chmod 700 " + d; err.Error() != want {
		t.Errorf("text changed:\n got %q\nwant %q", err.Error(), want)
	}
}

// CheckNewEntryDir is the write-time twin of CheckEntryDir (public files).
func TestCheckNewEntryDir(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses the ownership rules under test")
	}
	if stickyRootFolder("/tmp") && checkDirChain("/") == nil {
		if err := CheckNewEntryDir("/tmp"); err != nil {
			t.Errorf("a public file directly in /tmp: %v", err)
		}
		if err := CheckCreatable("/tmp"); !errors.Is(err, ErrInsecure) {
			t.Errorf("a SECRET's folder /tmp must stay refused: %v", err)
		}
	}
	root := keyDir(t)
	w := filepath.Join(root, "w")
	if err := os.Mkdir(w, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(w, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := CheckNewEntryDir(w); !errors.Is(err, ErrInsecure) {
		t.Errorf("a world-writable non-sticky folder: %v", err)
	}
	if err := CheckNewEntryDir(filepath.Join(root, "missing", "deeper")); err != nil {
		t.Errorf("a folder to be created in a safe one: %v", err)
	}
	if err := CheckNewEntryDir(filepath.Join(w, "missing")); !errors.Is(err, ErrInsecure) {
		t.Errorf("a folder to be created in a world-writable one: %v", err)
	}
}

// Kilo: passing the directory checks is not being able to create something
// there. "/" is root-owned and safe, and a user cannot make /newdir in it: the
// refusal says so, before anything is created.
func TestCheckCreatableNeedsAWritableParent(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can write anywhere")
	}
	if syscall.Access("/", 0x2) == nil {
		t.Skip("/ is writable here")
	}
	if checkDirChain("/") != nil {
		t.Skip("/ does not pass the folder checks here")
	}
	target := "/rgt-no-such-dir-" + filepath.Base(t.TempDir()) + "/sub"
	err := CheckCreatable(target)
	if err == nil || !errors.Is(err, fs.ErrPermission) || errors.Is(err, ErrInsecure) ||
		!strings.Contains(err.Error(), "cannot write to /") {
		t.Fatalf("a new folder under a parent the user cannot write: %v", err)
	}
	if _, serr := os.Lstat(target); serr == nil {
		t.Fatal("CheckCreatable created something")
	}
	// A parent the user can write passes.
	if err := CheckCreatable(filepath.Join(keyDir(t), "new")); err != nil {
		t.Fatalf("a new folder under a private parent: %v", err)
	}
}

// Kilo: the parent of a sticky "root-owned" folder is checked as an ANCESTOR
// (a root-owned sticky /tmp above /tmp/mnt is fine as one), not as the key's
// own directory, which refuses any writable sticky folder. The seam stands in
// for root ownership of the nested folder.
func TestStickyFolderUnderStickyAncestor(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses the ownership rules under test")
	}
	if !isStickyRootFolder("/tmp") || checkDirChain("/") != nil {
		t.Skip("/tmp is not a root-owned sticky folder here")
	}
	d, err := os.MkdirTemp("/tmp", "rgt-nested-")
	if err != nil {
		t.Skip(err)
	}
	defer os.RemoveAll(d)
	if err := os.Chmod(d, 0o777|os.ModeSticky); err != nil {
		t.Fatal(err)
	}
	real := resolveReal(t, d)
	old := stickyRootFolderFn
	stickyRootFolderFn = func(p string) bool { return p == real }
	defer func() { stickyRootFolderFn = old }()
	if err := CheckNewEntryDir(d); err != nil {
		t.Errorf("a sticky folder nested under /tmp: %v", err)
	}
	f := filepath.Join(d, "f")
	if err := os.WriteFile(f, []byte("p"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := CheckEntryDir(f); err != nil {
		t.Errorf("a file in a sticky folder nested under /tmp: %v", err)
	}
	if err := checkNewDirParent(d, filepath.Join(d, "sub")); err != nil {
		t.Errorf("a new folder under a sticky folder nested under /tmp: %v", err)
	}
}

// Kilo: only a real refusal is labelled insecure. A folder that vanished
// between the link walk and the chain walk, or an I/O error, is returned as
// what it is (with the context of what was being created).
func TestParentRefusalDoesNotMislabelOtherErrors(t *testing.T) {
	gone := fmt.Errorf("directory /x: %w", fs.ErrNotExist)
	got := parentRefusal(gone, "/x/new")
	if errors.Is(got, ErrInsecure) || !errors.Is(got, fs.ErrNotExist) || !strings.Contains(got.Error(), "cannot create /x/new") {
		t.Fatalf("a vanished folder: %v", got)
	}
}
