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
)

// maxLinkHops bounds the symlinks followed while resolving one path (the
// kernel's own limit is 40 on Linux).
const maxLinkHops = 40

// ResolveLinks resolves path one component at a time and returns the path
// with no symlink left in it. Unlike filepath.EvalSymlinks it looks at every
// link on the way: the folder a link LIVES in must be one nobody else can
// write to (it passes the same checks as the directory of a secret file),
// because whoever can write there can re-point the link, however safe the
// folder of its final target is. This covers a link to a file, a link to a
// directory in the middle of the path, and every hop of a chain.
//
// A root-owned sticky folder (the root of a Kubernetes/Docker secret mount is
// one: mode 1777) is accepted as the folder of a link that is owned by root
// or by the user running the process: the sticky bit stops everyone else from
// removing or renaming such a link, so it cannot be re-pointed. The folder's
// own ancestors must still pass the full check.
//
// A missing component wraps fs.ErrNotExist.
func ResolveLinks(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	cur := string(filepath.Separator)
	rest := splitComponents(abs)
	hops := 0
	for len(rest) > 0 {
		c := rest[0]
		rest = rest[1:]
		switch c {
		case "", ".":
			continue
		case "..":
			cur = filepath.Dir(cur)
			continue
		}
		next := filepath.Join(cur, c)
		fi, err := os.Lstat(next)
		if err != nil {
			return "", fmt.Errorf("resolve %s: %w", path, err)
		}
		if fi.Mode()&fs.ModeSymlink == 0 {
			cur = next
			continue
		}
		if hops++; hops > maxLinkHops {
			return "", fmt.Errorf("resolve %s: more than %d symbolic links", path, maxLinkHops)
		}
		if err := entryFolderOK(cur, fi, "a symbolic link "+next+" lives in it, so whoever can write there can re-point it"); err != nil {
			return "", err
		}
		target, err := os.Readlink(next)
		if err != nil {
			return "", fmt.Errorf("resolve %s: %w", path, err)
		}
		if filepath.IsAbs(target) {
			cur = string(filepath.Separator)
		}
		rest = append(splitComponents(target), rest...)
	}
	return cur, nil
}

func splitComponents(p string) []string {
	return strings.Split(filepath.ToSlash(p), "/")
}

// CheckEntryDir checks the folder of the already resolved file path for
// something that is NOT secret but must not be replaceable (a public key):
// the folder, and every ancestor, must pass the secret-file directory checks,
// except that a root-owned sticky folder is accepted when the entry is owned
// by root or the user running the process (see [ResolveLinks]).
func CheckEntryDir(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("resolve %s: %w", path, err)
	}
	return entryFolderOK(filepath.Dir(path), fi, "")
}

// CheckNewEntryDir is the check before WRITING a public (non-secret) file into
// dir, with the rule [CheckEntryDir] will apply when the file is read back:
// an existing dir passes the directory checks, or is a root-owned sticky
// folder (the new file will be yours) whose parents pass; a dir that does not
// exist yet is judged like [CheckCreatable].
func CheckNewEntryDir(dir string) error {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	if _, err := os.Lstat(abs); err != nil {
		return CheckCreatable(abs)
	}
	resolved, err := ResolveLinks(abs)
	if err != nil {
		return fmt.Errorf("directory %s: %w", dir, err)
	}
	return folderAccepts(resolved, true, "")
}

// entryFolderOK accepts folder as the place of entry (a link or a file) when
// it passes the directory checks, or when it is a root-owned sticky folder,
// entry belongs to root or the euid, and the folder's parents pass.
func entryFolderOK(folder string, entry fs.FileInfo, why string) error {
	return folderAccepts(folder, ownedByRootOrEuid(entry), why)
}

// folderAccepts is entryFolderOK once the owner of the entry is known.
func folderAccepts(folder string, entryOwnedOK bool, why string) error {
	err := checkDirChain(folder)
	if err == nil {
		return nil
	}
	if !errors.Is(err, ErrInsecure) || !stickyRootFolder(folder) || !entryOwnedOK {
		return withWhy(err, why)
	}
	// The sticky folder is accepted; what is above it is an ancestor (a
	// root-owned sticky /tmp above /tmp/mnt is fine as one).
	if perr := checkAncestorChain(filepath.Dir(folder)); perr != nil {
		return withWhy(perr, why)
	}
	return nil
}

func withWhy(err error, why string) error {
	if why == "" {
		return err
	}
	return fmt.Errorf("%w (%s)", err, why)
}

// stickyRootFolder reports whether dir is owned by root and has the sticky bit.
func stickyRootFolder(dir string) bool { return stickyRootFolderFn(dir) }

// stickyRootFolderFn is a seam for tests (a root-owned directory cannot be made without root).
var stickyRootFolderFn = isStickyRootFolder

func isStickyRootFolder(dir string) bool {
	fi, err := os.Lstat(dir)
	if err != nil || !fi.IsDir() || fi.Mode()&fs.ModeSticky == 0 {
		return false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && st.Uid == 0
}

// checkNewDirParent checks parent, the nearest existing folder above a folder
// that does not exist yet (target): it is where the new private folder will be
// made, so it is judged as a parent (see [CheckCreatable]).
func checkNewDirParent(parent, target string) error {
	resolved, err := ResolveLinks(parent)
	if err != nil {
		return fmt.Errorf("directory %s: %w", parent, err)
	}
	err = checkDirChain(resolved)
	if err != nil && errors.Is(err, ErrInsecure) && stickyRootFolder(resolved) && checkAncestorChain(filepath.Dir(resolved)) == nil {
		err = nil
	}
	if err != nil {
		return parentRefusal(err, target)
	}
	// Passing the checks is not being able to create something there:
	// "/" is root-owned and safe, and a user cannot make /newdir in it.
	if aerr := syscall.Access(resolved, 0x2|0x1); aerr != nil { // W_OK|X_OK
		return fmt.Errorf("cannot create %s: you cannot write to %s (%w); choose a location inside a folder you own",
			target, resolved, fs.ErrPermission)
	}
	return nil
}

// parentRefusal is the refusal of a folder that cannot hold a new private
// folder: the reason the folder was refused, without its fix (the fix of a
// folder judged as the key's own would tell you to chmod a shared parent).
// The reason comes from the structured refusal, never from its text.
func parentRefusal(err error, target string) error {
	var dr *dirRefusal
	if !errors.As(err, &dr) {
		// Not a refusal (the folder vanished, an I/O error): not an insecurity.
		return fmt.Errorf("cannot create %s: %w", target, err)
	}
	return fmt.Errorf("%w: cannot create %s: %s; choose a location inside a folder only you can write to",
		ErrInsecure, target, dr.Reason)
}

func ownedByRootOrEuid(fi fs.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && (st.Uid == 0 || int(st.Uid) == geteuid())
}
