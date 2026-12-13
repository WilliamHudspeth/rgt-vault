package server

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/secfile"
)

// maxFreezeSymlinkHops bounds the symlinks followed while resolving the
// freeze file's directory (a loop is an error).
const maxFreezeSymlinkHops = 40

// resolveFreezeFile turns --freeze-file into the path the server watches,
// and lists what makes it unsafe (RGT-540 review L-2, MED-2, round-3 MED-1).
//
//   - The directory must exist (else an error): a typo would leave the
//     operator unable to freeze.
//   - The directory part is resolved ONE SYMLINK AT A TIME, at start-up,
//     and the server watches the result. Every symlink met on the way
//     (including a symlink reached through another symlink) must sit in a
//     directory that passes secfile.CheckDir: whoever could replace any of
//     them could send the operator's "touch PATH" to a directory the server
//     does not watch.
//   - The resolved directory and its ancestors must pass
//     secfile.CheckProtectedDir (Unix: owned by the euid or root, not
//     group/other-writable, a root-owned sticky ancestor accepted; Windows:
//     no reparse points, owned by you, SYSTEM or Administrators, and no
//     other account may delete files in it, add files to it, delete or
//     rename it, or change its ACL; RGT-553).
//
// The final component is not resolved: any directory entry there, even a
// symlink (dangling or not), asserts the freeze.
func resolveFreezeFile(raw string) (resolved string, problems []string, err error) {
	p, err := ExpandHome(raw)
	if err != nil {
		return "", nil, err
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", nil, fmt.Errorf("freeze file: %w", err)
	}
	dir := filepath.Dir(abs)
	rdir, problems, err := resolveDirHops(dir)
	if err == nil {
		// Canonical spelling (Windows: long names, case), the same that
		// filepath.EvalSymlinks gives anyone comparing paths.
		rdir, err = secfile.RealPath(rdir) // Windows: also a subst or mapped drive's real directory
	}
	if err == nil {
		var fi os.FileInfo
		if fi, err = os.Stat(rdir); err == nil && !fi.IsDir() {
			err = fmt.Errorf("not a directory")
		}
	}
	if err != nil {
		return "", nil, fmt.Errorf("freeze file %s: its directory %s does not exist or is not a directory (%v): create it "+
			"(owned by you or root, not writable by group or others)", abs, dir, err)
	}
	if err := secfile.CheckProtectedDir(rdir); err != nil {
		problems = append(problems, freezeDirText(err))
	}
	if runtime.GOOS == "windows" && filepath.Dir(rdir) == rdir {
		// A drive root hands every file made in it the ACL entries the root
		// gives its children (stock C:\ gives Authenticated Users Modify).
		problems = append(problems, fmt.Sprintf("%s is a drive root: use a folder of its own", rdir))
	}
	final := filepath.Join(rdir, filepath.Base(abs))
	if err := secfile.CheckProtectedFile(final); err != nil { // Windows: an existing freeze file's own ACL
		problems = append(problems, freezeDirText(err))
	}
	return final, problems, nil
}

// resolveDirHops resolves dir component by component, following each
// symlink by one Readlink, and checks the (already resolved) directory that
// holds every symlink it meets.
func resolveDirHops(dir string) (string, []string, error) {
	var problems []string
	vol := filepath.VolumeName(dir)
	cur := vol + string(filepath.Separator)
	rest := splitPath(dir[len(vol):])
	hops := 0
	for len(rest) > 0 {
		c := rest[0]
		rest = rest[1:]
		switch c {
		case "", ".":
			continue
		case "..":
			cur = filepath.Dir(cur) // cur is fully resolved, so ".." is exact
			continue
		}
		next := filepath.Join(cur, c)
		fi, err := os.Lstat(next)
		if err != nil {
			return "", nil, err
		}
		if fi.Mode()&fs.ModeSymlink == 0 {
			cur = next
			continue
		}
		if hops++; hops > maxFreezeSymlinkHops {
			return "", nil, fmt.Errorf("too many symlinks")
		}
		if cerr := secfile.CheckProtectedDir(cur); cerr != nil {
			problems = append(problems, fmt.Sprintf("the path goes through the symlink %s, which sits in an unprotected "+
				"directory (%s)", next, freezeDirText(cerr)))
		}
		target, err := os.Readlink(next)
		if err != nil {
			return "", nil, err
		}
		if filepath.IsAbs(target) {
			tv := filepath.VolumeName(target)
			cur = tv + string(filepath.Separator)
			rest = append(splitPath(target[len(tv):]), rest...)
		} else {
			rest = append(splitPath(target), rest...)
		}
	}
	return cur, problems, nil
}

func splitPath(p string) []string {
	return strings.FieldsFunc(p, func(r rune) bool { return r == '/' || r == filepath.Separator })
}

// freezeDirText rewords a secfile directory refusal (written for key files)
// for the freeze file.
func freezeDirText(err error) string {
	return strings.NewReplacer(
		secfile.ErrInsecure.Error()+": ", "",
		"(an ancestor of the key)", "(an ancestor of the freeze file)",
		"move the key elsewhere or run", "use another directory or run",
	).Replace(err.Error())
}

// FreezeDirCheckScope says what the directory check covers on this
// platform, for the start-up log.
func FreezeDirCheckScope() string {
	if runtime.GOOS == "windows" {
		return "existence, no reparse points, and the owner and ACL of the directory and its ancestors (Windows: only you, SYSTEM and Administrators may write)"
	}
	return "owner and write permissions of the directory and its ancestors"
}
