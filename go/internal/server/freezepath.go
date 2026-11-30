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

// resolveFreezeFile turns --freeze-file into the path the server watches,
// and lists what makes it unsafe (RGT-540 review L-2, MED-2).
//
//   - The directory must exist (else an error): a typo would leave the
//     operator unable to freeze.
//   - The server watches the RESOLVED path (symlinks in the directory part
//     evaluated once, at start-up). A symlink retargeted later cannot make
//     the server look elsewhere while the operator's file still exists.
//   - The resolved directory and its ancestors must pass secfile.CheckDir
//     (Unix: owned by the euid or root, not group/other-writable, a
//     root-owned sticky ancestor accepted; Windows: no reparse points).
//   - Every symlink in the path as given must sit in a directory that
//     passes the same check: whoever could replace that link could send the
//     operator's "touch PATH" to a directory the server does not watch.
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
	rdir, err := filepath.EvalSymlinks(dir)
	if err == nil {
		var fi os.FileInfo
		if fi, err = os.Stat(rdir); err == nil && !fi.IsDir() {
			err = fmt.Errorf("not a directory")
		}
	}
	if err != nil {
		return "", nil, fmt.Errorf("freeze file %s: its directory %s does not exist or is not a directory: create it "+
			"(owned by you or root, not writable by group or others)", abs, dir)
	}
	resolved = filepath.Join(rdir, filepath.Base(abs))
	if err := secfile.CheckDir(rdir); err != nil {
		problems = append(problems, freezeDirText(err))
	}
	for cur := dir; ; cur = filepath.Dir(cur) {
		if fi, lerr := os.Lstat(cur); lerr == nil && fi.Mode()&fs.ModeSymlink != 0 {
			if cerr := secfile.CheckDir(filepath.Dir(cur)); cerr != nil {
				problems = append(problems, fmt.Sprintf("the path goes through the symlink %s, which sits in an unprotected "+
					"directory (%s)", cur, freezeDirText(cerr)))
			}
		}
		if filepath.Dir(cur) == cur {
			break
		}
	}
	return resolved, problems, nil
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
		return "existence and no reparse points only (Windows: restrict the directory's ACL yourself)"
	}
	return "owner and write permissions of the directory and its ancestors"
}
