//go:build unix

package secfile

import (
	"io/fs"
	"os"
)

// SetCredentialCheckForTest replaces the check that accepts a systemd
// credential (root-owned, group-readable through an ACL, on a read-only
// tmpfs), which cannot be reproduced without root, for the duration of a test:
// cleanup is t.Cleanup. It lets a test of another package show that its
// caller sets [Options.Credential]. It is for tests only; nothing else calls it.
func SetCredentialCheckForTest(cleanup func(func()), accept func(path string) error) {
	old := credentialCheck
	credentialCheck = func(path string, _ fs.FileInfo, _ *os.File) error { return accept(path) }
	cleanup(func() { credentialCheck = old })
}
