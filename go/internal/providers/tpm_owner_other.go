//go:build !unix

package providers

import "os"

var (
	tpmEUID      = func() int { return -1 }
	tpmFileOwner = func(os.FileInfo) (uint32, bool) { return 0, false }
)

func fileOwnerOfPath(string) (uint32, bool) { return 0, false }

func alignLockOwner(string, string) {}

type backupOwners struct {
	dir, rec     uint32
	dirOK, recOK bool
}

func trustedBackupOwner(os.FileInfo, backupOwners) bool { return true }
