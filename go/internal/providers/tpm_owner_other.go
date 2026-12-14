//go:build !unix

package providers

import "os"

var (
	tpmEUID      = func() int { return -1 }
	tpmFileOwner = func(os.FileInfo) (uint32, bool) { return 0, false }
)

func fileOwnerOfPath(string) (uint32, bool) { return 0, false }

func alignLockOwner(string, string) {}

func trustedBackupOwner(os.FileInfo, uint32, uint32) bool { return true }
