//go:build !unix

package providers

import "os"

var (
	tpmEUID      = func() int { return -1 }
	tpmFileOwner = func(os.FileInfo) (uint32, bool) { return 0, false }
)

func fileOwnerOfPath(string) (uint32, bool) { return 0, false }

func alignLockOwner(string, string) {}

const ownersKnowable = false

type backupOwners struct{}

func (backupOwners) with(string) backupOwners           { return backupOwners{} }
func (backupOwners) allowed(uint32) bool                { return true }
func (p *TPMProvider) backupOwnerSet() backupOwners     { return backupOwners{} }
func trustedBackupOwner(os.FileInfo, backupOwners) bool { return true }
