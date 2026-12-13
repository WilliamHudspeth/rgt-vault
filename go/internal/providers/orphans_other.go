//go:build !unix

package providers

import "os"

// ownedByUs: on other platforms the key directory is already required to be
// private to the user (secfile's ACL checks), so every file in it is ours.
func ownedByUs(os.FileInfo) bool { return true }
