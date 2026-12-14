//go:build !unix

package vault

import "os"

// fileIdentity: no file identity off Unix; size, time and mode (fileSignature)
// are what the fingerprint compares there.
func fileIdentity(os.FileInfo) string { return "" }
