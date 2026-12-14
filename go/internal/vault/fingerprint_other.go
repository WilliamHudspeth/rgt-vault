//go:build !unix && !windows

package vault

import "os"

// fileIdentity: no file identity on this OS; size, time and mode (fileSignature)
// are what the fingerprint compares here, a weaker signature (a same-size,
// same-mtime file renamed over the path goes unnoticed).
func fileIdentity(string, os.FileInfo) string { return "" }
