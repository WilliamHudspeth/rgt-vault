//go:build !linux

package logging

// hasExtendedACL: ACLs are only checked on Linux (macOS and the BSDs keep them
// elsewhere); there the directory rules rest on the mode bits alone.
func hasExtendedACL(string) bool { return false }
