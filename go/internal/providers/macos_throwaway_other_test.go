//go:build !darwin

package providers

import "testing"

// prepareLiveKeychain is a no-op off macOS: the other platforms' live tests
// use their own stores (Secret Service, Credential Manager).
func prepareLiveKeychain(*testing.T) {}
