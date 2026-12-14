//go:build darwin

package providers

import "context"

// cleanupLiveKeyring removes the item from the keychain the live tests aimed
// the package at (the throw-away one), never from the default keychain.
func cleanupLiveKeyring(service, user string) {
	_ = securityDelete(context.Background(), execRunner, service, user)
}
