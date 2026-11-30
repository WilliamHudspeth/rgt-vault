//go:build !windows && !darwin

package providers

import (
	"errors"

	"github.com/zalando/go-keyring"
)

// Linux and other Unix: go-keyring's Secret Service backend stores items with
// attributes {service, username}, the same attributes and label that Python
// keyring's SecretService backend uses, so entries are interchangeable.

func platformKeyringGet(service, user string) (string, error) {
	v, err := keyring.Get(service, user)
	if errors.Is(err, keyring.ErrNotFound) {
		return "", errKeyNotFound
	}
	return v, err
}

func platformKeyringSet(service, user, value string) error {
	return keyring.Set(service, user, value)
}

// The per-vault entries (RGT-535) use the same Secret Service items, with
// the account "<user>:<vault-id>"; Python's keyring looks up the exact
// account "master_key" and never sees them.

func platformOwnGet(service, account string) (string, error) {
	return platformKeyringGet(service, account)
}

func platformOwnSet(service, account, value string) error {
	return platformKeyringSet(service, account, value)
}

func platformOwnDelete(service, account string) error {
	err := keyring.Delete(service, account)
	if errors.Is(err, keyring.ErrNotFound) {
		return nil
	}
	return err
}
