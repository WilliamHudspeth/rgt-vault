//go:build windows

package providers

import (
	"errors"
	"fmt"
	"syscall"

	"github.com/danieljoos/wincred"
)

// Windows: go-keyring would address the credential "service:user", but Python
// keyring's WinVault backend uses target "service" (UserName = user) and
// "user@service" on collision. To read vaults provisioned by Python, and to
// write entries Python can read back, we speak WinVault's convention through
// wincred (see winvault.go). Entries written by go-keyring itself
// ("service:user", UTF-8 blob) are still readable as a fallback.

type wincredStore struct{}

func (wincredStore) Read(target string) (*winCredential, error) {
	c, err := wincred.GetGenericCredential(target)
	if err != nil {
		if errors.Is(err, syscall.ERROR_NOT_FOUND) {
			return nil, nil
		}
		return nil, err
	}
	return &winCredential{UserName: c.UserName, Blob: c.CredentialBlob}, nil
}

func (wincredStore) Write(target, userName string, blob []byte) error {
	c := wincred.NewGenericCredential(target)
	c.UserName = userName
	c.CredentialBlob = blob
	c.Comment = "Stored using python-keyring"
	c.Persist = wincred.PersistEnterprise
	return c.Write()
}

func platformKeyringGet(service, user string) (string, error) {
	return winVaultGet(wincredStore{}, service, user)
}

func platformKeyringSet(service, user, value string) error {
	return winVaultSet(wincredStore{}, service, user, value)
}

// The per-vault entries (RGT-535) do NOT use the WinVault convention: under
// it, writing account "master_key:<id>" of service "rgt_vault" would first
// move the shared Python entry to the compound target "master_key@rgt_vault"
// and take over the bare "rgt_vault" target. Each per-vault entry is instead
// its own generic credential, target "<service>:<account>" (go-keyring's
// naming, e.g. "rgt_vault:master_key:<vault-id>", 57 characters for a UUID),
// UserName = account, UTF-8 blob. Python never reads these targets.

func ownTarget(service, account string) (string, error) {
	t := service + ":" + account
	if len(t) > winMaxTargetLength || len(account) > winMaxUserNameLength {
		return "", fmt.Errorf("keyring target %q is too long for the Windows Credential Manager", t)
	}
	return t, nil
}

func platformOwnGet(service, account string) (string, error) {
	t, err := ownTarget(service, account)
	if err != nil {
		return "", err
	}
	c, err := wincredStore{}.Read(t)
	if err != nil {
		return "", err
	}
	if c == nil {
		return "", errKeyNotFound
	}
	return string(c.Blob), nil
}

func platformOwnSet(service, account, value string) error {
	t, err := ownTarget(service, account)
	if err != nil {
		return err
	}
	c := wincred.NewGenericCredential(t)
	c.UserName = account
	c.CredentialBlob = []byte(value)
	c.Comment = "rgt-vault per-vault master secret"
	c.Persist = wincred.PersistEnterprise
	return c.Write()
}

func platformOwnDelete(service, account string) error {
	t, err := ownTarget(service, account)
	if err != nil {
		return err
	}
	c, err := wincred.GetGenericCredential(t)
	if err != nil {
		if errors.Is(err, syscall.ERROR_NOT_FOUND) {
			return nil
		}
		return err
	}
	return c.Delete()
}
