package providers

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/memwipe"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/secfile"
)

// DefaultDPAPIBlobPath is the Windows default of python/providers/__init__.py.
const DefaultDPAPIBlobPath = `C:\ProgramData\vault\sealed.bin`

// DPAPI seams: dpapi_windows.go installs the real crypt32 calls; every other
// OS gets stubs returning ErrUnsupportedPlatform. Tests replace them.
var (
	dpapiProtect   = platformDPAPIProtect
	dpapiUnprotect = platformDPAPIUnprotect
)

// DPAPIProvider unseals the master secret from a file holding base64 of a
// DPAPI blob (CryptProtectData, machine scope). Entropy is optional.
type DPAPIProvider struct {
	BlobPath string
	Entropy  []byte
	// opts are the secfile read checks (InsecureACL is the diagnosis escape).
	opts secfile.Options
}

// maxDPAPIBlobFile bounds the blob file: base64 of a DPAPI blob around a
// 32-byte secret is under a kilobyte.
const maxDPAPIBlobFile = 16 << 10

// NewDPAPIProvider returns a provider for the blob at blobPath. Like Python,
// the file must already exist. The blob is read through secfile (RGT-551):
// the machine-scope seal lets any local account that can read the file
// unseal it, so a blob whose ACL names another account is refused.
func NewDPAPIProvider(blobPath string, entropy []byte) (*DPAPIProvider, error) {
	return NewDPAPIProviderWithOptions(blobPath, entropy, secfile.Options{})
}

// NewDPAPIProviderWithOptions is [NewDPAPIProvider] with the secfile
// options: Warn receives the warning that replaces an ACL refusal when
// InsecureACL is set (RGT_VAULT_INSECURE_KEY_ACL=1; diagnosis only).
func NewDPAPIProviderWithOptions(blobPath string, entropy []byte, opts secfile.Options) (*DPAPIProvider, error) {
	if err := statRegular(blobPath, "DPAPI blob"); err != nil {
		return nil, err
	}
	opts.MaxSize = maxDPAPIBlobFile
	return &DPAPIProvider{BlobPath: blobPath, Entropy: entropy, opts: opts}, nil
}

// GetMasterSecret reads the blob file (refusing one whose owner or ACL lets
// other accounts read or replace it), base64-decodes it and calls
// CryptUnprotectData(flags=4).
func (p *DPAPIProvider) GetMasterSecret() ([]byte, error) {
	opts := p.opts
	if opts.MaxSize == 0 {
		opts.MaxSize = maxDPAPIBlobFile
	}
	text, err := secfile.OpenSecret(p.BlobPath, opts)
	if err != nil {
		if errors.Is(err, secfile.ErrInsecure) {
			return nil, fmt.Errorf("%w: DPAPI blob refused: %w (it is sealed with the machine scope, so any account that can read it can unseal it; "+
				"%s=1 accepts it for diagnosis only)", ErrMasterSecretUnavailable, err, EnvInsecureKeyACL)
		}
		return nil, fmt.Errorf("%w: read DPAPI blob: %w", ErrMasterSecretUnavailable, err)
	}
	blob, err := decodeStdBase64(string(text))
	memwipe.Wipe(text)
	if err != nil {
		return nil, fmt.Errorf("%w: DPAPI blob file is not valid base64", ErrMasterSecretUnavailable)
	}
	secret, err := dpapiUnprotect(blob, p.Entropy)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMasterSecretUnavailable, err)
	}
	if len(secret) == 0 {
		return nil, fmt.Errorf("%w: DPAPI blob holds an empty secret", ErrMasterSecretUnavailable)
	}
	return secret, nil
}

// RotateMasterSecret seals a fresh 32-byte secret over the existing blob file
// (write to a temp file in the same directory, then rename): NewMasterSecret,
// then CommitMasterSecret.
func (p *DPAPIProvider) RotateMasterSecret() ([]byte, error) {
	secret, err := p.NewMasterSecret()
	if err != nil {
		return nil, err
	}
	if err := p.CommitMasterSecret(secret); err != nil {
		memwipe.Wipe(secret)
		return nil, err
	}
	return secret, nil
}

// NewMasterSecret returns a fresh random secret without sealing it
// (vault.TwoPhaseRotator).
func (p *DPAPIProvider) NewMasterSecret() ([]byte, error) { return newMasterSecret() }

// CommitMasterSecret seals secret over the existing blob file (the atomic
// replacement of SealDPAPI). The DPAPI provider keeps no previous secret, so
// the vault calls this only after the keychain wrapped under secret is on disk
// as keychain.json.new: a kill after the blob is replaced then leaves a vault
// that Open completes, not one whose master no longer exists (RGT-562). On an
// error the blob is unchanged.
func (p *DPAPIProvider) CommitMasterSecret(secret []byte) error {
	return SealDPAPI(secret, p.BlobPath, p.Entropy)
}

// SealDPAPI protects masterSecret with CryptProtectData (flags=4, description
// "Vault Master Secret") and writes base64 of the blob to outputPath, creating
// parent directories. The file is replaced atomically.
func SealDPAPI(masterSecret []byte, outputPath string, entropy []byte) error {
	if len(masterSecret) == 0 {
		return errors.New("refusing to seal an empty master secret")
	}
	blob, err := dpapiProtect(masterSecret, entropy)
	if err != nil {
		return err
	}
	dir := filepath.Dir(outputPath)
	// A directory made here is owner-only (Windows: a protected DACL); an
	// existing one is left as it is.
	if err := secfile.MkdirAllPrivate(dir); err != nil {
		return fmt.Errorf("create DPAPI blob directory: %w", err)
	}
	data := []byte(base64.StdEncoding.EncodeToString(blob))
	if runtime.GOOS == "windows" {
		// The blob is sealed with the MACHINE scope: any local user who can read
		// it can unseal it. So its ACL is the protection, and a file made by
		// os.CreateTemp would inherit the folder's (C:\ProgramData lets
		// Users read it). secfile sets a protected owner+SYSTEM DACL (RGT-541).
		return secfile.ReplaceSecret(outputPath, data)
	}
	return writeFileAtomic(outputPath, data, 0o600)
}

// writeFileAtomic writes data to a temp file beside path and renames it over
// path, so readers never see a partial file.
func writeFileAtomic(path string, data []byte, perm os.FileMode) (err error) {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	defer func() {
		if err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmp.Name())
		}
	}()
	if err = tmp.Chmod(perm); err != nil && !errors.Is(err, errors.ErrUnsupported) {
		return err
	}
	if _, err = tmp.Write(data); err != nil {
		return err
	}
	if err = tmp.Sync(); err != nil {
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// decodeStdBase64 mimics base64.b64decode: it ignores whitespace.
func decodeStdBase64(s string) ([]byte, error) {
	s = strings.Map(func(r rune) rune {
		switch r {
		case ' ', '\t', '\r', '\n':
			return -1
		}
		return r
	}, s)
	return base64.StdEncoding.DecodeString(s)
}

// statRegular checks that path is a regular file. A missing file wraps
// fs.ErrNotExist; any other failure (for example a permission error on the
// parent directory) is reported as itself instead of as "not found".
func statRegular(path, what string) error {
	fi, err := os.Stat(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("%s not found: %s: %w", what, path, fs.ErrNotExist)
		}
		return fmt.Errorf("%s: %w", what, err)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s not found: %s is not a regular file: %w", what, path, fs.ErrNotExist)
	}
	return nil
}
