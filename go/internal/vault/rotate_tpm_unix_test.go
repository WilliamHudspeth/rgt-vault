//go:build unix

package vault

// The real TPMProvider (CommitMasterSecret, installAllMarked, recoverInstall)
// with a fake tpm2-tools Runner whose tpm2_load refuses a private blob that does
// not belong to the public blob, as a TPM does (RGT-562 review round 3).

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/providers"
)

func tpmArgAfter(args []string, flag string) string {
	for i, a := range args {
		if a == flag && i+1 < len(args) {
			return args[i+1]
		}
	}
	return ""
}

func tpmWriteBlobs(priv, pub string, secret []byte) error {
	var tok [8]byte
	_, _ = rand.Read(tok[:])
	t := hex.EncodeToString(tok[:])
	if err := os.WriteFile(pub, []byte(t), 0o600); err != nil {
		return err
	}
	return os.WriteFile(priv, []byte(t+":"+hex.EncodeToString(secret)), 0o600)
}

func fakeTPMRunner(ctx context.Context, name string, args []string, stdin []byte) ([]byte, error) {
	switch name {
	case "tpm2_createpolicy":
		return nil, os.WriteFile(tpmArgAfter(args, "-L"), []byte("digest"), 0o600)
	case "tpm2_createprimary":
		return nil, os.WriteFile(tpmArgAfter(args, "-c"), []byte("primary"), 0o600)
	case "tpm2_startauthsession":
		return nil, os.WriteFile(tpmArgAfter(args, "-S"), []byte("sess"), 0o600)
	case "tpm2_create":
		secret, err := os.ReadFile(tpmArgAfter(args, "-i"))
		if err != nil {
			return nil, err
		}
		return nil, tpmWriteBlobs(tpmArgAfter(args, "-r"), tpmArgAfter(args, "-u"), secret)
	case "tpm2_load":
		pub, _ := os.ReadFile(tpmArgAfter(args, "-u"))
		priv, _ := os.ReadFile(tpmArgAfter(args, "-r"))
		if !strings.HasPrefix(string(priv), string(pub)+":") {
			return nil, &providers.ExitError{Code: 1} // the private blob's integrity check fails
		}
		return nil, os.WriteFile(tpmArgAfter(args, "-c"), priv, 0o600)
	case "tpm2_unseal":
		c, _ := os.ReadFile(tpmArgAfter(args, "-c"))
		_, hx, _ := strings.Cut(string(c), ":")
		s, err := hex.DecodeString(hx)
		if err != nil {
			return nil, err
		}
		return nil, os.WriteFile(tpmArgAfter(args, "-o"), s, 0o600)
	}
	return nil, nil
}

// tpmKind builds a TPMProvider over the fake runner; hook sets its kill seam.
func tpmKind(hook func(n int)) provKind {
	return provKind{"tpm", func(t testing.TB, dir string) MasterProvider {
		priv, pub := filepath.Join(dir, "master_secret.priv"), filepath.Join(dir, "master_secret.pub")
		if _, err := os.Stat(priv); errors.Is(err, os.ErrNotExist) {
			s := make([]byte, 32)
			_, _ = rand.Read(s)
			if err := tpmWriteBlobs(priv, pub, s); err != nil {
				panic(err)
			}
			_ = os.WriteFile(filepath.Join(dir, "master_secret.pcrs"), []byte("0 7\n"), 0o600)
		}
		p, err := providers.NewTPMProvider(priv, pub, providers.WithRunner(fakeTPMRunner))
		if err != nil {
			panic(err)
		}
		p.AfterInstallStep = hook
		return p
	}}
}

// An open while another process is rotating (the new blobs are installed, the
// epoch is not committed yet) must wait for the rotation instead of unsealing
// the NEW master secret and failing to unwrap the not yet replaced keychain: the
// TPM provider keeps no previous secret to fall back on, and the unseal waits
// for the rotation lock (RGT-518 torture follow-up).
func TestTPMOpenDuringRotationWaitsForTheCommit(t *testing.T) {
	dir := t.TempDir()
	k := tpmKind(nil)
	want := seedVault(t, dir, k, 3)
	rot := mustOpenReal(t, dir, k)
	defer func() { _ = rot.Close() }()

	type opened struct {
		v   *Vault
		err error
	}
	got := make(chan opened, 1)
	rot.testMasterPreCommit = func() error {
		go func() { v, err := openReal(t, dir, k); got <- opened{v, err} }()
		time.Sleep(500 * time.Millisecond)
		select {
		case o := <-got:
			if o.v != nil {
				_ = o.v.Close()
			}
			t.Errorf("an open finished in the middle of a rotation (installed, uncommitted): %v", o.err)
			got <- opened{nil, nil}
		default:
		}
		return nil
	}
	if err := rot.RotateMaster(context.Background()); err != nil {
		t.Fatalf("rotate: %v", err)
	}
	select {
	case o := <-got:
		if o.err != nil {
			t.Fatalf("an open that began during the rotation failed afterwards: %v", o.err)
		}
		if o.v == nil {
			return // already reported
		}
		defer func() { _ = o.v.Close() }()
		for _, name := range want {
			if g, err := get(t, o.v, "ns", name, 0); err != nil || g != "val-"+name {
				t.Errorf("secret %s: %q %v", name, g, err)
			}
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the open never returned")
	}
}
