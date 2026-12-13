package providers_test

import (
	"testing"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/providers"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/vault"
)

// RGT-562: every provider that can rotate its master is two-phase, so the
// vault writes the keychain wrapped under the new master BEFORE the provider
// switches. DPAPI and TPM keep no previous secret: for them a kill between
// the switch and the wrap would lose the vault.
var (
	_ vault.TwoPhaseRotator = (*providers.FileProvider)(nil)
	_ vault.TwoPhaseRotator = (*providers.KeyringProvider)(nil)
	_ vault.TwoPhaseRotator = (*providers.DPAPIProvider)(nil)
	_ vault.TwoPhaseRotator = (*providers.TPMProvider)(nil)
)

func TestRotatorsAreTwoPhase(t *testing.T) {
	for name, p := range map[string]any{
		"file": &providers.FileProvider{}, "keyring": &providers.KeyringProvider{},
		"dpapi": &providers.DPAPIProvider{}, "tpm": &providers.TPMProvider{},
	} {
		if _, ok := p.(vault.TwoPhaseRotator); !ok {
			t.Errorf("%s provider is not a vault.TwoPhaseRotator", name)
		}
	}
}
