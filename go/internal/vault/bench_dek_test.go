package vault

import (
	"bytes"
	"context"
	"fmt"
	"path/filepath"
	"testing"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/providers/providerstest"
)

// RGT-517 benchmarks: the per-operation cost of Lease (decrypt) and SetSecret
// (encrypt) through the whole vault, with and without a cached AEAD. Run:
//
//	go test -run xxx -bench 'BenchmarkVault' -benchmem -count 6 ./internal/vault
func benchVault(b *testing.B) *Vault {
	b.Helper()
	v, err := Open(context.Background(), Config{
		DBPath:     filepath.Join(b.TempDir(), "v", "vault.db"),
		Provider:   providerstest.NewMemory(),
		PolicyYAML: allowAllPolicy,
		KDFParams:  testParams,
		RateLimit:  1_000_000_000,
	})
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = v.Close() })
	return v
}

func BenchmarkVaultLease(b *testing.B) {
	ctx := context.Background()
	v := benchVault(b)
	val := bytes.Repeat([]byte("v"), 256)
	if err := v.SetSecret(ctx, SetSecretRequest{Namespace: "n", Name: "k", Agent: SystemAgent, Value: val}); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := v.Lease(ctx, LeaseRequest{Namespace: "n", Name: "k", Agent: "bench", Purpose: "p"}, func([]byte) error { return nil }); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkVaultSetSecret(b *testing.B) {
	ctx := context.Background()
	v := benchVault(b)
	val := bytes.Repeat([]byte("v"), 256)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := v.SetSecret(ctx, SetSecretRequest{Namespace: "n", Name: fmt.Sprintf("k%d", i%64), Agent: SystemAgent, Value: val}); err != nil {
			b.Fatal(err)
		}
	}
}
