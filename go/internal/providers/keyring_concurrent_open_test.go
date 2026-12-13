package providers_test

// RGT-549 with the keyring provider: several openers race to create the same
// NEW vault. Before the fix each bootstrapped its own keyring entry state and
// its own DEK; the last keychain.json won and the other openers' secrets
// became undecryptable (9/30 runs in the review of RGT-535).

import (
	"context"
	"fmt"
	"path/filepath"
	"sync"
	"testing"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/vault"
)

func TestKeyringConcurrentFirstOpen(t *testing.T) {
	const n = 6
	for round := 0; round < 5; round++ {
		e := newKREnv(t)
		d := filepath.Join(e.root, fmt.Sprintf("v%d", round))
		var (
			wg    sync.WaitGroup
			start = make(chan struct{})
			errs  = make([]error, n)
		)
		for i := 0; i < n; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				<-start
				v, err := openWith(d, e.provider())
				if err != nil {
					errs[i] = err
					return
				}
				defer func() { _ = v.Close() }()
				errs[i] = v.SetSecret(context.Background(), vault.SetSecretRequest{Name: fmt.Sprintf("s%d", i), Namespace: "ns",
					Agent: vault.SystemAgent, Value: []byte(fmt.Sprintf("val-%d", i))})
			}(i)
		}
		close(start)
		wg.Wait()
		for i, err := range errs {
			if err != nil {
				t.Fatalf("round %d opener %d: %v", round, i, err)
			}
		}
		v := e.open(d, e.provider())
		for i := 0; i < n; i++ {
			mustGet(t, v, fmt.Sprintf("s%d", i), fmt.Sprintf("val-%d", i))
		}
		_ = v.Close()
	}
}
