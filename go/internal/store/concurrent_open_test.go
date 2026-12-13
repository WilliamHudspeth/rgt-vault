package store

import (
	"context"
	"path/filepath"
	"sync"
	"testing"
)

// RGT-549: several openers of the same NEW database must not trip over each
// other's migrations ("duplicate column name", schema_migrations primary
// key). Each Open here has its own Store, so only the cross-process
// migration lock (flock; per open file description) serialises them.
func TestConcurrentOpenOfNewDatabase(t *testing.T) {
	const n = 8
	for round := 0; round < 5; round++ {
		path := filepath.Join(t.TempDir(), "v", "vault.db")
		var (
			wg   sync.WaitGroup
			gate = make(chan struct{})
			errs = make([]error, n)
		)
		for i := 0; i < n; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				<-gate
				s, err := Open(context.Background(), path)
				if err != nil {
					errs[i] = err
					return
				}
				_ = s.Close()
			}(i)
		}
		close(gate)
		wg.Wait()
		for i, err := range errs {
			if err != nil {
				t.Fatalf("round %d opener %d: %v", round, i, err)
			}
		}
	}
}
