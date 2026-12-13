package store

// RGT-563: PRAGMA foreign_keys is switched off on the migration connection.
// Whatever happens to the migration (cancelled context at any step, a failing
// statement, a refused commit), no pooled connection may keep it off.

import (
	"context"
	"database/sql"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

const fkPool = 4

// poolStore opens a store whose pool holds up to fkPool connections, all of
// them already created.
func poolStore(t *testing.T) *Store {
	t.Helper()
	s := openT(t, filepath.Join(t.TempDir(), "vault.db"))
	s.db.SetMaxOpenConns(fkPool)
	s.db.SetMaxIdleConns(fkPool)
	warmPool(t, s.db)
	return s
}

func warmPool(t *testing.T, db *sql.DB) {
	t.Helper()
	conns := make([]*sql.Conn, 0, fkPool)
	for i := 0; i < fkPool; i++ {
		c, err := db.Conn(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		conns = append(conns, c)
	}
	for _, c := range conns {
		_ = c.Close()
	}
}

// assertEveryPooledConnHasForeignKeysOn checks out all fkPool connections at
// once (so every one of them, created or reused, is looked at) and reads the
// pragma on each.
func assertEveryPooledConnHasForeignKeysOn(t *testing.T, db *sql.DB, what string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conns := make([]*sql.Conn, 0, fkPool)
	defer func() {
		for _, c := range conns {
			_ = c.Close()
		}
	}()
	for i := 0; i < fkPool; i++ {
		c, err := db.Conn(ctx)
		if err != nil {
			t.Fatalf("%s: connection %d: %v", what, i, err)
		}
		conns = append(conns, c)
		var fk int
		if err := c.QueryRowContext(ctx, "PRAGMA foreign_keys").Scan(&fk); err != nil || fk != 1 {
			t.Fatalf("%s: pooled connection %d has foreign_keys=%d (%v), want 1", what, i, fk, err)
		}
	}
}

// A synthetic three-statement migration (four boundaries plus the INSERT).
var fkMigration = migration{version: 90, name: "0090_fk.sql", sql: "CREATE TABLE fk_a (x); CREATE TABLE fk_b (x); CREATE TABLE fk_c (x)"}

func fkTablesLeft(t *testing.T, path string) int {
	return count(t, path, "SELECT COUNT(*) FROM sqlite_master WHERE name LIKE 'fk\\_%' ESCAPE '\\'")
}

// TestForeignKeysOnWhenContextCancelledAtEveryStep cancels the migration's
// context at each boundary (the hook cancels, the migration keeps going into a
// cancelled context), and returns an error from each boundary too.
func TestForeignKeysOnWhenContextCancelledAtEveryStep(t *testing.T) {
	const ops = 4 // three statements + the bookkeeping INSERT; boundaries 0..ops
	for step := 0; step <= ops; step++ {
		for _, mode := range []string{"cancel", "cancel-then-error", "error"} {
			t.Run(fmt.Sprintf("step%d/%s", step, mode), func(t *testing.T) {
				s := poolStore(t)
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				s.migrateHook = func(v, done, n int) error {
					if v != fkMigration.version || done != step {
						return nil
					}
					switch mode {
					case "cancel":
						cancel()
						return nil
					case "cancel-then-error":
						cancel()
						return errSeamCrash
					}
					return errSeamCrash
				}
				conn, err := s.db.Conn(context.Background())
				if err != nil {
					t.Fatal(err)
				}
				err = s.applyOne(ctx, conn, fkMigration)
				_ = conn.Close()
				if mode != "cancel" && err == nil {
					t.Fatalf("hook error swallowed")
				}
				assertEveryPooledConnHasForeignKeysOn(t, s.db, fmt.Sprintf("after %s at step %d (err=%v)", mode, step, err))
				if err != nil {
					if n := fkTablesLeft(t, s.path); n != 0 {
						t.Errorf("%d tables of a failed migration survived", n)
					}
				}
			})
		}
	}
}

// TestForeignKeysOnWhenContextCancelledAsynchronously cancels from another
// goroutine at a random moment, so the cancel races with the driver's own
// rollback. RGT_FK_ITERATIONS raises the count (default 20).
func TestForeignKeysOnWhenContextCancelledAsynchronously(t *testing.T) {
	iters := 20
	if v, err := strconv.Atoi(os.Getenv("RGT_FK_ITERATIONS")); err == nil && v > 0 {
		iters = v
	}
	rng := rand.New(rand.NewSource(time.Now().UnixNano()))
	s := poolStore(t)
	for i := 0; i < iters; i++ {
		ctx, cancel := context.WithCancel(context.Background())
		delay := time.Duration(rng.Intn(400)) * time.Microsecond
		go func() { time.Sleep(delay); cancel() }()
		conn, err := s.db.Conn(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		m := fkMigration
		m.version = 100 + i
		m.sql = fmt.Sprintf("CREATE TABLE fk_a%d (x); CREATE TABLE fk_b%d (x); CREATE TABLE fk_c%d (x)", i, i, i)
		err = s.applyOne(ctx, conn, m)
		_ = conn.Close()
		cancel()
		assertEveryPooledConnHasForeignKeysOn(t, s.db, fmt.Sprintf("iteration %d delay %v (err=%v)", i, delay, err))
		if err != nil {
			// All of it or none of it.
			if n := count(t, s.path, fmt.Sprintf("SELECT COUNT(*) FROM sqlite_master WHERE name LIKE 'fk\\_%%%d' ESCAPE '\\'", i)); n != 0 {
				t.Fatalf("iteration %d: %d tables of a cancelled migration survived", i, n)
			}
		}
	}
}

// A failing statement, a failing foreign_key_check and a successful migration
// leave foreign_keys on too.
func TestForeignKeysOnAfterFailureAndSuccess(t *testing.T) {
	ctx := context.Background()
	s := poolStore(t)
	for name, m := range map[string]migration{
		"bad statement": {version: 91, name: "0091.sql", sql: "CREATE TABLE fk_ok (x); NOT SQL"},
		"fk violation":  {version: 92, name: "0092.sql", sql: "CREATE TABLE fk_p (id INTEGER PRIMARY KEY); CREATE TABLE fk_k (p REFERENCES fk_p(id)); INSERT INTO fk_k VALUES (1)"},
		"success":       {version: 93, name: "0093.sql", sql: "CREATE TABLE fk_fine (x)"},
	} {
		conn, err := s.db.Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		err = s.applyOne(ctx, conn, m)
		_ = conn.Close()
		if (name == "success") != (err == nil) {
			t.Fatalf("%s: err=%v", name, err)
		}
		assertEveryPooledConnHasForeignKeysOn(t, s.db, name)
	}
}

// restoreForeignKeys verifies what it did: inside a transaction PRAGMA
// foreign_keys=ON is silently ignored, and that must be reported, not trusted.
func TestRestoreForeignKeysVerifiesTheResult(t *testing.T) {
	ctx := context.Background()
	s := poolStore(t)
	conn, err := s.db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := conn.ExecContext(ctx, "PRAGMA foreign_keys=OFF"); err != nil {
		t.Fatal(err)
	}
	if err := restoreForeignKeys(conn); err != nil {
		t.Fatalf("outside a transaction: %v", err)
	}
	if _, err := conn.ExecContext(ctx, "PRAGMA foreign_keys=OFF"); err != nil {
		t.Fatal(err)
	}
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Same connection, transaction open: the PRAGMA is a no-op.
	if _, err := tx.ExecContext(ctx, "PRAGMA foreign_keys=ON"); err != nil {
		t.Fatal(err)
	}
	var fk int
	if err := tx.QueryRowContext(ctx, "PRAGMA foreign_keys").Scan(&fk); err != nil || fk != 0 {
		t.Fatalf("premise: foreign_keys=%d (%v) inside a transaction, want 0", fk, err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := restoreForeignKeys(tx); err == nil {
		t.Fatal("restoreForeignKeys trusted a PRAGMA that was ignored inside a transaction")
	}
}
