package store

// RGT-563 follow-ups from the Opus review of PR #98.

import (
	"context"
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/secfile"
)

func count(t *testing.T, path, q string) int {
	t.Helper()
	db := rawOpen(t, path)
	defer func() { _ = db.Close() }()
	var n int
	if err := db.QueryRow(q).Scan(&n); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
	return n
}

// LOW-1: leftover rebuild tables are dropped only when they hold nothing the
// live table lacks.
func TestLeftoverRebuildTablesWithDataAreNotDropped(t *testing.T) {
	newPath := func(t *testing.T) (string, *sql.DB) {
		path := filepath.Join(t.TempDir(), "vault.db")
		buildAt(t, path, 1)
		seed(t, path, 1)
		db := rawOpen(t, path)
		stmts, _ := splitMigration(migrationByVersion(t, 2).sql)
		mustExec(t, db, stmts[0]) // CREATE TABLE secrets_new
		return path, db
	}
	openErr := func(t *testing.T, path string) error {
		before := dumpDB(t, path)
		_, err := Open(context.Background(), path)
		if after := dumpDB(t, path); after != before {
			t.Errorf("a refused repair changed the file")
		}
		return err
	}

	t.Run("row the live table lacks", func(t *testing.T) {
		path, db := newPath(t)
		mustExec(t, db, "INSERT INTO secrets_new (id, secret_id, name, version, ciphertext, checksum, created_at, updated_at) VALUES (99, 'only-here', 'lost', 1, x'00', 'c', 't', 't')")
		err := openErr(t, path)
		if err == nil || !strings.Contains(err.Error(), "cannot repair") || !strings.Contains(err.Error(), "secrets_new holds 1 row") {
			t.Fatalf("got %v", err)
		}
		if n := count(t, path, "SELECT COUNT(*) FROM secrets_new"); n != 1 {
			t.Errorf("secrets_new rows = %d, the leftover was dropped", n)
		}
	})
	t.Run("copy of rows the live table has", func(t *testing.T) {
		path, db := newPath(t)
		mustExec(t, db, "INSERT INTO secrets_new (id, secret_id, name, version, ciphertext, checksum, created_at, updated_at) SELECT id, 'x'||id, name, version, ciphertext, checksum, created_at, updated_at FROM secrets")
		st := verifyFinal(t, path, 1)
		defer st.Close()
		if r := strings.Join(st.Repaired(), "\n"); !strings.Contains(r, "secrets_new") {
			t.Errorf("drop not reported: %q", r)
		}
	})
	t.Run("leftover without the key column", func(t *testing.T) {
		path, db := newPath(t)
		mustExec(t, db, "DROP TABLE secrets_new", "CREATE TABLE secrets_new (junk INTEGER)", "INSERT INTO secrets_new VALUES (1)")
		if err := openErr(t, path); err == nil || !strings.Contains(err.Error(), "secrets_new holds 1 row") {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("honeytokens_new row the live table lacks", func(t *testing.T) {
		path, db := newPath(t)
		mustExec(t, db, "DROP TABLE secrets_new",
			"CREATE TABLE honeytokens_new (namespace TEXT NOT NULL DEFAULT 'default', name TEXT NOT NULL, PRIMARY KEY(namespace, name))",
			"INSERT INTO honeytokens_new (namespace, name) VALUES ('default', 'only-here')")
		if err := openErr(t, path); err == nil || !strings.Contains(err.Error(), "honeytokens_new holds 1 row") {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("empty and copied leftovers of both tables", func(t *testing.T) {
		path, db := newPath(t)
		mustExec(t, db,
			"CREATE TABLE honeytokens_new (namespace TEXT NOT NULL DEFAULT 'default', name TEXT NOT NULL, PRIMARY KEY(namespace, name))",
			"INSERT INTO honeytokens_new (namespace, name) VALUES ('default', 'trap')")
		st := verifyFinal(t, path, 1)
		defer st.Close()
		if r := strings.Join(st.Repaired(), "\n"); !strings.Contains(r, "secrets_new") || !strings.Contains(r, "honeytokens_new") {
			t.Errorf("repairs: %q", r)
		}
	})
}

// LOW-1: secrets dropped but not yet renamed (an interrupted non-transactional
// rebuild): a clear message naming secrets_new and its row count; file untouched.
func TestMissingSecretsWithSecretsNewIsExplained(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.db")
	buildAt(t, path, 1)
	seed(t, path, 1)
	db := rawOpen(t, path)
	stmts, _ := splitMigration(migrationByVersion(t, 2).sql)
	for _, s := range stmts[:3] { // CREATE secrets_new, INSERT .. SELECT, DROP TABLE secrets
		mustExec(t, db, s)
	}
	before := dumpDB(t, path)
	_, err := Open(context.Background(), path)
	if err == nil || !strings.Contains(err.Error(), "secrets is missing but secrets_new exists with 3 row(s)") {
		t.Fatalf("got %v", err)
	}
	if dumpDB(t, path) != before {
		t.Errorf("file changed")
	}
	// Neither table: still a clear message.
	mustExec(t, db, "DROP TABLE secrets_new")
	if _, err := Open(context.Background(), path); err == nil || !strings.Contains(err.Error(), "table secrets is missing") {
		t.Fatalf("got %v", err)
	}
}

// LOW-3: an up-to-date database opens while another process holds the
// migration lock (the fast path takes no lock).
func TestCurrentDatabaseOpensWhileMigrateLockIsHeld(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.db")
	buildAt(t, path, 5)
	unlock, err := secfile.Lock(path + ".migrate.lock")
	if err != nil {
		t.Skipf("cannot take the lock here: %v", err)
	}
	defer unlock()
	done := make(chan error, 1)
	go func() {
		st, err := Open(context.Background(), path)
		if err == nil {
			_ = st.Close()
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("opening a current database blocked on the migration lock")
	}
}

// ...and a database with a pending migration does wait for it (so the test
// above is not passing because the lock is ineffective).
func TestPendingMigrationWaitsForMigrateLock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.db")
	buildAt(t, path, 4)
	unlock, err := secfile.Lock(path + ".migrate.lock")
	if err != nil {
		t.Skipf("cannot take the lock here: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		st, err := Open(context.Background(), path)
		if err == nil {
			_ = st.Close()
		}
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatalf("a pending migration ran while the lock was held (err=%v)", err)
	case <-time.After(500 * time.Millisecond):
	}
	unlock()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("open did not finish after the lock was released")
	}
}

// LOW-4: a database written by a newer build is refused, unchanged.
func TestNewerSchemaIsRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.db")
	buildAt(t, path, 4) // a pending migration too: nothing may be applied
	db := rawOpen(t, path)
	mustExec(t, db, "INSERT INTO schema_migrations VALUES (7, 'later')", "ALTER TABLE secrets ADD COLUMN future TEXT NOT NULL DEFAULT 'f'")
	_ = db.Close()
	before := dumpDB(t, path)
	_, err := Open(context.Background(), path)
	if err == nil || !strings.Contains(err.Error(), "database schema version 7 is newer than this build (knows up to 5)") {
		t.Fatalf("got %v", err)
	}
	if dumpDB(t, path) != before {
		t.Errorf("a refused open wrote to the file")
	}
	// Also when nothing is pending (the fast path).
	path2 := filepath.Join(t.TempDir(), "vault.db")
	buildAt(t, path2, 5)
	mustExec(t, rawOpen(t, path2), "INSERT INTO schema_migrations VALUES (6, 'later')")
	if _, err := Open(context.Background(), path2); err == nil || !strings.Contains(err.Error(), "newer than this build") {
		t.Fatalf("fast path: got %v", err)
	}
}

// Nits: the schema-qualified ALTER is recognised, and the skip-if-the-column-
// exists guard applies only to the migrations an earlier build could have left
// half applied.
func TestAddColumnGuardScope(t *testing.T) {
	ctx := context.Background()
	for _, st := range []string{
		"ALTER TABLE audit_logs ADD COLUMN agent_id TEXT",
		"ALTER TABLE main.audit_logs ADD COLUMN agent_id TEXT",
		`ALTER TABLE "main"."audit_logs" ADD agent_id TEXT`,
		"alter table [audit_logs] add column `agent_id` TEXT",
	} {
		s := openT(t, filepath.Join(t.TempDir(), "vault.db"))
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		skip, note, err := alreadyEffected(ctx, tx, st)
		_ = tx.Rollback()
		if err != nil || !skip || !strings.Contains(note, "agent_id") {
			t.Errorf("%q: skip=%v note=%q err=%v", st, skip, note, err)
		}
	}

	s := openT(t, filepath.Join(t.TempDir(), "vault.db"))
	conn, err := s.db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	// A migration newer than the shipped ones adding a column that exists is an error.
	err = s.applyOne(ctx, conn, migration{version: 6, name: "0006_dup.sql", sql: "ALTER TABLE secrets ADD COLUMN note TEXT"})
	if err == nil || !strings.Contains(err.Error(), "duplicate column") {
		t.Fatalf("migration 6 with an existing column: got %v", err)
	}
	if got := count(t, s.path, "SELECT COUNT(*) FROM schema_migrations WHERE version = 6"); got != 0 {
		t.Errorf("failed migration recorded")
	}
	// The same statement in a shipped-era migration is the repair case.
	mustExec(t, s.db, "DELETE FROM schema_migrations WHERE version = 4")
	if err := s.applyOne(ctx, conn, migration{version: 4, name: "0004_secret_metadata.sql", sql: "ALTER TABLE secrets ADD COLUMN note TEXT NOT NULL DEFAULT ''"}); err != nil {
		t.Fatalf("repair case: %v", err)
	}
	if len(s.Repaired()) != 1 || !strings.Contains(s.Repaired()[0], "secrets.note") {
		t.Errorf("repaired = %v", s.Repaired())
	}
}

func migrationByVersion(t *testing.T, v int) migration {
	t.Helper()
	ms, err := migrations()
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range ms {
		if m.version == v {
			return m
		}
	}
	t.Fatalf("no migration %d", v)
	return migration{}
}

// Reviewer's repro: after a failed or cancelled migration the pooled
// connection must have foreign_keys back ON, and nothing of the migration
// stays behind.
func TestForeignKeysOnAfterFailedOrCancelledMigration(t *testing.T) {
	ctx := context.Background()
	s := openT(t, filepath.Join(t.TempDir(), "vault.db"))
	s.db.SetMaxIdleConns(1)
	s.db.SetMaxOpenConns(1)
	conn, err := s.db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	s.migrateHook = func(v, d, ops int) error {
		if d == 1 {
			return errSeamCrash
		}
		return nil
	}
	_ = s.applyOne(ctx, conn, migration{version: 77, name: "77.sql", sql: "CREATE TABLE z (a); CREATE TABLE y (b)"})
	_ = conn.Close()
	var fk int
	if err := s.db.QueryRow("PRAGMA foreign_keys").Scan(&fk); err != nil || fk != 1 {
		t.Fatalf("foreign_keys = %d (%v) after a failed migration", fk, err)
	}

	cctx, cancel := context.WithCancel(ctx)
	conn2, err := s.db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	s.migrateHook = func(v, d, ops int) error {
		if d == 1 {
			cancel()
		}
		return nil
	}
	_ = s.applyOne(cctx, conn2, migration{version: 78, name: "78.sql", sql: "CREATE TABLE z2 (a); CREATE TABLE y2 (b)"})
	_ = conn2.Close()
	if err := s.db.QueryRow("PRAGMA foreign_keys").Scan(&fk); err != nil || fk != 1 {
		t.Fatalf("foreign_keys = %d (%v) after a cancelled migration", fk, err)
	}
	if n := count(t, s.path, "SELECT COUNT(*) FROM sqlite_master WHERE name IN ('z','y','z2','y2')"); n != 0 {
		t.Errorf("%d tables of a rolled-back migration survived", n)
	}
}
