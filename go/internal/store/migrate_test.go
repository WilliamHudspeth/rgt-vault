package store

// RGT-563: migrations are atomic, and a database left half-migrated by an
// earlier build is repaired on the next open.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

var errSeamCrash = errors.New("simulated crash")

// --- helpers --------------------------------------------------------------

func rawOpen(t *testing.T, path string) *sql.DB {
	t.Helper()
	// synchronous=OFF: the helper databases are scratch files, and an fsync
	// per statement made building them most of the suite's run time.
	db, err := sql.Open("sqlite", path+"?_pragma=synchronous(OFF)&_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func mustExec(t *testing.T, db *sql.DB, qs ...string) {
	t.Helper()
	for _, q := range qs {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("%.80s: %v", q, err)
		}
	}
}

// buildAt creates a database as an earlier build left it after migrations
// 1..ver (ver 0: only the schema_migrations table).
func buildAt(t *testing.T, path string, ver int) {
	t.Helper()
	db := rawOpen(t, path)
	mustExec(t, db, createSchemaMigrations)
	ms, err := migrations()
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range ms {
		if m.version > ver {
			break
		}
		mustExec(t, db, m.sql, fmt.Sprintf(
			"INSERT INTO schema_migrations (version, applied_at) VALUES (%d, '2025-01-01T00:00:00+00:00')", m.version))
	}
	_ = db.Close()
}

// seed fills a database at schema version ver (>=1) with rows in that
// version's own column set: secrets old v1 (superseded), old v2 (current) and
// other v1; one honeytoken; two audit rows; (ver>=3) two metadata rows.
func seed(t *testing.T, path string, ver int) {
	t.Helper()
	if ver < 1 {
		return
	}
	db := rawOpen(t, path)
	defer func() { _ = db.Close() }()
	if ver < 2 {
		mustExec(t, db,
			"INSERT INTO secrets (name, version, ciphertext, checksum, created_at, updated_at, is_current) VALUES ('old', 1, x'0101', 'c1', 't1', 't1', 0)",
			"INSERT INTO secrets (name, version, ciphertext, checksum, created_at, updated_at, is_current) VALUES ('old', 2, x'0202', 'c2', 't2', 't2', 1)",
			"INSERT INTO secrets (name, version, ciphertext, checksum, created_at, updated_at, is_current) VALUES ('other', 1, x'0303', 'c3', 't3', 't3', 1)",
			"INSERT INTO honeytokens (name) VALUES ('trap')")
	} else {
		type row struct {
			id, name string
			version  int
			ct, st   string
		}
		for _, r := range []row{
			{"11111111-1111-4111-8111-111111111111", "old", 1, "0101", "SUPERSEDED"},
			{"22222222-2222-4222-8222-222222222222", "old", 2, "0202", "ACTIVE"},
			{"33333333-3333-4333-8333-333333333333", "other", 1, "0303", "ACTIVE"},
		} {
			cols := "secret_id, namespace, name, version, ciphertext, checksum, created_at, updated_at, status"
			vals := fmt.Sprintf("'%s', 'default', '%s', %d, x'%s', 'ck%s', 't', 't', '%s'", r.id, r.name, r.version, r.ct, r.ct, r.st)
			if ver >= 3 {
				cols += ", dek_version"
				vals += ", 1"
			}
			if ver >= 4 {
				cols += ", note, require_2fa"
				vals += ", 'a note', 1"
			}
			mustExec(t, db, fmt.Sprintf("INSERT INTO secrets (%s) VALUES (%s)", cols, vals))
		}
		mustExec(t, db, "INSERT INTO honeytokens (namespace, name) VALUES ('default', 'trap')")
	}
	mustExec(t, db,
		"INSERT INTO audit_logs (action, secret_name, timestamp, details, prev_hash, entry_hash) VALUES ('SET', 'old', 't1', 'd1', '', 'h1')",
		"INSERT INTO audit_logs (action, secret_name, timestamp, details, prev_hash, entry_hash) VALUES ('GET', 'old', 't2', 'd2', 'h1', 'h2')")
	if ver >= 3 {
		mustExec(t, db, "INSERT INTO metadata (key, value) VALUES ('vault_id', 'v-1'), ('key_epoch', '3')")
	}
}

// dumpDB renders the schema and every row of every table. secret_id of a
// rebuilt table (random) and applied_at (a clock) are masked.
func dumpDB(t *testing.T, path string) string {
	t.Helper()
	db := rawOpen(t, path)
	defer func() { _ = db.Close() }()
	var sb strings.Builder
	rows, err := db.Query("SELECT type, name, COALESCE(sql, '') FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name")
	if err != nil {
		t.Fatal(err)
	}
	var tables []string
	for rows.Next() {
		var typ, name, q string
		if err := rows.Scan(&typ, &name, &q); err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&sb, "%s %s: %s\n", typ, name, q)
		if typ == "table" {
			tables = append(tables, name)
		}
	}
	_ = rows.Close()
	for _, tbl := range tables {
		r, err := db.Query(fmt.Sprintf(`SELECT * FROM "%s" ORDER BY rowid`, tbl))
		if err != nil {
			t.Fatal(err)
		}
		cols, _ := r.Columns()
		for r.Next() {
			vals := make([]any, len(cols))
			ptrs := make([]any, len(cols))
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			if err := r.Scan(ptrs...); err != nil {
				t.Fatal(err)
			}
			fmt.Fprintf(&sb, "%s:", tbl)
			for i, c := range cols {
				switch v := vals[i].(type) {
				case nil:
					fmt.Fprintf(&sb, " %s=NULL", c)
				case []byte:
					fmt.Fprintf(&sb, " %s=x%x", c, v)
				default:
					if c == "applied_at" || c == "secret_id" {
						fmt.Fprintf(&sb, " %s=<masked>", c)
					} else {
						fmt.Fprintf(&sb, " %s=%v", c, v)
					}
				}
			}
			sb.WriteString("\n")
		}
		_ = r.Close()
	}
	return sb.String()
}

func withoutBookkeeping(dump string) string {
	var out []string
	for _, l := range strings.Split(dump, "\n") {
		if !strings.HasPrefix(l, "schema_migrations:") {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}

func appliedVersions(t *testing.T, path string) []int {
	t.Helper()
	db := rawOpen(t, path)
	defer func() { _ = db.Close() }()
	rows, err := db.Query("SELECT version FROM schema_migrations ORDER BY version")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []int
	for rows.Next() {
		var v int
		if err := rows.Scan(&v); err != nil {
			t.Fatal(err)
		}
		out = append(out, v)
	}
	return out
}

func secretIDs(t *testing.T, path string) string {
	t.Helper()
	db := rawOpen(t, path)
	defer func() { _ = db.Close() }()
	rows, err := db.Query("SELECT secret_id FROM secrets ORDER BY id")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var ids []string
	for rows.Next() {
		var s string
		_ = rows.Scan(&s)
		ids = append(ids, s)
	}
	return strings.Join(ids, ",")
}

// referenceDump is the dump of a database seeded at version s and opened
// without any crash. Cached per version.
var (
	referenceDumps = map[int]string{}
	referenceMu    sync.Mutex
)

func referenceDump(t *testing.T, s int) string {
	t.Helper()
	referenceMu.Lock()
	defer referenceMu.Unlock()
	if d, ok := referenceDumps[s]; ok {
		return d
	}
	path := filepath.Join(t.TempDir(), "ref.db")
	if s >= 0 {
		buildAt(t, path, s)
		seed(t, path, s)
	}
	st, err := Open(context.Background(), path)
	if err != nil {
		t.Fatalf("reference open (start %d): %v", s, err)
	}
	if len(st.Repaired()) != 0 {
		t.Fatalf("clean migration reported repairs: %v", st.Repaired())
	}
	_ = st.Close()
	d := dumpDB(t, path)
	referenceDumps[s] = d
	return d
}

// verifyFinal opens path normally and asserts the final schema (byte-equal to
// the Python schema), all five migrations recorded exactly once, and the data
// equal to a clean migration of the same starting database.
func verifyFinal(t *testing.T, path string, start int) *Store {
	t.Helper()
	st, err := Open(context.Background(), path)
	if err != nil {
		t.Fatalf("open after crash/half-migration: %v", err)
	}
	schemaEqual(t, readSchema(t, st), loadManifest(t).FreshSchema)
	if got := fmt.Sprint(appliedVersions(t, path)); got != "[1 2 3 4 5]" {
		t.Fatalf("schema_migrations = %s, want [1 2 3 4 5]", got)
	}
	if got, want := dumpDB(t, path), referenceDump(t, start); got != want {
		t.Fatalf("data differs from a clean migration (start %d):\n--- got\n%s\n--- want\n%s", start, got, want)
	}
	return st
}

// sanity of the reference itself, so "equal to the reference" cannot hide loss.
func TestReferenceMigrationKeepsSeedData(t *testing.T) {
	for s := 1; s <= 4; s++ {
		d := referenceDump(t, s)
		for _, want := range []string{
			"secrets: id=1 secret_id=<masked> namespace=default name=old version=1",
			"status=SUPERSEDED", "name=other", "honeytokens: namespace=default name=trap",
			"audit_logs: id=2 action=GET secret_name=old timestamp=t2 details=d2 prev_hash=h1 entry_hash=h2",
		} {
			if !strings.Contains(d, want) {
				t.Errorf("start %d: dump lacks %q:\n%s", s, want, d)
			}
		}
		if n := strings.Count(d, "\nsecrets: "); n != 3 {
			t.Errorf("start %d: %d secrets rows, want 3", s, n)
		}
	}
}

// --- statement splitter and file lint ---------------------------------------

func TestSplitStatements(t *testing.T) {
	for _, tc := range []struct {
		name, in string
		want     []string
	}{
		{"empty", "  \n-- only a comment\n/* block */ ", nil},
		{"two", "SELECT 1; SELECT 2;", []string{"SELECT 1", "SELECT 2"}},
		{"no trailing semicolon", "SELECT 1;SELECT 2", []string{"SELECT 1", "SELECT 2"}},
		{"leading comments dropped", "-- c\n/* d */\nCREATE TABLE a (x)", []string{"CREATE TABLE a (x)"}},
		{"semicolon in string", "INSERT INTO t VALUES ('a;b''c;');SELECT 1", []string{"INSERT INTO t VALUES ('a;b''c;')", "SELECT 1"}},
		{"semicolon in quoted identifier", `CREATE TABLE "a;b" ("x;y"); CREATE TABLE [c;d] (e)`, []string{`CREATE TABLE "a;b" ("x;y")`, "CREATE TABLE [c;d] (e)"}},
		{"semicolon in comment", "SELECT 1 -- a;b\n; SELECT /* ; */ 2", []string{"SELECT 1 -- a;b", "SELECT /* ; */ 2"}},
		{"backtick", "SELECT `a;b`; SELECT 2", []string{"SELECT `a;b`", "SELECT 2"}},
	} {
		got, err := splitStatements(tc.in)
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		if fmt.Sprintf("%q", got) != fmt.Sprintf("%q", tc.want) {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
	for _, bad := range []string{"SELECT 'abc", `SELECT "abc`, "SELECT [abc", "SELECT 1 /* open"} {
		if _, err := splitStatements(bad); err == nil {
			t.Errorf("%q: unterminated input accepted", bad)
		}
	}
}

func TestSplitMigrationPolicy(t *testing.T) {
	ok, err := splitMigration("BEGIN TRANSACTION; CREATE TABLE a (x); COMMIT;")
	if err != nil || len(ok) != 1 {
		t.Fatalf("wrapper not stripped: %q %v", ok, err)
	}
	for _, bad := range []string{
		"BEGIN; CREATE TABLE a (x);",                                   // unbalanced
		"CREATE TABLE a (x); COMMIT;",                                  // stray COMMIT
		"PRAGMA foreign_keys=off; CREATE TABLE a (x);",                 // not transactional
		"CREATE TABLE a (x); VACUUM;",                                  // not transactional
		"ATTACH DATABASE 'x' AS y;",                                    // not transactional
		"CREATE TRIGGER t AFTER INSERT ON a BEGIN SELECT 1; END;",      // body would be split
		"CREATE TEMP TRIGGER t AFTER INSERT ON a BEGIN SELECT 1; END;", // body would be split
		"BEGIN; CREATE TABLE a (x); SAVEPOINT s; RELEASE s; COMMIT;",   // nested control
		"BEGIN; CREATE TABLE a (x); ROLLBACK;",                         // wrapper must commit
	} {
		if _, err := splitMigration(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// Every shipped migration must be runnable inside the migration transaction,
// and the statement counts pin the crash-seam matrix below to the real files.
func TestShippedMigrationsAreTransactional(t *testing.T) {
	ms, err := migrations()
	if err != nil {
		t.Fatal(err)
	}
	want := map[int]int{1: 4, 2: 9, 3: 2, 4: 2, 5: 1}
	if len(ms) != len(want) {
		t.Fatalf("%d migrations, test knows %d: extend the seam matrix", len(ms), len(want))
	}
	for _, m := range ms {
		stmts, err := splitMigration(m.sql)
		if err != nil {
			t.Errorf("%s: %v", m.name, err)
			continue
		}
		if len(stmts) != want[m.version] {
			t.Errorf("%s: %d statements, want %d", m.name, len(stmts), want[m.version])
		}
	}
}

// --- statement-level crash seam (in process) -------------------------------

// crashAt returns a hook that fails at one boundary of one migration.
func crashAt(version, done int, hit *bool) migrateHook {
	return func(v, d, ops int) error {
		if v == version && d == done {
			*hit = true
			return errSeamCrash
		}
		return nil
	}
}

// boundaries returns the number of crash points of each migration: the
// statements plus the bookkeeping INSERT, plus the "everything done, not yet
// committed" boundary.
func boundaries(t *testing.T) map[int]int {
	t.Helper()
	ms, _ := migrations()
	out := map[int]int{}
	for _, m := range ms {
		stmts, err := splitMigration(m.sql)
		if err != nil {
			t.Fatal(err)
		}
		out[m.version] = len(stmts) + 2
	}
	return out
}

// TestCrashSeamEveryStatementBoundary: from a database at each historic
// schema version (with data), "crash" at every statement boundary of every
// pending migration. The crash must leave the database exactly as it was
// before that migration (atomic), and the next normal open must reach the
// final schema with the data intact.
func TestCrashSeamEveryStatementBoundary(t *testing.T) {
	bs := boundaries(t)
	for start := -1; start <= 4; start++ {
		referenceDump(t, start) // fill the cache before parallel subtests
	}
	for start := -1; start <= 4; start++ {
		for v := start + 1; v <= 5; v++ {
			if v < 1 {
				continue
			}
			// By default: the direct predecessor of each migration and the
			// brand-new file (a crash in migration v after earlier migrations
			// committed in the same process adds nothing new). RGT_STORE_LONG=1
			// runs every older start version too.
			if os.Getenv("RGT_STORE_LONG") == "" && start != v-1 && start != -1 {
				continue
			}
			t.Run(fmt.Sprintf("start%d/migration%d", start, v), func(t *testing.T) {
				// Crashing before the first statement is the "before" state.
				atStart := crashOnce(t, start, v, 0)
				for k := 1; k < bs[v]; k++ {
					t.Run(fmt.Sprintf("boundary%d", k), func(t *testing.T) {
						t.Parallel()
						if got := crashOnce(t, start, v, k); got != atStart {
							t.Fatalf("crash at boundary %d left a partial migration:\n--- got\n%s\n--- before migration\n%s", k, got, atStart)
						}
					})
				}
			})
		}
	}
}

// crashOnce builds a database at schema version start (-1: no file), crashes
// at boundary k of migration v, checks nothing of v was recorded, verifies the
// next open reaches the final schema with the data intact, and returns the
// dump taken right after the crash.
func crashOnce(t *testing.T, start, v, k int) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "vault.db")
	if start >= 0 {
		buildAt(t, path, start)
		seed(t, path, start)
	}
	var hit bool
	_, err := openWith(context.Background(), path, openOptions{migrateHook: crashAt(v, k, &hit)})
	if !hit || !errors.Is(err, errSeamCrash) {
		t.Fatalf("seam not reached (hit=%v): %v", hit, err)
	}
	got := dumpDB(t, path)
	for _, av := range appliedVersions(t, path) {
		if av >= v {
			t.Fatalf("migration %d recorded after a crash inside it", av)
		}
	}
	if start >= 2 {
		before := secretIDs(t, path)
		defer func() {
			if after := secretIDs(t, path); after != before {
				t.Errorf("secret_id changed by the migration: %s -> %s", before, after)
			}
		}()
	}
	verifyFinal(t, path, start).Close()
	return got
}

// A crash at k=0 of a later migration must not have been compared against a
// stale atStart: the dump for each (start, v) pair is recomputed in order, so
// this guards the loop above against being reordered into a vacuous test.
func TestCrashSeamBoundaryCounts(t *testing.T) {
	got := boundaries(t)
	want := map[int]int{1: 6, 2: 11, 3: 4, 4: 4, 5: 3}
	for v, n := range want {
		if got[v] != n {
			t.Errorf("migration %d has %d boundaries, want %d", v, got[v], n)
		}
	}
}

// --- databases left half-migrated by an earlier build ----------------------

// legacyApply reproduces the old runner: the statements of migration v, one
// at a time, each in autocommit mode, stopping after n of them, without
// recording the migration. Migration 0002 is applied as the whole script
// (it carried its own BEGIN/COMMIT, so it was atomic by itself).
func legacyApply(t *testing.T, path string, v, n int, record bool) {
	t.Helper()
	ms, _ := migrations()
	var m migration
	for _, c := range ms {
		if c.version == v {
			m = c
		}
	}
	db := rawOpen(t, path)
	defer func() { _ = db.Close() }()
	if v == 2 {
		if n > 0 {
			mustExec(t, db, m.sql)
		}
	} else {
		stmts, err := splitMigration(m.sql)
		if err != nil {
			t.Fatal(err)
		}
		for _, st := range stmts[:n] {
			mustExec(t, db, st)
		}
	}
	if record {
		mustExec(t, db, fmt.Sprintf("INSERT INTO schema_migrations (version, applied_at) VALUES (%d, '2025-01-01T00:00:00+00:00')", v))
	}
}

func TestRepairOfDatabaseLeftHalfMigratedByEarlierBuild(t *testing.T) {
	ms, _ := migrations()
	for s := 0; s <= 4; s++ {
		referenceDump(t, s) // fill the cache before the parallel subtests
	}
	for _, m := range ms {
		stmts, _ := splitMigration(m.sql)
		counts := []int{}
		if m.version == 2 {
			counts = []int{0, 1} // all or nothing
		} else {
			for n := 0; n <= len(stmts); n++ {
				counts = append(counts, n)
			}
		}
		for _, n := range counts {
			t.Run(fmt.Sprintf("migration%d/statements%d", m.version, n), func(t *testing.T) {
				t.Parallel()
				start := m.version - 1
				path := filepath.Join(t.TempDir(), "vault.db")
				buildAt(t, path, start)
				seed(t, path, start)
				legacyApply(t, path, m.version, n, false)
				st := verifyFinal(t, path, start)
				defer st.Close()
				// A repair is expected when an ALTER (or the 0002 rebuild) had run.
				// (0001 is all IF NOT EXISTS: re-running it is the repair.)
				if alters, has := map[int]int{2: 1, 3: 2, 4: 1, 5: 1}[m.version]; has && n >= alters {
					if len(st.Repaired()) == 0 {
						t.Errorf("a half-applied migration was repaired silently")
					}
				}
			})
		}
	}
}

// 0002 interrupted by an even older build that rebuilt without a transaction:
// the leftover new tables must not break the next attempt.
func TestRepairLeftoverRebuildTables(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.db")
	buildAt(t, path, 1)
	seed(t, path, 1)
	db := rawOpen(t, path)
	mustExec(t, db,
		"CREATE TABLE secrets_new (junk INTEGER)",
		"CREATE TABLE honeytokens_new (junk INTEGER)")
	_ = db.Close()
	st := verifyFinal(t, path, 1)
	defer st.Close()
	if r := strings.Join(st.Repaired(), "\n"); !strings.Contains(r, "secrets_new") || !strings.Contains(r, "honeytokens_new") {
		t.Errorf("repairs do not mention the dropped leftovers: %q", r)
	}
}

// A fully migrated database (here the Python-written fixture) whose
// bookkeeping rows are missing from some version on, as after a crash between
// a script and its INSERT followed by later migrations by a build that did
// not check: every combination re-records without touching data.
func TestRepairMissingBookkeepingRows(t *testing.T) {
	for from := 1; from <= 5; from++ {
		t.Run(fmt.Sprintf("rows%dto5deleted", from), func(t *testing.T) {
			path := copyFixture(t, "pyvault.db")
			db := rawOpen(t, path)
			mustExec(t, db, fmt.Sprintf("DELETE FROM schema_migrations WHERE version >= %d", from))
			_ = db.Close()
			before := withoutBookkeeping(dumpDB(t, path))
			st, err := Open(context.Background(), path)
			if err != nil {
				t.Fatalf("open: %v", err)
			}
			defer st.Close()
			if got := fmt.Sprint(appliedVersions(t, path)); got != "[1 2 3 4 5]" {
				t.Fatalf("schema_migrations = %s", got)
			}
			after := withoutBookkeeping(dumpDB(t, path))
			// Only the schema_migrations rows may differ.
			if before != after {
				t.Errorf("data or schema changed by the repair:\n--- before\n%s\n--- after\n%s", before, after)
			}
			schemaEqual(t, readSchema(t, st), loadManifest(t).FreshSchema)
			if len(st.Repaired()) == 0 {
				t.Errorf("no repair reported")
			}
		})
	}
}

func TestUnrepairableMigrationFailsClearlyAndLeavesFileUntouched(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.db")
	buildAt(t, path, 1)
	db := rawOpen(t, path)
	// Neither the pre- nor the post-0002 layout.
	mustExec(t, db, "DROP TABLE secrets", "CREATE TABLE secrets (id INTEGER PRIMARY KEY, mystery TEXT)")
	_ = db.Close()
	before := dumpDB(t, path)
	_, err := Open(context.Background(), path)
	if err == nil || !strings.Contains(err.Error(), "cannot repair") || !strings.Contains(err.Error(), "0002_namespace.sql") ||
		!strings.Contains(err.Error(), "mystery") {
		t.Fatalf("want a clear 'cannot repair' error naming the file and columns, got %v", err)
	}
	if after := dumpDB(t, path); after != before {
		t.Errorf("a refused migration changed the file:\n%s\n---\n%s", before, after)
	}

	// Post-0002 secrets but the rest of 0002 missing.
	path2 := filepath.Join(t.TempDir(), "vault.db")
	buildAt(t, path2, 2)
	db2 := rawOpen(t, path2)
	mustExec(t, db2, "DELETE FROM schema_migrations WHERE version = 2", "DROP TABLE honeytokens", "CREATE TABLE honeytokens (name TEXT PRIMARY KEY)")
	_ = db2.Close()
	if _, err := Open(context.Background(), path2); err == nil || !strings.Contains(err.Error(), "cannot repair") {
		t.Fatalf("want 'cannot repair', got %v", err)
	}
}

// A migration that fails for any other reason is rolled back and says so.
func TestFailedMigrationRollsBack(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.db")
	buildAt(t, path, 3)
	db := rawOpen(t, path)
	// 0004's ALTER needs secrets; make the second statement fail after the first.
	mustExec(t, db, "CREATE VIEW note_blocker AS SELECT 1")
	_ = db.Close()
	hook := func(v, d, ops int) error {
		if v == 4 && d == 1 {
			return errors.New("boom")
		}
		return nil
	}
	_, err := openWith(context.Background(), path, openOptions{migrateHook: hook})
	if err == nil || !strings.Contains(err.Error(), "0004_secret_metadata.sql") || !strings.Contains(err.Error(), "rolled back") {
		t.Fatalf("got %v", err)
	}
	db = rawOpen(t, path)
	rows, _ := db.Query("SELECT name FROM pragma_table_info('secrets')")
	for rows.Next() {
		var n string
		_ = rows.Scan(&n)
		if n == "note" {
			t.Errorf("first ALTER of 0004 survived the failure of the second")
		}
	}
	_ = rows.Close()
}

// PRAGMA foreign_keys is switched off outside the transaction for a migration
// and back on after: a table rebuild must not cascade-delete child rows, and a
// migration that leaves a violation is refused and rolled back.
func TestMigrationForeignKeyHandling(t *testing.T) {
	ctx := context.Background()
	newDB := func(t *testing.T) (*Store, *sql.Conn) {
		s := openT(t, filepath.Join(t.TempDir(), "vault.db"))
		mustExec(t, s.db,
			"CREATE TABLE parent (id INTEGER PRIMARY KEY)",
			"CREATE TABLE child (pid INTEGER REFERENCES parent(id) ON DELETE CASCADE)",
			"INSERT INTO parent (id) VALUES (1), (2)",
			"INSERT INTO child (pid) VALUES (1), (2)")
		conn, err := s.db.Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		return s, conn
	}
	count := func(t *testing.T, s *Store, table string) int {
		var n int
		if err := s.db.QueryRow("SELECT COUNT(*) FROM " + table).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	t.Run("rebuild keeps children", func(t *testing.T) {
		s, conn := newDB(t)
		err := s.applyOne(ctx, conn, migration{version: 99, name: "0099_rebuild.sql", sql: `
			CREATE TABLE parent_new (id INTEGER PRIMARY KEY, extra TEXT);
			INSERT INTO parent_new (id, extra) SELECT id, 'x' FROM parent;
			DROP TABLE parent;
			ALTER TABLE parent_new RENAME TO parent;`})
		if err != nil {
			t.Fatal(err)
		}
		if n := count(t, s, "child"); n != 2 {
			t.Errorf("child rows = %d after the parent rebuild, want 2 (foreign_keys was on inside the transaction)", n)
		}
	})
	t.Run("violation refused and rolled back", func(t *testing.T) {
		s, conn := newDB(t)
		mustExec(t, s.db, "DROP TABLE child", "CREATE TABLE child (pid INTEGER REFERENCES parent(id))", "INSERT INTO child (pid) VALUES (1), (2)")
		err := s.applyOne(ctx, conn, migration{version: 98, name: "0098_orphan.sql", sql: "DELETE FROM parent WHERE id = 2"})
		if err == nil || !strings.Contains(err.Error(), "foreign key") {
			t.Fatalf("got %v, want a foreign key violation", err)
		}
		if n := count(t, s, "parent"); n != 2 {
			t.Errorf("parent rows = %d, the refused migration was not rolled back", n)
		}
		if n := count(t, s, "schema_migrations WHERE version = 98"); n != 0 {
			t.Errorf("refused migration recorded")
		}
	})
	t.Run("foreign_keys back on after", func(t *testing.T) {
		s, conn := newDB(t)
		if err := s.applyOne(ctx, conn, migration{version: 97, name: "0097_noop.sql", sql: "SELECT 1"}); err != nil {
			t.Fatal(err)
		}
		var fk int
		if err := conn.QueryRowContext(ctx, "PRAGMA foreign_keys").Scan(&fk); err != nil || fk != 1 {
			t.Fatalf("foreign_keys = %d (%v), want 1", fk, err)
		}
	})
}

func TestOpenIsNoopOnCurrentDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.db")
	s := openT(t, path)
	_ = s.Close()
	called := false
	s2, err := openWith(context.Background(), path, openOptions{migrateHook: func(int, int, int) error { called = true; return nil }})
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	if called || len(s2.Repaired()) != 0 {
		t.Errorf("a current database ran a migration (hook=%v, repaired=%v)", called, s2.Repaired())
	}
	if _, err := os.Stat(path + ".migrate.lock"); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
}
