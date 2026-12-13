package store

// Atomic schema migrations (RGT-563).
//
// Each migration file and its schema_migrations row are applied in ONE
// SQLite transaction (BEGIN IMMEDIATE) while the cross-process migration lock
// (<db>.migrate.lock) is held, so a process killed at any point (kill -9, power
// loss) leaves the database exactly as it was before that migration: SQLite
// rolls the uncommitted transaction back on the next open. Python ran the
// scripts outside a transaction (sqlite3.executescript commits first), so a
// crash between two statements of a script, or between the script and its
// bookkeeping INSERT, left a half-migrated database that failed the NEXT open
// ("duplicate column name", "no such column: is_current").
//
// What cannot run inside a transaction, and how it is handled:
//
//   - PRAGMA foreign_keys is a no-op inside a transaction. It is switched
//     OFF on the migration connection before BEGIN and back ON afterwards
//     (the procedure at https://www.sqlite.org/lang_altertable.html#otheralter
//     for rebuilding a table); PRAGMA foreign_key_check runs before COMMIT
//     and refuses a migration that would leave a violation. The current
//     schema declares no foreign keys; this protects future migrations.
//   - PRAGMA journal_mode, VACUUM and ATTACH/DETACH also cannot (or must not)
//     run in a transaction. Migration files may not contain them, nor
//     triggers (the statement splitter does not parse BEGIN...END bodies);
//     the runner refuses such a file rather than run it half-transactionally.
//     Connection PRAGMAs live in connParams.
//   - 0002_namespace.sql carries its own BEGIN TRANSACTION / COMMIT (Python
//     era). The runner strips that outer wrapper and runs the body inside its
//     own transaction. The files stay byte-identical to python/.
//
// Repairing a database left half-migrated by an earlier build (statements
// were executed one at a time, outside a transaction):
//
//   - 0001 uses CREATE TABLE IF NOT EXISTS only: re-running completes it.
//   - ALTER TABLE ... ADD COLUMN is skipped when the column already exists
//     (0003, 0004, 0005: a crash between the ALTER and the bookkeeping row,
//     or between the two ALTERs of 0004).
//   - 0002 is checked as a whole: secrets already in the post-0002 layout
//     (secret_id, no is_current) means it ran and only its bookkeeping row
//     is missing; the pre-0002 layout means it is still pending (leftover
//     secrets_new / honeytokens_new tables are dropped first); anything else
//     cannot be repaired and fails with a message, leaving the file untouched.
//
// Not covered: a database whose columns exist with a different definition
// than the migration declares (the guard looks at the name only), and a
// Python process migrating the same file at the same moment (Python takes no
// migrate.lock).

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/audit"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/secfile"
)

// migrateHook is the statement-level crash seam used by tests. It is called
// at every operation boundary of a migration: done operations have been
// executed inside the still-open transaction, of ops in total (the
// migration's statements, then the schema_migrations INSERT). done runs from
// 0 (nothing executed) to ops (everything executed, nothing committed). A
// non-nil error aborts the migration without committing, like a crash.
type migrateHook func(version, done, ops int) error

// Repaired lists what opening this store completed or skipped because an
// earlier build left a migration half applied (empty for a healthy database).
func (s *Store) Repaired() []string { return append([]string(nil), s.repaired...) }

// applyMigrations ports StorageBackend._apply_migrations, made atomic.
func (s *Store) applyMigrations(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	conn, err := connectRetryBusy(ctx, s.db)
	if err != nil {
		return fmt.Errorf("store: connect: %w", err)
	}
	defer func() { _ = conn.Close() }()

	if _, err := conn.ExecContext(ctx, createSchemaMigrations); err != nil {
		return fmt.Errorf("store: create schema_migrations: %w", err)
	}
	ms, err := migrations()
	if err != nil {
		return fmt.Errorf("store: load migrations: %w", err)
	}
	applied, err := appliedMigrations(ctx, conn)
	if err != nil {
		return err
	}
	if err := checkNotNewer(ms, applied); err != nil {
		return err
	}
	if !anyPending(ms, applied) {
		return nil
	}
	// RGT-549: two processes opening the same NEW (or not yet migrated)
	// database at once both saw "nothing applied" and ran the same scripts.
	// Serialise the migrating section across processes and look again once it
	// is ours: whoever lost the race finds it done. (The flock is released by
	// the kernel when a holder is killed.)
	unlock, err := secfile.Lock(s.path + ".migrate.lock")
	if err != nil {
		return fmt.Errorf("store: lock migrations: %w", err)
	}
	defer unlock()
	if applied, err = appliedMigrations(ctx, conn); err != nil {
		return err
	}
	if err := checkNotNewer(ms, applied); err != nil {
		return err
	}
	for _, m := range ms {
		if applied[m.version] {
			continue
		}
		if err := s.applyOne(ctx, conn, m); err != nil {
			return err
		}
	}
	return nil
}

// applyOne applies one migration and its bookkeeping row in one transaction.
func (s *Store) applyOne(ctx context.Context, conn *sql.Conn, m migration) (err error) {
	migErr := func(err error) error {
		return fmt.Errorf("store: migration %s: %w (rolled back: the database is as it was before this migration)", m.name, err)
	}
	stmts, err := splitMigration(m.sql)
	if err != nil {
		return migErr(err)
	}

	// PRAGMA foreign_keys is a no-op inside a transaction: switch it off first.
	//
	// The pragma is per connection and the connection goes back to the pool,
	// so it must be ON again, verified, before that happens. That is only safe
	// once the transaction is over: PRAGMA foreign_keys inside a transaction is
	// a silent no-op, and database/sql rolls a transaction back from its own
	// goroutine when the context is cancelled, so our PRAGMA ON can run BEFORE
	// that rollback has finished and be ignored, leaving the connection with
	// foreign keys off (seen in CI, RGT-563). Hence: restore only when WE saw
	// the transaction end (Commit or Rollback returned nil); in every other
	// case (cancelled, ErrTxDone, failed commit, an interrupted PRAGMA OFF) the
	// state of the connection is unknown and it is discarded instead.
	txSettled := false
	defer func() {
		if txSettled && restoreForeignKeys(conn) == nil {
			return
		}
		// Never hand a connection with foreign keys off back to the pool.
		_ = conn.Raw(func(any) error { return driver.ErrBadConn })
	}()
	if _, err := conn.ExecContext(ctx, "PRAGMA foreign_keys=OFF"); err != nil {
		return migErr(fmt.Errorf("foreign_keys off: %w", err))
	}

	tx, err := conn.BeginTx(ctx, nil) // BEGIN IMMEDIATE (DSN _txlock=immediate)
	if err != nil {
		return migErr(fmt.Errorf("begin: %w", err))
	}
	committed := false
	defer func() {
		if !committed {
			// nil: the driver rolled back synchronously. ErrTxDone: database/sql
			// already ended it from its context goroutine, possibly still
			// mid-rollback: not settled.
			txSettled = tx.Rollback() == nil
		}
	}()

	// Another process (Python takes no migrate.lock) may have finished it.
	var n int
	if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM schema_migrations WHERE version = ?", m.version).Scan(&n); err != nil {
		return migErr(err)
	}
	if n > 0 {
		return nil
	}

	var notes []string
	if pf := preflights[m.version]; pf != nil {
		done, pnotes, err := pf(ctx, tx)
		if err != nil {
			return migErr(err)
		}
		notes = append(notes, pnotes...)
		if done {
			stmts = nil
		}
	}

	ops := len(stmts) + 1 // statements, then the bookkeeping INSERT
	hook := func(done int) error {
		if s.migrateHook == nil {
			return nil
		}
		return s.migrateHook(m.version, done, ops)
	}
	for i, st := range stmts {
		if err := hook(i); err != nil {
			return migErr(err)
		}
		skip, note := false, ""
		if m.version <= maxRepairVersion {
			if skip, note, err = alreadyEffected(ctx, tx, st); err != nil {
				return migErr(err)
			}
		}
		if skip {
			notes = append(notes, note)
			continue
		}
		if _, err := tx.ExecContext(ctx, st); err != nil {
			return migErr(err)
		}
	}
	if err := hook(len(stmts)); err != nil {
		return migErr(err)
	}
	if _, err := tx.ExecContext(ctx,
		"INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)",
		m.version, audit.PyISOTime(s.now())); err != nil {
		return migErr(fmt.Errorf("record migration: %w", err))
	}
	if err := hook(ops); err != nil {
		return migErr(err)
	}
	if err := foreignKeyCheck(ctx, tx); err != nil {
		return migErr(err)
	}
	if err := tx.Commit(); err != nil {
		return migErr(fmt.Errorf("commit: %w", err))
	}
	committed = true
	txSettled = true
	for _, n := range notes {
		s.repaired = append(s.repaired, m.name+": "+n)
	}
	return nil
}

// pragmaConn is what restoreForeignKeys needs (a *sql.Conn; a *sql.Tx in tests).
type pragmaConn interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// restoreForeignKeys puts PRAGMA foreign_keys back ON on conn with a context
// that cannot be cancelled, and checks that it reads 1.
func restoreForeignKeys(conn pragmaConn) error {
	ctx := context.Background()
	if _, err := conn.ExecContext(ctx, "PRAGMA foreign_keys=ON"); err != nil {
		return err
	}
	var fk int
	if err := conn.QueryRowContext(ctx, "PRAGMA foreign_keys").Scan(&fk); err != nil {
		return err
	}
	if fk != 1 {
		return fmt.Errorf("foreign_keys reads %d after PRAGMA foreign_keys=ON", fk)
	}
	return nil
}

func foreignKeyCheck(ctx context.Context, tx *sql.Tx) error {
	rows, err := tx.QueryContext(ctx, "PRAGMA foreign_key_check")
	if err != nil {
		return fmt.Errorf("foreign_key_check: %w", err)
	}
	defer func() { _ = rows.Close() }()
	if rows.Next() {
		return errors.New("foreign key violation after the migration (foreign_key_check)")
	}
	return rows.Err()
}

func appliedMigrations(ctx context.Context, conn *sql.Conn) (map[int]bool, error) {
	applied := map[int]bool{}
	rows, err := conn.QueryContext(ctx, "SELECT version FROM schema_migrations")
	if err != nil {
		return nil, fmt.Errorf("store: read schema_migrations: %w", err)
	}
	for rows.Next() {
		var v int
		if err := rows.Scan(&v); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("store: read schema_migrations: %w", err)
		}
		applied[v] = true
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("store: read schema_migrations: %w", err)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: read schema_migrations: %w", err)
	}
	return applied, nil
}

// checkNotNewer refuses a database written by a newer build: running this
// build's older view of the schema against it could corrupt it. Nothing has
// been written when this fails.
func checkNotNewer(ms []migration, applied map[int]bool) error {
	known, newest := 0, 0
	for _, m := range ms {
		if m.version > known {
			known = m.version
		}
	}
	for v := range applied {
		if v > newest {
			newest = v
		}
	}
	if newest > known {
		return fmt.Errorf("store: database schema version %d is newer than this build (knows up to %d); upgrade rgt-vault, do not open it with this build", newest, known)
	}
	return nil
}

func anyPending(ms []migration, applied map[int]bool) bool {
	for _, m := range ms {
		if !applied[m.version] {
			return true
		}
	}
	return false
}

// --- repair of half-migrated databases -----------------------------------

// maxRepairVersion is the newest migration an earlier (non-atomic) build could
// have left half applied. Only these skip an ALTER whose column exists; for a
// later migration a duplicate column is a real error, never silently skipped.
const maxRepairVersion = 5

const ident = `(?:"([^"]+)"|` + "`([^`]+)`" + `|\[([^\]]+)\]|(\w+))`

var addColumnRE = regexp.MustCompile(
	`(?is)^ALTER\s+TABLE\s+(?:` + ident + `\s*\.\s*)?` + ident + `\s+ADD\s+(?:COLUMN\s+)?` + ident)

func firstNonEmpty(ss ...string) string {
	for _, s := range ss {
		if s != "" {
			return s
		}
	}
	return ""
}

// alreadyEffected reports whether st is an ALTER TABLE ... ADD COLUMN whose
// column already exists (an earlier build ran it but not the rest).
func alreadyEffected(ctx context.Context, tx *sql.Tx, st string) (bool, string, error) {
	m := addColumnRE.FindStringSubmatch(st)
	if m == nil {
		return false, "", nil
	}
	schema := firstNonEmpty(m[1], m[2], m[3], m[4])
	table := firstNonEmpty(m[5], m[6], m[7], m[8])
	col := firstNonEmpty(m[9], m[10], m[11], m[12])
	var cols map[string]bool
	var err error
	if schema != "" {
		cols, err = tableColumnsIn(ctx, tx, schema, table)
		table = schema + "." + table
	} else {
		cols, err = tableColumns(ctx, tx, table)
	}
	if err != nil {
		return false, "", err
	}
	if cols[strings.ToLower(col)] {
		return true, fmt.Sprintf("column %s.%s already exists (left by an earlier build): skipped its ALTER", table, col), nil
	}
	return false, "", nil
}

// tableColumns returns the lower-cased column names of table (empty when the
// table does not exist).
func tableColumns(ctx context.Context, tx *sql.Tx, table string) (map[string]bool, error) {
	return tableColumnsIn(ctx, tx, "", table)
}

// tableColumnsIn is tableColumns for a table in an explicit schema ("main",
// an attached database); schema "" is the default lookup.
func tableColumnsIn(ctx context.Context, tx *sql.Tx, schema, table string) (map[string]bool, error) {
	var rows *sql.Rows
	var err error
	if schema == "" {
		rows, err = tx.QueryContext(ctx, "SELECT name FROM pragma_table_info(?)", table)
	} else {
		rows, err = tx.QueryContext(ctx, "SELECT name FROM pragma_table_info(?, ?)", table, schema)
	}
	if err != nil {
		return nil, fmt.Errorf("table_info(%s): %w", table, err)
	}
	defer func() { _ = rows.Close() }()
	cols := map[string]bool{}
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		cols[strings.ToLower(n)] = true
	}
	return cols, rows.Err()
}

func columnList(cols map[string]bool) string {
	names := make([]string, 0, len(cols))
	for c := range cols {
		names = append(names, c)
	}
	sort.Strings(names)
	return "[" + strings.Join(names, " ") + "]"
}

// preflight inspects the schema before a migration runs. done reports that
// the migration's effect is already in the database (only its bookkeeping row
// is missing); an error means the state cannot be repaired.
type preflight func(ctx context.Context, tx *sql.Tx) (done bool, notes []string, err error)

var preflights = map[int]preflight{2: preflight0002}

func preflight0002(ctx context.Context, tx *sql.Tx) (bool, []string, error) {
	cols, err := tableColumns(ctx, tx, "secrets")
	if err != nil {
		return false, nil, err
	}
	switch {
	case cols["secret_id"] && !cols["is_current"]:
		// The rebuild committed (it is one transaction) but its bookkeeping
		// row did not. Check the rest of the migration is there too.
		ht, err := tableColumns(ctx, tx, "honeytokens")
		if err != nil {
			return false, nil, err
		}
		al, err := tableColumns(ctx, tx, "audit_logs")
		if err != nil {
			return false, nil, err
		}
		if !ht["namespace"] || !al["policy_hash"] {
			return false, nil, fmt.Errorf("cannot repair: secrets has the namespace layout but honeytokens %s / audit_logs %s do not; restore vault.db from a backup", columnList(ht), columnList(al))
		}
		return true, []string{"namespace layout already present (left by an earlier build): recorded without re-running"}, nil
	case cols["is_current"] && !cols["secret_id"]:
		// Pending. An interrupted rebuild may have left its new tables behind.
		// They are dropped only when they hold nothing the live table lacks.
		var notes []string
		for _, l := range []struct{ table, live, key, count, missing, drop string }{
			{"secrets_new", "secrets", "id",
				"SELECT COUNT(*) FROM secrets_new",
				"SELECT COUNT(*) FROM secrets_new WHERE id IS NULL OR id NOT IN (SELECT id FROM secrets)",
				"DROP TABLE secrets_new"},
			{"honeytokens_new", "honeytokens", "name",
				"SELECT COUNT(*) FROM honeytokens_new",
				"SELECT COUNT(*) FROM honeytokens_new WHERE name IS NULL OR name NOT IN (SELECT name FROM honeytokens)",
				"DROP TABLE honeytokens_new"},
		} {
			exists, err := tableExists(ctx, tx, l.table)
			if err != nil {
				return false, nil, err
			}
			if !exists {
				continue
			}
			orphans, err := rowsMissingFrom(ctx, tx, l.table, l.key, l.count, l.missing)
			if err != nil {
				return false, nil, err
			}
			if orphans > 0 {
				return false, nil, fmt.Errorf("cannot repair: leftover table %s holds %d row(s) that %s does not; not dropping them, restore vault.db from a backup or copy the rows out by hand", l.table, orphans, l.live)
			}
			if _, err := tx.ExecContext(ctx, l.drop); err != nil {
				return false, nil, err
			}
			notes = append(notes, "dropped leftover table "+l.table+" (no row the live table lacks) from an interrupted rebuild")
		}
		return false, notes, nil
	case len(cols) == 0:
		if exists, err := tableExists(ctx, tx, "secrets_new"); err != nil {
			return false, nil, err
		} else if exists {
			var n int
			if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM secrets_new").Scan(&n); err != nil {
				return false, nil, err
			}
			return false, nil, fmt.Errorf("cannot repair: table secrets is missing but secrets_new exists with %d row(s): a table rebuild was interrupted after the old table was dropped; the data is in secrets_new; restore vault.db from a backup", n)
		}
		return false, nil, errors.New("cannot repair: table secrets is missing; restore vault.db from a backup")
	default:
		return false, nil, fmt.Errorf("cannot repair: table secrets has columns %s, which is neither the pre-0002 layout (is_current) nor the post-0002 layout (secret_id); restore vault.db from a backup", columnList(cols))
	}
}

func tableExists(ctx context.Context, tx *sql.Tx, name string) (bool, error) {
	var n int
	err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?", name).Scan(&n)
	return n > 0, err
}

// rowsMissingFrom counts rows of leftover whose key is not in the live table
// (missingQ), after countQ for the total. A leftover without the key column
// counts every row as missing: nothing is dropped on a guess.
func rowsMissingFrom(ctx context.Context, tx *sql.Tx, leftover, key, countQ, missingQ string) (int, error) {
	var total int
	if err := tx.QueryRowContext(ctx, countQ).Scan(&total); err != nil {
		return 0, err
	}
	if total == 0 {
		return 0, nil
	}
	cols, err := tableColumns(ctx, tx, leftover)
	if err != nil {
		return 0, err
	}
	if !cols[key] {
		return total, nil
	}
	var n int
	if err := tx.QueryRowContext(ctx, missingQ).Scan(&n); err != nil {
		return 0, err
	}
	return n, nil
}

// --- statement splitting -------------------------------------------------

// splitMigration splits a migration file into statements, removes the
// BEGIN ... COMMIT wrapper some files carry (the runner supplies the
// transaction) and refuses statements that cannot run inside one.
func splitMigration(src string) ([]string, error) {
	stmts, err := splitStatements(src)
	if err != nil {
		return nil, err
	}
	if len(stmts) >= 2 && firstWord(stmts[0]) == "BEGIN" {
		if w := firstWord(stmts[len(stmts)-1]); w != "COMMIT" && w != "END" {
			return nil, fmt.Errorf("BEGIN without a closing COMMIT")
		}
		stmts = stmts[1 : len(stmts)-1]
	}
	for _, st := range stmts {
		switch w := firstWord(st); w {
		case "BEGIN", "COMMIT", "END", "ROLLBACK", "SAVEPOINT", "RELEASE":
			return nil, fmt.Errorf("transaction control (%s) inside a migration: the runner owns the transaction", w)
		case "PRAGMA", "VACUUM", "ATTACH", "DETACH":
			return nil, fmt.Errorf("%s cannot run inside the migration transaction: set it in the connection setup", w)
		case "CREATE":
			if f := strings.Fields(strings.ToUpper(st)); len(f) > 1 && (f[1] == "TRIGGER" || (len(f) > 2 && (f[1] == "TEMP" || f[1] == "TEMPORARY") && f[2] == "TRIGGER")) {
				return nil, errors.New("CREATE TRIGGER is not supported in migration files (the splitter does not parse trigger bodies)")
			}
		}
	}
	return stmts, nil
}

func firstWord(st string) string {
	f := strings.FieldsFunc(st, func(r rune) bool { return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z') })
	if len(f) == 0 {
		return ""
	}
	return strings.ToUpper(f[0])
}

// splitStatements splits SQL at top-level semicolons, honouring '...',
// "...", `...` and [...] quoting and -- and /* */ comments. Comments before a
// statement are dropped (SQLite stores a CREATE statement from its keyword);
// comments inside one are kept. The semicolon is not part of the statement.
func splitStatements(src string) ([]string, error) {
	var (
		out []string
		cur strings.Builder
	)
	flush := func() {
		if st := strings.TrimSpace(cur.String()); st != "" {
			out = append(out, st)
		}
		cur.Reset()
	}
	empty := func() bool { return strings.TrimSpace(cur.String()) == "" }
	for i := 0; i < len(src); {
		c := src[i]
		switch {
		case c == '-' && i+1 < len(src) && src[i+1] == '-':
			j := strings.IndexByte(src[i:], '\n')
			end := len(src)
			if j >= 0 {
				end = i + j
			}
			if !empty() {
				cur.WriteString(src[i:end])
			}
			i = end
		case c == '/' && i+1 < len(src) && src[i+1] == '*':
			j := strings.Index(src[i+2:], "*/")
			if j < 0 {
				return nil, errors.New("unterminated /* comment")
			}
			end := i + 2 + j + 2
			if !empty() {
				cur.WriteString(src[i:end])
			}
			i = end
		case c == '\'' || c == '"' || c == '`' || c == '[':
			closer := c
			if c == '[' {
				closer = ']'
			}
			j := i + 1
			for {
				if j >= len(src) {
					return nil, fmt.Errorf("unterminated %c quote", c)
				}
				if src[j] == closer {
					if closer != ']' && j+1 < len(src) && src[j+1] == closer { // doubled quote
						j += 2
						continue
					}
					break
				}
				j++
			}
			cur.WriteString(src[i : j+1])
			i = j + 1
		case c == ';':
			flush()
			i++
		default:
			cur.WriteByte(c)
			i++
		}
	}
	flush()
	return out, nil
}
