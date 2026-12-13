# Schema migrations and recovery

`vault.db` is migrated when it is opened. This page says what is guaranteed and
what to do with a database that an earlier build left half-migrated (RGT-563).

## What is guaranteed

- **One migration, one transaction.** Each migration file and its
  `schema_migrations` row run in a single SQLite transaction (`BEGIN IMMEDIATE`)
  while the per-database migration lock (`vault.db.migrate.lock`) is held. A
  process that is killed (`kill -9`, power loss) at any point leaves the
  database exactly as it was before that migration, because SQLite rolls the
  uncommitted transaction back on the next open. Migrations that were already
  committed stay applied; the next open continues with the first one that was
  not.
- **Opening a current database changes nothing and takes no lock.**
- **Foreign keys.** `PRAGMA foreign_keys` cannot change inside a transaction, so
  it is switched off on the migration connection before the transaction and
  back on afterwards, and `PRAGMA foreign_key_check` must come back clean
  before the commit (the SQLite procedure for rebuilding a table). The current
  schema has no foreign keys; this protects later migrations.
- Migration files may not contain `PRAGMA`, `VACUUM`, `ATTACH` or triggers: the
  runner refuses such a file instead of running it half-transactionally.
  Connection settings live in the connection setup, not in migrations.

## Databases left half-migrated by an earlier build

Builds before this change ran the statements of a migration one at a time
outside a transaction. A kill between two statements, or between the last
statement and the `schema_migrations` row, left a database that failed the
**next** open with one of:

```
store: migration 0002_namespace.sql: SQL logic error: no such column: is_current
store: migration 0003_metadata.sql: SQL logic error: duplicate column name: dek_version
store: migration 0004_secret_metadata.sql: SQL logic error: duplicate column name: note
```

Nothing is needed from you: the current build repairs these on open.

| Migration | Left behind by the old build | What the open does |
|---|---|---|
| 0001 | some tables created | re-runs (`CREATE TABLE IF NOT EXISTS`) |
| 0002 | rebuilt tables present, row missing | sees the new `secrets` layout (`secret_id`, no `is_current`), checks `honeytokens.namespace` and `audit_logs.policy_hash`, records it without re-running |
| 0002 | leftover `secrets_new` / `honeytokens_new` | drops them, then runs normally |
| 0003, 0004, 0005 | a column added, row missing (or only the first `ALTER` of 0004 done) | skips every `ALTER TABLE ... ADD COLUMN` whose column already exists, runs the rest, records the row |

The open lists what it completed or skipped (`Store.Repaired`). The audit log
and secrets are not touched.

### When it cannot be repaired

The open stops, leaves `vault.db` unchanged and says why, for example:

```
store: migration 0002_namespace.sql: cannot repair: table secrets has columns [id mystery],
which is neither the pre-0002 layout (is_current) nor the post-0002 layout (secret_id);
restore vault.db from a backup (rolled back: the database is as it was before this migration)
```

This means the file was changed by something other than rgt-vault. Restore
`vault.db` (and its `-wal` file if you copy a live database; prefer
`sqlite3 vault.db ".backup copy.db"`) from a backup. Do not delete rows from
`schema_migrations` by hand: with the current build that is never needed.

### Limits

- The repair looks at column and table names, not at their definitions.
- A Python process migrating the same file at the same moment is not covered
  (the Python line does not take the migration lock; it is end-of-life).
