# Key rotation and crash recovery (Go line)

This page says what is on disk while a key rotation runs, what each kind of
interruption leaves behind, what the next open does about it, and what a
*stale handle* (a vault opened before another process rotated) may and may not
do. The code is in `go/internal/vault/rotate.go` and `vault.go`.

## The files

| File | Holds |
|---|---|
| `vault.db` | `metadata.key_epoch`: the epoch of the current key wrap |
| `keychain.json` | the DEK wrapped under the master secret, with its `key_epoch` |
| `keychain.json.new` | the next `keychain.json`, staged by a rotation |
| master secret (provider) | file provider: `<key>`, `<key>.prev` (the key before an unconfirmed rotation), `<key>.lock`. Keyring provider: the entry, its `:prev` entry, a per-vault lock |

`keychain.json` is only valid when its epoch equals `key_epoch` in the
database. A mismatch is what `keychain: Rollback attack detected!` reports at
open: someone put an older `keychain.json` back (or the database ahead of it).

## A rotation, step by step

`RotateDEK` and `RotateMaster` both run inside one `BEGIN IMMEDIATE`
transaction (the database write lock); `RotateMaster` additionally holds the
provider's key lock from before the transaction until it ends.

1. Begin the transaction and compare the database epoch with the epoch this
   handle was opened at. If they differ the handle is **stale** and the call
   stops here, changing nothing (below).
2. `RotateMaster` only: check that `keychain.json` still unwraps under the
   current master, then have the provider switch to a new master (the old one
   is kept as `<key>.prev` / `:prev`).
3. Write the next keychain to `keychain.json.new`, **exclusively**: a `.new`
   this call did not create is never replaced.
4. `RotateDEK` only: re-encrypt every row under the new DEK.
5. Commit (epoch + 1, `synchronous=FULL`).
6. Rename `keychain.json.new` over `keychain.json`.

## Where a kill -9 leaves you, and what the next open does

| Killed | On disk | Next open |
|---|---|---|
| before step 5, `RotateDEK` | old `keychain.json`, old epoch, maybe a `.new` with an unused DEK | opens as before; the leftover `.new` is replaced by the next rotation |
| step 2 to 5, `RotateMaster` (new master in the provider, `.new` written) | `keychain.json` no longer unwraps under the provider's master; `.new` does, at epoch + 1 | completes the rotation from `.new` (commits the epoch, renames) |
| after step 5 (either) | database at epoch + 1, `keychain.json` at epoch, `.new` at epoch + 1 | renames `.new` into place |
| `RotateMaster`, after the provider switched but before `.new` was written | `keychain.json` under the previous master only | **refuses**, says that the previous master opens it, and changes nothing. File provider: `mv <key>.prev <key>`; keyring: `rgt-vault --db <vault.db> provider keyring restore-previous`. No secret is lost: the DEK never changed |

`.new` is trusted only if it unwraps under the provider's current master for
this vault and (for a rotation that did not commit) decrypts the stored rows.

## Stale handles

A long-lived handle (`serve` taking `POST /v1/rotate`) can be older than a
rotation another process committed. Rotating on it used to delete the other
process's pending `keychain.json.new`, the only copy of the committed
rotation, and the vault then failed to open with `Rollback attack detected!`
(RGT-562). Now:

- the epoch is compared **inside** the rotation transaction, before anything
  is written; a mismatch returns `ErrStaleHandle` (also `ErrInconsistent`, so
  HTTP 503): *this handle is stale: another process rotated keys ...
  re-open the vault*. If `keychain.json.new` exists the error is
  `ErrRotationPending`: *another rotation is pending ... re-open the vault to
  complete it*. Nothing is changed in either case;
- a rotation removes a `keychain.json.new` only if it created it. A `.new`
  that is found when a rotation starts is replaced only if `keychain.json` is
  proven to still hold the committed state (it unwraps under the current master
  at the current epoch, so the `.new` cannot be the only copy of anything);
  otherwise the rotation refuses with `ErrRotationPending`;
- the real rollback message is kept for the real case: `keychain.json` older
  than the database with no `.new` that completes it.

A stale handle that refuses is not closed: re-open the vault (restart `serve`)
to pick up the new epoch. A vault must still be opened by one process at a
time while a **DEK** rotation runs: another process holding the old DEK would
keep writing rows under it.

## Orphan temp files

The file provider writes the new key and the `<key>.prev` owner record through
a temp file (`.<key>.tmp-<hex>`, `.<key>.prev.vault-id.tmp-<hex>`); a process
killed in between leaves it behind, and the first is a complete copy of a
master key. Every open removes such files under `<key>.lock`, only when the
lock is free (a live rotation owns its temp files), and only regular files
owned by the current user and last modified before the lock was acquired.

## Tested how

`go/internal/vault/rotate_torture_unix_test.go` runs real processes that
rotate, open and rotate on stale handles, kills them with SIGKILL at random
moments and at the exact points above (through test seams), freezes some with
SIGSTOP, and checks after every round that the vault re-opens (using the
documented restore step only for the last row of the table), that no secret
was lost, and that both rotations still work. `RGT_TORTURE_ROUNDS` scales it.
It covers the file provider and the keyring provider over a fake backend.
