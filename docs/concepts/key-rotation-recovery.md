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
   handle was opened at. If they differ the handle is **stale**: the call stops
   here, changing nothing, and the handle is stopped (below).
2. Check that `keychain.json` still unwraps under the current master at this
   epoch (both rotations do), and remove a leftover `keychain.json.new` that
   this proves is not the only copy of anything.
3. `RotateMaster`, for a provider that can split its switch (the file,
   keyring, DPAPI and TPM providers): generate the new master **without storing it**, write
   `keychain.json.new` wrapped under it (exclusively), and only then have the
   provider keep the old master as `<key>.prev` / `:prev` and switch. A kill
   after the switch therefore always leaves a `.new` that Open completes, and a
   kill before it leaves one that no master opens, which step 2 of the next
   rotation discards. `RotateDEK`: write `.new` (exclusively) with the new DEK
   and re-encrypt every row.
4. Commit (epoch + 1, `synchronous=FULL`).
5. Rename `keychain.json.new` over `keychain.json` (`installPending`): under
   the database write lock again, with the database epoch re-read and required
   to be the epoch being installed, and only a `.new` whose own `key_epoch` is
   that epoch. A rotation that was paused between steps 4 and 5, or an Open
   completing it, can therefore never rename the **uncommitted** `.new` of a
   newer rotation over `keychain.json` (every rotation stages its `.new` only
   inside its own write transaction, so none is in flight when the lock is held).

## Where a kill -9 leaves you, and what the next open does

| Killed | On disk | Next open |
|---|---|---|
| before step 4, `RotateDEK` | old `keychain.json`, old epoch, maybe a `.new` with an unused DEK | opens as before; the leftover `.new` is replaced by the next rotation |
| `RotateMaster`, `.new` written, provider not yet switched (or `.prev` written but the key not yet replaced) | old `keychain.json` and old master (a `.prev` equal to the key) | opens as before; Open confirms and removes the `.prev`; the next rotation discards the `.new` |
| `RotateMaster`, provider switched, epoch not committed | `keychain.json` no longer unwraps under the provider's master; `.new` does, at epoch + 1 | completes the rotation from `.new` (commits the epoch, renames) |
| after step 4 (either) | database at epoch + 1, `keychain.json` at epoch, `.new` at epoch + 1 | renames `.new` into place |
| TPM provider, killed between the renames of its three blobs (private, public, `.pcrs`) | a new private blob next to the old public blob (the TPM refuses the pair), a `<priv>.rgt-installing` record, `*.rgt-old-*` backups | the next unseal (`GetMasterSecret`) or install first **rolls the install back** under `<priv>.lock`: the backed-up blobs are put back and the record removed, so the old master opens the vault; the `.new` under the new master was never committed and the next rotation discards it. A kill after the last rename (`<priv>.rgt-installed` exists) rolls **forward**: only the backups are removed, and Open completes the rotation from `.new`. A backup is a hard link made straight to a fresh name (never an empty file created first), so a kill inside the backup step leaves none or a complete one; recovery also ignores any empty `*.rgt-old-*` file (an earlier build could leave one, and renaming it over the blob destroyed it) and, when a blob is gone and no usable backup exists, refuses and keeps the record, telling you to restore the sealed blobs from your backup. The record's lines are mapped onto the provider's own three blobs by file name (never the paths they spell), a record or backup owned by an unrelated account is not acted on, and when the recovery refuses it changes nothing: the manual steps are in [providers.md](../guides/providers.md#tpm-recovering-an-interrupted-install-by-hand). Otherwise nothing is left to do by hand |
| a rotator that cannot split its switch (not one of the providers above), after the switch and before `.new` is written | `keychain.json` under the previous master only | **refuses**, says that the previous master opens it (only if the provider keeps one: the file and keyring providers do) and changes nothing. File provider: keep the current key (`cp -p <key> <key>.current`), then `mv <key>.prev <key>`; keyring: `rgt-vault --db <vault.db> provider keyring restore-previous`. A provider that keeps no previous secret loses the vault here, which is why every provider in this repository is two-phase |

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
- a rotation removes a `keychain.json.new` only if it created it, or if it is a
  leftover that `keychain.json` proves is not the only copy of anything (step
  2); otherwise it refuses with `ErrRotationPending`;
- the real rollback message is kept for the real case: `keychain.json` older
  than the database with no `.new` that completes it;
- a stale handle is **stopped** (every later call returns `ErrInconsistent`),
  and `SetSecret` also checks the database's key epoch inside its write
  transaction: after a rotation elsewhere the handle's DEK may be retired, and
  a secret it stored would be unreadable and would abort every later
  `RotateDEK`. Re-open the vault (restart `serve`) to pick up the new keys.

A vault must still be opened by one process at a time while a **DEK** rotation
runs for the rows to be re-encrypted consistently; the epoch check turns the
silent corruption of a forgotten second process into a refusal.

A rotation that failed to commit (the epoch reads back unchanged) cleans up
nothing: an unchanged epoch does not prove that the `.new` on disk is still its
own (another rotation may have discarded it, staged its own and switched the
provider meanwhile), and the leftover is harmless.

A refused rotation, a refused write and a read that fails to decrypt while the
database's key epoch has moved all **mark the handle stale**; its next call
reloads the keys by the path Open takes (completing a pending rotation) and,
for a read or a write, retries once. A reload that cannot finish (another
process is rotating right now: `ErrRotationInProgress`, "retry") leaves the
handle stale, so the next call tries again. So with two `serve` processes on
one vault, `rotate --target dek` on one of them no longer takes the other down.

## Cleaning up after an aborted rotation

A rotation removes its own `keychain.json.new` only while it still holds the
database write lock (otherwise another rotation could have staged its own in
between and the late remove would delete it), and only if it never asked the
provider to switch. Once the provider was asked, the `.new` stays even if the
provider reports an error: it may then be the only wrap under the new master.
It is harmless (the next rotation discards it after proving `keychain.json`).
The rename after a commit retries for the write lock for up to 30 s before it
gives up and leaves the completion to the next Open.

## Orphan temp files

The file provider writes the new key and the `<key>.prev` owner record through
a temp file (`.<key>.tmp-<16 hex>`, `.<key>.prev.vault-id.tmp-<16 hex>`); a
process killed in between leaves it behind, and the first is a complete copy of
a master key. Every open removes such files under `<key>.lock`
(`cleanStaleFiles`, RGT-545/546), only when the lock is free (a live rotation
or `seal --force` owns its temp files), only regular files, and only names
that are exactly that shape (a sibling key's temp file is never touched).
`provider seal file --force` takes `<key>.lock` also when the key does not
exist yet and then creates the key exclusively.

## Tested how

`go/internal/vault/rotate_torture_unix_test.go` runs real processes that
rotate, open and rotate on stale handles, kills them with SIGKILL at random
moments and at the exact points above (through test seams), freezes some with
SIGSTOP, and checks after every round that the vault re-opens on its own, that
no secret was lost, and that both rotations still work. `RGT_TORTURE_ROUNDS`
scales it. `rotate_steps_unix_test.go` kills a process at each of 13 labelled
steps (provider `.prev` written, `.new` written, provider switched, committed,
renamed, inside the DEK rewrite, inside Open's recovery, after discarding a
leftover) and then lets a stale handle rotate: 13 steps x file/keyring x holder
master/DEK. Both cover the file provider and the keyring provider over a fake
backend.
