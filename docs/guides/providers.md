# Master-key providers

rgt-vault encrypts every secret with a data key (DEK). The DEK is wrapped under a key derived (Argon2id, then
HKDF) from a 32-byte **master secret**, and a **provider** holds that master secret. Choose it with
`--provider` / `RGT_VAULT_PROVIDER`:

| Provider | Where the master secret is | Use it for |
|---|---|---|
| `keyring` (default) | the OS keyring: Secret Service (Linux), login Keychain (macOS), Credential Manager (Windows); one entry per vault for vaults created by v0.4.0+ | a desktop session; existing (Python-created) vaults stay Python-compatible |
| `file` | a 32-byte key file, or a systemd credential | servers, containers, headless hosts, systemd units |
| `platform` | Windows DPAPI, the macOS Keychain or the Linux TPM 2.0 | hardened installs with that hardware |

The provider only delivers 32 bytes. Changing provider does not change `keychain.json`, the KDF or the wrap.

## The `keyring` provider: one entry per vault

Up to v0.3, every vault kept its master secret in the same keyring entry, service `rgt_vault`, account
`master_key` (the Python line's entry). All vaults of one OS user therefore shared one secret, and
`rotate --target master` on one vault replaced it and locked every other vault out (`unable to unwrap DEK`).
From v0.4.0 (RGT-535):

| Vault | Keyring entry | Master rotation writes | Python line can open it |
|---|---|---|---|
| **new** (created by Go v0.4.0+) | its own: account `master_key:<vault-id>` | its own entry only | no |
| **existing** (created by Python, or by Go before v0.4.0) | the shared `master_key` | the shared entry, as before | yes |
| existing, after `rgt-vault provider keyring migrate` | its own (a copy of the shared secret) | its own entry only | until its next master rotation |

* **New vaults never touch the shared entry.** `init` says so in one line when a shared entry already exists.
* **Existing vaults keep today's behaviour**, so a vault created by the Python line still opens in Go and
  Python can still open it after Go rotated its master key (`TestKeyringInPlaceMigration`). Every open of such
  a vault prints a WARNING on standard error: the vault shares its entry with every other such vault of the OS
  user, and rotating one master key locks the others out.
* **Rotation guard.** Go records the vaults it has opened on the shared entry in
  `~/.config/rgt-vault/keyring-entries.json` (vault id → keychain.json path, 0600, written atomically). A
  master rotation of a shared-entry vault is **refused** while that file lists another vault on the same
  entry whose keychain.json still exists and which has no own entry. The record is advisory: it never blocks
  an open (a write failure is a warning), it only knows vaults Go has opened on this host (not ones only the
  Python line used), and a vault whose keychain.json is gone is dropped. An unreadable record (bad JSON,
  unsafe permissions) refuses the rotation until you fix or delete it.
* **`rgt-vault --db PATH provider keyring migrate`** gives a shared-entry vault its own entry. It copies
  the shared secret unchanged to `master_key:<vault-id>`, checks that the vault opens with it (if not, it
  removes the copy again) and never changes or removes the shared entry, which other vaults may need. A
  crash at any point leaves a vault that opens. Stop every process that uses the vault first: a process
  that still has it open on the shared entry refuses to rotate it afterwards.
* **Crash safety of a master rotation.** Before the entry in use is replaced, its current secret is copied to
  `master_key:<vault-id>:prev`, and that copy is removed only once the vault has opened with the new secret.
  The re-wrapped keychain is written to `keychain.json.new` before the entry is replaced, so an interrupted
  rotation is completed by the next open. If it ever reports that the previous secret still opens the vault, run
  `rgt-vault --db PATH provider keyring restore-previous`: it checks that the current secret does not open the
  vault and the previous one does, then writes the previous secret back. A second rotation is refused while
  an unconfirmed `:prev` entry exists.
* **One lock per vault.** Everything that writes or removes a vault's keyring entries takes the vault's keyring
  lock (an OS file lock, freed if the process dies). It is two files, always taken in this order and released
  together: first `keyring.lock` next to `keychain.json` (the lock earlier builds used, so an older build still
  excludes this one), then
  `~/.config/rgt-vault/keyring-locks/rgt_vault-master_key-<vault-id>.lock`, which a `cp -r` copy of the vault
  directory (same vault id, same keyring entries) shares with the original. The second file is skipped, with one
  warning, when the registry is disabled or `~/.config/rgt-vault` fails the secret-file checks (for example mode
  0775); a copy then no longer shares the lock, so an ordinary open keeps a leftover `:prev` (with a warning) instead of removing it, because a rotation of a copy might be running. Lock files are never removed; a stale one is harmless.
  * a master rotation takes it before it changes anything (it waits at most 5 s and then fails with "being changed
    by another rgt-vault process") and holds it until the rotation has finished;
  * an ordinary open removes a leftover `:prev` only while it holds the lock (it waits at most 0.5 s; otherwise it
    keeps `:prev` and prints a warning);
  * `migrate` and `restore-previous` hold it for their whole run; `restore-previous` checks its conditions again
    while it holds the lock.

  So an open, a migrate or a restore that runs while another process rotates the same vault can never remove or
  overwrite the only secret that opens it. Keep the vault directory writable (the vault needs that anyway).
  An open that lands in the middle of another process's rotation says so ("another rgt-vault process is changing
  this vault's master secret right now: wait") instead of telling you to run `restore-previous`; that advice comes
  back only when no process holds the lock.
* **Own-entry marker.** A vault with its own entry records that in `keyring.own-entry` next to `keychain.json`. If
  its own keyring entry is deleted, it refuses to open and names that entry. It never quietly falls back to the shared
  entry. A marker that names another vault (a copied directory) or is empty is replaced by the next successful open
  of a vault that has its own entry, with a warning for the first case (the write needs no more than the vault
  directory itself does).
* **`restore-previous` output.** When the current secret opens the vault it says "nothing to restore" and, only if a
  previous secret is still in the keyring (an ordinary open could not take the lock), that it is still kept.
* **Vault ids and copies.** Entry names use the lower-case vault id (Windows Credential Manager names are
  case-insensitive; vault ids are lower-case UUIDs). A vault directory copied with `cp -r` keeps its vault id, so
  the copy uses the **same** own entry as the original: rotating one locks the other out. Treat a copy as a
  backup, not as a second vault (a new vault gets a new id from `init`).
* **Windows.** The shared entry keeps Python keyring's WinVault layout (target `rgt_vault`). A per-vault entry
  is its own generic credential, target `rgt_vault:master_key:<vault-id>` (57 characters for a UUID; the
  Credential Manager allows 32767), so creating one never moves the shared credential. On Linux and macOS
  the per-vault entry is an item of the same service with the account `master_key:<vault-id>`.
* **Re-homing to a key file.** `rgt-vault provider seal file --from-keyring --vault-id <id> --out FILE`
  reads the entry that vault uses (its own one if it has one); without `--vault-id` it reads the shared entry.

Manual steps without the `migrate` command, for example on a host where only the Python tools are
installed: copy the value of `rgt_vault`/`master_key` into a new entry `rgt_vault`/`master_key:<vault-id>`
(Linux: `secret-tool lookup service rgt_vault username master_key | secret-tool store --label=rgt-vault
service rgt_vault username master_key:<vault-id>`; Windows: a generic credential with target
`rgt_vault:master_key:<vault-id>` and the same base64 text as a UTF-8 blob). Then open the vault once with
rgt-vault and check that `get` works. Do not delete the shared entry while any vault still uses it.

## The `file` provider

```bash
rgt-vault init --provider file
rgt-vault serve --provider file --policy policy.yaml
```

The key comes from exactly one source, chosen in this order:

1. **An explicit path:** `--master-key-file PATH` or `RGT_VAULT_MASTER_KEY_FILE`.
2. **A systemd credential:** `$CREDENTIALS_DIRECTORY/rgt-vault-master` (rename it with
   `RGT_VAULT_MASTER_CREDENTIAL`), delivered by `LoadCredential=` or `LoadCredentialEncrypted=`. This source is
   read-only.
3. **The per-vault default:** `~/.config/rgt-vault/keys/<vault-id>.key`. The vault id comes from vault.db,
   so two vaults never share a key file.

On disk the key is one line: urlsafe-base64 of 32 random bytes and a newline, the same text the keyring
entry holds. On read, rgt-vault also accepts the unpadded or standard-alphabet form, or exactly 32 raw bytes.
It refuses anything else and anything over 128 bytes.

**Creation.** `init` on a new vault creates the key file only if it is missing. It creates the directory
0700, then the file 0600 with `O_CREAT|O_EXCL|O_NOFOLLOW`, and fsyncs the file and the directory. On Windows
the file gets a protected owner + SYSTEM DACL at creation. An existing key file is never overwritten. If one
is already there, `init` uses it (a pre-provisioned key). If the key file of an existing vault is missing,
opening fails: rgt-vault never makes a new key for a vault that already has secrets.

**One key, one vault.** Once a key has opened a vault, rgt-vault records that vault's id in
`<key>.vault-id` (0600). A key file that belongs to another vault is refused (by `init`, by every open and by
rotation): two vaults sharing a key would mean that rotating one locks the other out. Give every vault its
own key file. The refusal names the vault the key belongs to. Only if that vault is really gone (its data
cannot be opened without this key) remove `<key>.vault-id` to release the key.

**Copies and backups share the key.** A copied vault directory or a restored backup keeps its vault id, so
it opens with the same key file. After a master rotation the old key is gone (`.prev` is removed once the new
key works). A backup taken before the rotation needs the OLD key: save a copy of the key file with every vault
backup (and keep the two apart, see the threat model).

**Rotation.** `rgt-vault rotate --target master` first keeps the current key as `<key>.prev` (0600, never
over an existing `.prev`), then writes the new key to a temp file in the same directory (same checks) and
renames it over the old one. `<key>.prev.vault-id` records which vault `<key>.prev` belongs to.

The rotation holds `<key>.lock` (an `flock`; `LockFileEx` on Windows; the file stays) from before its
database transaction until it returns. If another rgt-vault process holds the lock, the rotation waits at
most 5 seconds, then fails with "another rgt-vault process holds <key>.lock" and changes nothing.

`<key>.prev` is removed only under that lock, and only when three things hold: the key file still holds the
key that has just opened the vault, `<key>.prev.vault-id` names this vault, and no rotation holds the lock.
This removal never depends on `<key>.vault-id`. So another process that opened the vault with the old key (an
offline `export`, say), or another vault later bound to the same path, never removes a pending `.prev`.
Opening never waits for the lock. When there is no `.prev`, opening takes no lock and needs no write access
to the key directory, so keys on read-only secret mounts work.

The re-wrap under the new key is written to `keychain.json.new` before the key file is replaced, so a rotating
process that dies at any point leaves a vault that the next open completes or opens as before (see
[Key rotation and crash recovery](../concepts/key-rotation-recovery.md)). Only if a provider has no such
ordering, the next open says that the new key does not open the vault but `<key>.prev` does, and how to restore
it: keep the current key (`cp -p <key> <key>.current`), then `mv <key>.prev <key>`.
rgt-vault never switches keys on its own. A rotation is refused while an unconfirmed `.prev` exists. With a
systemd credential, rotation is refused before anything changes: re-seal a new key (below) and restart.

`provider seal file --force` over an existing key does three things:

- It refuses while `<key>.prev` exists: resolve the unfinished rotation first.
- It holds `<key>.lock` while it works.
- It keeps the replaced key as `<key>.replaced-<UTC timestamp>`, a name that rgt-vault never removes. That
  file may be the only key of the vault that used it: delete it yourself once that vault is gone or re-keyed.

`--force` also removes `<key>.vault-id`, so the new key can serve a new vault.

### Checks on every read

rgt-vault refuses a key file that other users could read or replace. It makes every check on the opened
handle, never with a separate stat before the open. Each refusal names the fix (`chmod 600 …`, `chown …`,
`chmod go-w DIR`).

Linux and macOS (in the style of OpenSSH StrictModes):

- Symlinks are followed one at a time, and the folder every link lives in (a link to the key, a link to a
  directory in the middle of the path, each hop of a chain) must pass the same directory checks as the key's
  own folder, because whoever can write there can re-point the link. One exception: a **root-owned sticky
  folder** (the root of a Kubernetes/Docker secret mount is one, mode 1777) is accepted for a link that root or
  you own, since nobody else can remove or rename it there. The key itself must still sit in a folder that
  passes the checks below (the timestamped `..2026_…` directory of a Kubernetes mount does).
- The key's own directory must be owned by you or root and must not be group- or world-writable.
- Every ancestor directory up to `/` follows the same rule. A root-owned sticky directory such as `/tmp` is
  accepted as an ancestor, never as the key's own directory.
- The file is opened `O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC`. It must be a regular file with exactly one
  link and no setuid/setgid bit, owned by you or root, with no group or other permission bits, and at most
  128 bytes.

Windows:

- The file is opened with `FILE_FLAG_OPEN_REPARSE_POINT`. Symlinks, junctions, directories and files with
  more than one hard link are refused.
- The owner must be you, SYSTEM or BUILTIN\Administrators. The DACL must exist and must not be NULL. Allow
  ACEs may name only those three. Everyone, Authenticated Users, BUILTIN\Users and any other SID are refused.
  To fix a file: `icacls FILE /inheritance:r /grant:r "%USERNAME%:F" /grant:r SYSTEM:F`.
- A DACL that cannot be read or parsed is refused. For diagnosis only, `RGT_VAULT_INSECURE_KEY_ACL=1` turns
  ACL refusals into a warning, printed on every start. Do not leave it set.
- **The directory checks on Windows are weaker than on Unix:** only the key's own directory is checked, and
  only for being a real directory (not a reparse point). The DACLs of directories are not checked; the
  protection of a key under your profile is the profile directory's ACL. Keep key files under your profile
  (the default) or in a directory whose ACL you control.

systemd credentials (Linux): systemd 255 delivers `$CREDENTIALS_DIRECTORY/<name>` as `root:root 0440` with a
POSIX ACL granting the service user read, in a `root:root 0550` directory on a read-only tmpfs. The mode
check above would refuse it (group bits show the ACL mask), so **for the credential source only** rgt-vault
accepts a file that is owned by root, has mode at most 0440, sits in a root-owned directory (and passes the
directory chain checks) on a read-only tmpfs or ramfs (checked with `fstatfs`), and passes every other file
check. Verified with systemd 255 (`systemd-run -p User=… -p LoadCredential=rgt-vault-master:…`).

#### Containers (Kubernetes/Docker secrets)

A mounted secret is usually root-owned, and Kubernetes sets its
mode (`defaultMode`) and group (`fsGroup`), so a key that a non-root process may read is group-readable, which
the "no group or other bits" rule refuses (`chmod 600` cannot be done on a read-only mount). Two layouts work:

1. Run the container as root and mount the secret with `defaultMode: 0400` (`secret.defaultMode: 256`) and
   **without `fsGroup`**. The key is then owned by the user that reads it, with no group or other bits. (A
   0440 key, which is what `fsGroup` makes of a mounted secret, is refused by the mode rule below, whoever the
   server runs as: only the owner may have access.)
2. Keep a non-root user and add an init container that copies the secret to a folder only the service user can
   write to. The folder must be owned by the service user with mode 0700 itself: a normal disk-backed
   `emptyDir` is root-owned 0777, so a 0700 subfolder inside it is refused (its ancestor is world-writable),
   and a non-root init container cannot `chown`/`chmod` it. So the init container runs as root
   (`securityContext.runAsUser: 0`) and does `chown <uid> /keys && chmod 700 /keys && install -o <uid> -m 0400
   /secret/key /keys/key`, with `/keys` the `emptyDir` mount. Alternative: `emptyDir: {medium: Memory}`
   (a root-owned 1777 tmpfs, accepted as a parent) with a 0700 subfolder made by the init container.
   Point `--master-key-file` / `--harness-key-file` at the copy.

Not accepted: a root-owned 0440 file with `fsGroup`, because rgt-vault cannot tell a group that holds only the
service from a group that holds other users; accepting it would make the mode check meaningless. (The systemd
credential exception above is allowed only because systemd's ACL, tmpfs and ownership can be checked.)
The same applies to `serve --harness-key-file` (a systemd `LoadCredential=` key is accepted like the master
credential). The public keys of `--harness-pubkey-file` are not secret: world-readable is fine there.

### Provisioning and migration

`rgt-vault provider seal file` writes a key file (0600, never over an existing file without `--force`):

```bash
rgt-vault provider seal file --generate     --out ~/keys/master.key   # a key for a NEW vault
rgt-vault provider seal file --from-keyring --out ~/keys/master.key   # move a keyring vault to a file
rgt-vault provider seal file --master-file raw32.bin --out ~/keys/master.key   # exactly 32 raw bytes
```

After `--from-keyring`, open the vault with `--provider file --master-key-file ~/keys/master.key`. The keyring
entry is left as it is: delete it yourself once the file works. `--out -` writes the key to standard
output, but only when that is not a terminal, for example to pipe it into `systemd-creds encrypt`.

## systemd

Under systemd there is no session D-Bus, so `keyring` cannot work. Use `file` with an **encrypted credential**
(`deploy/rgt-vault-go-file.service`) or `platform` (the TPM, `deploy/rgt-vault-go.service`). `sudo bash
deploy/setup-daemon.sh --binary PATH --policy FILE [--variant file|tpm]` does everything below and installs the
unit; `deploy/verify-linux-service.sh` runs it on a spare host, calls the service and removes it again.
The script keeps the plain key on tmpfs only, checks that the sealed credential decrypts to it before shredding it,
and rolls back if anything fails first. The manual fallback, step by step (the plain key goes to a 0700 directory
on tmpfs, never to the persistent state directory):

```bash
KD=$(sudo mktemp -d /run/rgt-vault-setup.XXXXXX); sudo chown rgtvault:rgtvault "$KD"; sudo chmod 700 "$KD"
sudo -u rgtvault rgt-vault provider seal file --generate --out "$KD/key.txt"
sudo -u rgtvault rgt-vault --provider file --master-key-file "$KD/key.txt" init \
     --db /var/lib/rgt-vault/vault.db --token-store /var/lib/rgt-vault/tokens.json \
     --operator-token-file /var/lib/rgt-vault/operator.token
sudo install -d -m 0700 /etc/credstore.encrypted
sudo systemd-creds encrypt --with-key=tpm2 --name=rgt-vault-master \
     "$KD/key.txt" /etc/credstore.encrypted/rgt-vault-master
# check the round trip, keep an offline backup of the key if you need one, then shred it:
sudo systemd-creds decrypt --name=rgt-vault-master /etc/credstore.encrypted/rgt-vault-master - | cmp - "$KD/key.txt" \
     && sudo shred -u "$KD/key.txt" "$KD/key.txt.vault-id" && sudo rmdir "$KD"
```

In the unit:

```ini
LoadCredentialEncrypted=rgt-vault-master:/etc/credstore.encrypted/rgt-vault-master
ExecStart=/opt/rgt-vault/bin/rgt-vault serve --provider file --db /var/lib/rgt-vault/vault.db ...
```

At start, systemd decrypts the credential into a non-swappable ramfs that only the service user can read.
rgt-vault reads `$CREDENTIALS_DIRECTORY/rgt-vault-master` there, with the checks above, and has no crypto of
its own for this. `--with-key=tpm2` seals the key to this machine's TPM. Add `--tpm2-pcrs=` to bind it to the
boot state too; re-seal after firmware updates. `--with-key=host` uses `/var/lib/systemd/credential.secret`
instead, which protects only against copying the credential file alone. To **rotate**, generate a new key,
re-run `systemd-creds encrypt` and restart: `rotate --target master` is refused for a credential.

If `$CREDENTIALS_DIRECTORY` is set (rgt-vault runs inside a unit with credentials) but holds no
`rgt-vault-master`, the provider refuses instead of falling back to a plaintext default key file. Pass
`--master-key-file` to use a key file explicitly. The credential's ownership and mode under systemd 255 are
described under the checks above.

## The `platform` provider on Linux: the TPM

`platform` on Linux unseals the master secret from `VAULT_TPM_PRIV` / `VAULT_TPM_PUB` (default
`/etc/vault/sealed/master_secret.{priv,pub}`) with `tpm2-tools`. `tpm2_unseal` can only deliver the secret as a
file, so for the length of the call the plaintext exists in a scratch directory (RGT-518):

* The directory is a fresh `rgt-tpm-<random>` (0700, files created `O_EXCL` 0600) under `$XDG_RUNTIME_DIR`,
  else `/dev/shm`. Both must be a **tmpfs** (checked with `statfs`), not writable by other users unless sticky,
  and ours: the plaintext is not written to a journaling, copy-on-write or flash-backed file system, where
  overwrite-then-unlink does not guarantee the blocks are gone. `rgt-vault provider seal tpm` puts the secret it
  seals there too. **This is not "never on disk":** a tmpfs can be swapped out under memory pressure (`ramfs`
  cannot, and is accepted too), and the process keeps its own copy of the secret in memory for as long as the
  vault is open. If that matters, disable swap or encrypt it, or set `MemorySwapMax=0` on the unit.
* The files are overwritten with zeros and the directory removed on every path out of the call, including an error
  and a panic. A `kill -9` cannot run that, so the owner also holds an `flock` on `<dir>/.lock` for as long as the
  directory exists. The next unseal or seal removes a scratch directory only when it can take that lock itself,
  which proves the owner is gone; this works across PID namespaces on a shared tmpfs (containers that share
  `/dev/shm` or a bind-mounted `$XDG_RUNTIME_DIR`), where a process-id check would call a live owner dead. A
  directory is only unlinked, never overwritten first, and only if it is owned by the same user. A directory with
  no lock file (left by a build without it, or by an owner that died before locking) is removed only when it is
  more than 24 hours old; a lock file created in the last 10 seconds is spared. An all-zero unsealed secret is
  refused with an error.
* **No tmpfs available** (no `$XDG_RUNTIME_DIR`, no `/dev/shm`, or neither is a tmpfs or private enough; any
  non-Linux system): the provider falls back to a directory next to the sealed blobs, as before, and prints one
  `WARNING: no tmpfs scratch directory (...)` line per process to stderr naming the reason. Set
  `VAULT_TPM_REQUIRE_TMPFS=1` to refuse instead: unseal and seal then fail with an error before any tool runs.
  The shipped `deploy/rgt-vault-go.service` sets it (`PrivateDevices=true` gives that unit its own `/dev/shm`
  tmpfs). The command-line default stays fail-open with the warning; flipping it to fail-closed on Linux is a
  candidate for the next minor release.
* **An unseal cannot see a half-installed blob pair.** `tpm2_load` reads the private and the public blob one after
  the other, and an install (`rotate`) renames them one after the other, so a load in between sees the new private
  blob with the old public one, which the TPM refuses (`tpm2_load failed`). The unseal therefore takes `<priv>.lock`,
  the lock every install holds, around `tpm2_load`, and finishes or rolls back an install a killed process left
  half done before loading. It waits up to 30 s for an install in progress, then fails with "another process is
  installing the sealed blobs". `<priv>.lock` is created next to the blobs on the first unseal and stays; if it
  cannot be created (a read-only blob directory, where nobody can install either) the load runs without it.
  Recovery restores a backup (a hard link of the blob, so it has the blob's mode: 0664 blobs are fine) only if it
  is a regular, non-empty file that is not world-writable (group-writable is fine) and is owned by the running account,
  by the blob directory's owner or by the owner of the install record (an owner that cannot be determined is not
  trusted), so root can recover a service account's install and the reverse. If backups exist and none
  qualifies, nothing is changed and the record is kept, with an error saying so (the blob in place is the new one).
  When root takes the lock it gives the lock file the owner and group of the private blob, so the service account
  can still use it. An account that cannot use the lock (read-only blob directory or mount, a lock file it may not
  open) loads without it with a warning, but refuses while an install is recorded (`<priv>.rgt-installing`), or when that record cannot be examined, and
  discards the load if a record appeared while it ran: the owner's locked unseal would roll that install back later.
  Lock order: the vault's database write lock first, `<priv>.lock` only inside the unseal's `tpm2_load` step and
  inside an install, never held across a call into the vault (a master rotation does not hold it for its whole
  length: that inverted the order against a DEK rotation, which reads the master inside its own transaction). An
  open that meets a rotation that installed the new blobs and has not committed yet is completed by Open's recovery.
  A lock file that is a symlink or not a regular file fails the unseal; one this user cannot write (another account
  created it) is locked read-only; with a read-only blob directory the load runs without the lock and a warning is
  printed once.
* The sealed blobs are encrypted and stay where they are. `rotate` still writes the new blobs into a
  `.rgt-rotate-*` directory next to the old ones (they must be on the same file system for the atomic rename) and
  uses the `<priv>.rgt-installing` / `<priv>.rgt-installed` roll-back/roll-forward protocol of RGT-562 unchanged.

## macOS: the Keychain (`platform`, and `keyring` on a Mac)

Both providers drive `/usr/bin/security` (absolute path, never `$PATH`): `find-generic-password -w` to read, and
`security -i` with the command on stdin to write (the secret never appears in a process's argv).

* **Writes never change an item's access list (RGT-507).** Earlier builds added `-T /usr/bin/security`. On a new item
  that was redundant (the creating tool is trusted already), but `add-generic-password -U -T ...` on an **existing**
  item rewrites its ACL, and macOS then asks for confirmation in a SecurityAgent dialog. With nobody to click it (a hosted CI
  runner, an ssh session, a launch daemon) the call never returns, and `securityd` stops answering every other
  keychain request, in any keychain, until the dialog is gone: the "timed out" of the old live tests, which then
  also took down the calls after it. The flag is gone; updating an existing item with `-U` was measured to return
  at once, in the login keychain and in a separate keychain file, on `macos-latest` (macOS 26, GitHub Actions run
  49169834709). Items an older build created keep their ACL and are updated the same way.
* A timeout says so: `security add-generic-password failed: timed out (macOS may be waiting for a Keychain dialog
  nobody can answer: run it from a logged-in desktop session, or use --provider file)`. The command timeout stays 60 s.
* **CI** (`macos keychain` in `review-gate.yml`, `macos-latest`) runs the live provider tests against a keychain
  file the tests create with `security create-keychain`, unlock and delete themselves, and name explicitly as the
  last argument of every `security` command. They never read or write the login keychain; they refuse a path that is
  not their own `rgt-test-*.keychain-db` inside the test directory or that is one of the machine's real keychains,
  they restore the keychain search list right after creating the file (`security create-keychain` adds it) and check that it and the default keychain are unchanged afterwards, and they fail within 15 s per call
  instead of hanging. To run them on your own Mac: `RGT_TEST_MACOS_KEYCHAIN=1 RGT_TEST_REAL_KEYRING=1 go test -run
  'TestLiveKeyring|TestLiveMacOSKeychain' ./internal/providers`; if a fresh keychain cannot be created or written, they
  skip with the reason (CI sets `RGT_TEST_MACOS_KEYCHAIN_REQUIRED=1` to make that a failure).
* Still not covered: Python-keyring-created items read by the Go provider (an item whose creator is another program
  can make macOS ask the user once), and a hand run of `provider seal macos` on a real Mac.

### TPM: recovering an interrupted install by hand

The install of rotated blobs (`rgt-vault rotate` on the TPM provider) is recorded in `<priv>.rgt-installing`
(`<priv>` is `master_secret.priv`; the examples below use `/var/lib/rgt-vault/sealed`) and the next unseal
completes or rolls it back by itself, under `<priv>.lock`. It refuses and keeps everything when it cannot be
sure (the refusal messages point here): the record or a backup is owned by an account that is neither this one,
root, the blob directory's owner nor the owner of the private blob (it may have been planted), a backup is world-
writable or not a regular file, the record names anything but the three blobs, or the lock cannot be used from
this account while a record exists. Roll the install back **by hand** like this, as the account that owns the
blobs (or root), with the vault stopped:

1. Read the record: `cat /var/lib/rgt-vault/sealed/master_secret.priv.rgt-installing`. Each line is `keep <path>` (the
   blob existed before the install) or `new <path>` (it did not). Only the three blobs `master_secret.priv`,
   `master_secret.pub` and `master_secret.pcrs` are meant to appear; if anything else does, or you did not start
   an install, the file is not yours: delete it and stop here.
2. For each `keep` line, put the backup back over the blob: `mv -f <blob>.rgt-old-<suffix> <blob>`. If `mv` says
   the two names are *the same file*, the install never replaced that blob (the backup is still a hard link of it):
   just `rm <blob>.rgt-old-<suffix>`. If there are several backups of one blob they are links to the same content;
   use the one owned by the account that sealed the blobs and delete the others. An **empty** `*.rgt-old-*` file is
   junk from an older build: never move it over a blob.
3. For each `new` line, delete the named blob (it did not exist before the install): `rm <blob>`.
4. Remove the record: `rm /var/lib/rgt-vault/sealed/master_secret.priv.rgt-installing`, and any
   `.rgt-rotate-*` directory next to the blobs.
5. Start the vault: its open completes a rotation that was staged in `keychain.json.new` if the install had
   finished, and otherwise uses the old master secret unchanged.

If `<priv>.lock` cannot be locked ("operation not permitted" on an immutable file), `chattr -i` it, or remove it
when no process is running: it is only a lock and is recreated.

## Platform support

What has actually been run, and where. "Verified" names the date and host of a real run, with the commit's own
scripts or tests; "CI only" means the automated tests pass on the GitHub runner of that OS but nobody has run the
product by hand there; "unverified" means neither. Dates are YYYY-MM-DD.

| Platform | `keyring` | `file` | `platform` |
|---|---|---|---|
| **Linux desktop** (Secret Service on a session bus) | CI only (the `compat` job runs a real gnome-keyring on ubuntu-24.04); no hand run on a desktop | CI only | not applicable (the TPM variant is for servers) |
| **Linux server** (systemd, no session bus) | does not work: no Secret Service (refused with a remedy) | **verified 2026-11-30**: nitoryu (Ubuntu 24.04, systemd 255), `LoadCredentialEncrypted=` sealed with the host key; and **juzu** (same OS), sealed to the TPM 2.0 (`--with-key=tpm2`). `deploy/verify-linux-service.sh`: start, `/healthz`, a `use` call, restart, `use` again, refusal without the credential, teardown | **TPM verified 2026-11-30**: juzu (TPM 2.0, tpm2-tools 5.6), `verify-linux-service.sh --variant tpm`. Hosts with a TPM but no `tpm2-tools` (nitoryu, hanjo, sori) cannot seal: use `file` |
| **Windows desktop** (interactive logon) | reported working by the 2026-11-27 assessment on the lab VM (Credential Manager, commit 5a049d2); CI only on windows-latest; not re-run for RGT-541 | CI only on windows-latest | DPAPI **verified 2026-11-30** on the lab VM (Windows 11 Pro 25H2): `provider seal dpapi`, `init`, `serve`, `use` |
| **Windows service** (scheduled task at boot, SYSTEM) | does not work: no logon session (error 1312, reported by the 2026-11-27 assessment) | CI only | **verified 2026-11-30** on the lab VM: task survived a VM reboot and answered a `use` call; see [windows-service.md](windows-service.md) |
| **macOS** | CI only (`macos keychain` job: the live tests on `macos-latest` against a throw-away keychain, RGT-507); no hand run on a Mac | CI only (macos-latest runs the `secfile` and file-provider tests) | **unverified** (`provider seal macos` has never run on a Mac; there is none in the lab) |

Secret-file permissions are checked per platform: on Unix a file other users could read is refused. On Windows
the files that `init`, `token mint`, `enroll-2fa`, `export --out` and `provider seal dpapi` create get a protected
ACL for the creating user and SYSTEM, nothing inherited. At start `serve` repairs a looser ACL on the token store
(and, only with `--legacy-shared-token`, the legacy token files), and `init` does the same for an existing
operator token; `vault.db`, its `-wal` and `-shm` files and the log file get the same protected ACL whenever they
are opened (RGT-550); nothing repairs the harness key or the TOTP secret later. The DPAPI provider reads
`sealed.bin` through `secfile` (RGT-551) and **refuses a blob whose ACL names any other account**, which can
refuse an existing install, including one made with the guide's earlier steps (a blob sealed from an elevated prompt
names its sealer, which the `SYSTEM` task refuses): repair it with `rgt-vault provider repair-acl --system-service FILE`
(see [windows-service.md](windows-service.md#what-serve-does-with-the-files);
`RGT_VAULT_INSECURE_KEY_ACL=1` accepts it for diagnosis). The `secfile` reader
(key files) refuses a file whose ACL names anyone other than the current user, SYSTEM or Administrators. The
Windows tests that assert this ran on windows-latest in CI and on the lab VM on 2026-11-30.

## When the keyring is unreachable

`rgt-vault init` checks the provider, without creating anything, before it creates vault.db. Concurrent
`init`s of the same vault are serialised with a lock file (`vault.db.init.lock`, which stays). With no Secret Service on the session D-Bus
(Linux), no logon session (Windows, error 1312) or a locked Keychain (macOS), it exits 1. It lists the
options above, `--provider file` first, and creates no files. If vault.db was created in that run and opening
then fails, `init` removes vault.db, -wal, -shm, keychain.json and a key file bootstrapped in that run (only
files it created, and never those of a vault that already existed).
`serve` and the offline commands print how to reach the keyring or move the key to a file.

## Threat model

| Provider | Protects against | Does not protect against |
|---|---|---|
| `file`, plain | other local non-root users; agents running as other users (the product's trust boundary); misconfigured permissions (refused) | root/Administrator; any process running as the vault's user; disk theft, backups and VM images that contain the key file; a vault directory and key directory backed up together |
| `file` via `LoadCredentialEncrypted=` (TPM2) | the above, **plus** disk/VM-image theft and backup leakage (the key is sealed to the machine's TPM, and to PCRs if configured); the plaintext exists only in an unswappable ramfs for the service user | root on the running host; a compromised service user; PCR changes after firmware updates (if PCRs are bound, re-seal) |
| `file` via `LoadCredentialEncrypted=` (host key only) | casual copying of the credential file | anyone who also copies `/var/lib/systemd/credential.secret` (same disk) |
| `keyring` | other users; encrypted at rest under the login password; locked while logged out | any process in the user's unlocked session; does not work headless or under systemd |
| `platform` TPM | disk theft; the key never exists in a file | root on the running host; PCR changes |
| `platform` DPAPI (machine scope) | disk theft (bound to the machine); other local users, because `provider seal dpapi` writes the blob with an owner + SYSTEM-only ACL | any process on the machine that can read the blob (an Administrator, SYSTEM, anything running as you); a blob copied to a looser folder by hand (use `--entropy-file` to add a second secret) |

**The `file` provider is weaker than TPM or DPAPI at rest** unless it is delivered as an encrypted systemd
credential. A plain key file is only as safe as the disk, the backups and the account that hold it: anyone
who has the key file and the vault can open the vault. Keep `~/.config/rgt-vault/keys` out of the backups of
`~/.secure-vault`, or back them up to different places.

Design and decisions: [docs/design/file-provider.md](../design/file-provider.md).
