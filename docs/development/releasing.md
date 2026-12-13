# Releasing rgt-vault (Go)

How a release is cut, with the exact commands, for the first Go release: **v0.4.0-rc1**, then
**v0.4.0**. The same steps cut every later release; replace the version.

The release is made by [`release.yml`](../../.github/workflows/release.yml) and
[`go/.goreleaser.yaml`](../../go/.goreleaser.yaml); people only tag, read the draft, push the Go tag
and publish.

## How it works

```text
you push   v0.4.0                         (one tag, on a green master commit)
              |
              v
 release.yml   gate     tag is vX.Y.Z or vX.Y.Z-rcN and on master; go/<tag> absent or on the same commit;
               (needs   the LATEST run of every workflow on the commit is green and ci, review-gate,
               nothing) quickstart and codeql ran; installation.md pins this version; go.mod tidy;
                        go vet; go test -race -count=1; govulncheck. Any red step: stop, nothing is built.
               release  GoReleaser builds six targets (linux, darwin, windows x amd64, arm64), writes
                        checksums.txt (SHA-256) and an SPDX SBOM per archive, creates a DRAFT pre-release.
                        The checksums are printed in the run summary.
               install-check (dist)   runs the install page's commands against the files just built.
              |
 you           read the draft and the run summary; edit the notes
 you           git push origin go/v0.4.0     <- the Go module version becomes public and permanent here
 you           publish the draft (still a pre-release)
              |
              v
 install-check.yml  (runs when the release is published)
               runs the install page's commands against the PUBLISHED release and the real Go module
               proxy, on Linux x86-64 and arm64, macOS arm64 and Windows x86-64.
```

### Two tags, in this order

The Go module is `github.com/WilliamHudspeth/rgt-vault/go`. It lives in the `go/` subdirectory, and
Go takes a subdirectory module's versions from tags that carry the directory as a prefix:
`go install github.com/WilliamHudspeth/rgt-vault/go/cmd/rgt-vault@v0.4.0` needs the tag `go/v0.4.0`.
The GitHub release and GoReleaser use `v0.4.0`. With only `v0.4.0`, `go install` fails with
`module ... found, but does not contain package ...`.

**A `go/` tag is public and permanent the moment it exists on GitHub.** GitHub's "pre-release" flag
means nothing to Go. Once `go/v0.4.0-rc1` exists, `go install ...@latest` and `go list -m -u` resolve to
it, any user or the module proxy can fetch it, and the proxy keeps a version it has served forever,
even if you delete the tag (only a `retract` directive in a later version marks it withdrawn). So the
`go/` tag is pushed **last**: after the gate passed and after you read the draft, immediately before you
publish. The workflow is started by the `vX.Y.Z` tag alone.

- `release.yml` triggers on `v<digits>...` tags only; `go/v0.4.0` does not match the pattern, so
  pushing the second tag later starts nothing, and there is exactly one run and one release per version.
- The gate accepts `go/<tag>` absent (the normal case) or on the same commit as the tag (you pushed
  both early: allowed, but then the version was public before the gate ran; do not do this).
- `go install` is tested before the `go/` tag exists: `scripts/install-check.sh --dist` builds a local
  clone of the commit with both tags, so the module path and the tag convention are exercised without
  publishing anything. The real proxy is tested after you publish.

### Pre-release

`go/.goreleaser.yaml` sets `prerelease: true` for every release while the project is a *security
preview*. GitHub never offers a pre-release as "latest", so `releases/latest` stays 404 on purpose
and the install page names the tag. (That is the GitHub side only: for `go install`, see above.) When
the preview ends, change it to `auto` in the same pull request that drops the "security preview"
wording (see the comment in the file).

### Release candidates

Candidates are `vX.Y.Z-rc1` to `-rc9`. The gate refuses `-rc10` and leading zeros: semver compares
`rc10` below `rc9`. If rc9 is not enough, release something else. The changelog of a candidate starts at the
newest earlier tag; the changelog of a final release starts at the newest earlier *final* tag, so
v0.4.0 lists everything since the last final release, not only what changed after rc1. (The first
Go release has no earlier Go release: the generated changelog then starts at the old `v0.3.0` tag and
is long. The notes' *Highlights* are the summary.)

## One-time settings (repository owner)

Not code, not done by the workflow, and **not verified by this change** (the API refused to show the
repository's settings). Check them before the first release:

- **Tag ruleset.** On `refs/tags/v*` and `refs/tags/go/v*`: restrict creation to maintainers, block
  deletion, block force-push ("update"). This is the real protection of the release: the gate in
  `release.yml` only protects commits that contain it. A tag pushed on an *older* commit runs that
  commit's own `release.yml`, which has no gate (or an older one), and anyone with write access can push
  a tag unless a ruleset says otherwise. A tag the Go proxy has seen can never be changed, so a mistake
  must be impossible to "fix" by moving a tag.
- **Immutable releases.** Settings > General > Releases > enable release immutability: once a release is
  published, its tag and files can no longer be changed or deleted. (Drafts stay editable, which is what
  the workflow and you need.)
- **Actions can write releases.** `release.yml` asks for `contents: write` on the release job only. If the
  organisation forbids it, the draft step fails with HTTP 403: allow "Read and write permissions"
  for this repository.
- **No secrets are needed for this release.** Signing keys, a Homebrew tap token and a winget token are
  RGT-163's, and are not wired in yet.
- Branch protection on `master` stays on: the gate refuses a tag that is not on `master`.

## Cut v0.4.0-rc1

All commands run from a clone with the `origin` remote (`WilliamHudspeth/rgt-vault`).

### 1. Before tagging

```bash
git fetch origin --tags
git switch master && git pull --ff-only
git status                                  # clean
gh run list --branch master --limit 8       # every workflow on the last master commit has finished and is green
```

The workflow checks this itself (the latest run of every workflow on the tagged commit must be
completed and green; ci, review-gate, quickstart and codeql must exist), so tagging a commit whose CI is
still running just makes the gate fail. Wait, then re-run (see step 3).

Check, in the repository:

- [`docs/getting-started/installation.md`](../getting-started/installation.md) pins `0.4.0` (the
  `VERSION=` line, the `go install ...@v0.4.0` line and the PowerShell `$Version`). The gate and
  `install-check.sh` fail when they disagree with each other or with the tag.
- [`CHANGELOG.md`](../../CHANGELOG.md): add a `## [0.4.0-rc1] — <date>` heading (final: `## [0.4.0] — <date>`)
  above the unreleased entries that ship in it. Do it in a pull request; the tag comes after the merge.
- Nothing in `master` mentions v0.3.0 as installable.

Dry run on your machine (about three minutes; needs Go, [GoReleaser v2.20.6](https://goreleaser.com/install/)
and [syft](https://github.com/anchore/syft)):

```bash
cd go
GORELEASER_CURRENT_TAG=v0.4.0 goreleaser release --snapshot --clean   # nothing is uploaded
cd ..
scripts/install-check.sh --dist go/dist     # runs the install page's commands against that build
scripts/test-release-gate.sh                # the gate's own cases, in a scratch repository
```

All should end well (`install-check: OK`, `0 failed`). CI runs the same on every pull request that
touches the install page, GoReleaser config, the gate or the `rgt-vault` command
([`install-check.yml`](../../.github/workflows/install-check.yml)), and builds the archives twice to
check they are byte-identical (the SBOMs are not: they carry a timestamp and a UUID).

### 2. Tag the release: the `v` tag only

Annotated tag on the commit (`master` HEAD unless you say otherwise), pushed alone:

```bash
SHA=$(git rev-parse origin/master)
git tag -a v0.4.0-rc1 -m "rgt-vault v0.4.0-rc1 (security preview)" "$SHA"
git push origin v0.4.0-rc1
```

Do **not** push `go/v0.4.0-rc1` yet. (Tags are not signed: there is no signing key yet, RGT-163.)

### 3. Watch the workflow

```bash
gh run watch "$(gh run list --workflow release.yml --limit 1 --json databaseId --jq '.[0].databaseId')"
```

- Green (`gate`, `release`, `install-check (dist)`): a **draft** release `v0.4.0-rc1` exists, and the run
  summary lists the SHA-256 of every file.
- `gate` red: nothing was built, no `go/` tag exists, nothing is public. Read the error. If it only says CI
  is not finished or a check failed and was re-run to green, wait and re-run: Actions > Release > Run
  workflow > "Use workflow from" the **tag** `v0.4.0-rc1`. If the commit itself must change, fix it on `master`
  through a pull request and cut the **next** candidate (`v0.4.0-rc2`); never move or reuse a pushed tag.
  Delete the dead tag first: `git push origin :refs/tags/v0.4.0-rc1` (safe because no Go tag was pushed).
- `release` or `install-check (dist)` red: do **not** publish the draft. Fix and re-run as above; GoReleaser replaces an
  existing draft of the same tag.

### 4. Read the draft, push the Go tag, publish

Open the draft (Releases > v0.4.0-rc1). Check:

- Six archives (`rgt-vault-go_{Linux,Darwin}_{x86_64,arm64}.tar.gz`, `rgt-vault-go_Windows_{x86_64,arm64}.zip`),
  six `*.sbom.json`, one `checksums.txt` with twelve lines that equal the run summary's.
- The title is `v0.4.0-rc1`, **Set as a pre-release** is ticked, **Set as the latest release** is unticked.
- The notes begin with the generated *Security preview*, *There is no v0.3.0 release* and *Python end-of-life*
  paragraphs and end with the generated *Verify your download* section. Add the *Highlights* and
  *Known limitations* from the template below between the header and the changelog, and paste `checksums.txt`.

Only now, push the Go module tag (the same commit) and publish:

```bash
git tag -a go/v0.4.0-rc1 -m "rgt-vault v0.4.0-rc1 (security preview): Go module version" v0.4.0-rc1^{commit}
git push origin go/v0.4.0-rc1
gh release edit v0.4.0-rc1 --draft=false --prerelease     # or: Publish release in the web UI (keep "pre-release" ticked)
```

From the moment `go/v0.4.0-rc1` is pushed the Go version is public and permanent. Publishing straight after
keeps the window short; do not push the tag and then wait.

### 5. The install check

Publishing starts [`install-check.yml`](../../.github/workflows/install-check.yml) against the real release
and the real module proxy:

```bash
gh run list --workflow install-check.yml --limit 3
gh run watch <id>
```

Red: yank the release (see [Rollback](#rollback-and-yanking-a-release)) and cut rc2. Green: the install
page works on four platforms, from the published files.

Then by hand, on a machine that is not yours (a fresh VM, or a friend's): run the install page's
Linux/macOS or Windows block with `VERSION=0.4.0-rc1`, and
`go install github.com/WilliamHudspeth/rgt-vault/go/cmd/rgt-vault@v0.4.0-rc1`, then the
[quickstart](../getting-started/quickstart.md). Anything that surprises you is a bug for rc2.

### 6. Soak, then v0.4.0

Give the candidate at least a few days of use. Then repeat steps 1 to 5 with `v0.4.0` and `go/v0.4.0`,
from `master` (the rc commit or later). `release.yml` runs the whole gate again. If the final needs a fix, it
is another rc, not a re-tag. Once `go/v0.4.0` exists, `@latest` resolves to it.

### 7. After v0.4.0

In one pull request:

- Remove the "Until the v0.4.0 release is published ... build from source" note from
  `docs/getting-started/installation.md`, and change the README documentation row ("release downloads once v0.4.0 is
  published") to say the release is available.
- Close RGT-532; update RGT-163 (scope below).
- Announce (README and release link only; the notes already say what it is and is not).

For the next release (say v0.4.1): update the version in the three places in `installation.md`
(`VERSION=`, `@v...`, `$Version`), the CHANGELOG, then repeat this runbook. `scripts/install-check.sh` fails
if the three disagree.

## Release notes template

`go/.goreleaser.yaml` generates the header and footer; you add the middle. The generated text, in full,
is the contract: do not shorten it. This is what the published notes must contain, in this order.

````markdown
**Security preview.** rgt-vault is not yet recommended for production secret storage. What is and is not
guaranteed: https://github.com/WilliamHudspeth/rgt-vault#what-is-and-is-not-guaranteed

**There is no v0.3.0 release.** The only earlier Go release was an unpublished draft from 2026-06-24 built from
an in-memory stub server that lost every secret on restart. It was deleted and never shipped; the `v0.3.0` git
tag is left in the history and is not a supported release. The first published Go release is v0.4.0.

**The Python implementation is end-of-life** (2026-11-26): it is frozen and gets no further releases or fixes.
See the migration guide: docs/guides/migration-python-to-go.md.        <- generated up to here

## Highlights                                                             <- you write this
- (3 to 6 bullets: what a user can now do, in plain words. Link the quickstart.)

## Known limitations                                                      <- you write this; keep these lines
- Unsigned: the archives and checksums.txt carry no signature, no SBOM attestation, and the macOS binaries are not
  notarized. Verify the SHA-256 against checksums.txt. (RGT-163)
- No Homebrew formula, winget package, apt repository or container image. (RGT-163)
- macOS is the least tested platform: the Keychain provider has never been verified on a real Mac (RGT-507).
  Linux server (systemd) and Windows desktop/service are verified only on the hosts listed in the README table.
- Windows arm64 and macOS Intel builds are produced but never executed in CI.
- (anything specific to this release: breaking changes, migrations, flags removed)

## Checksums (SHA-256)                                                    <- you paste go/dist/checksums.txt from the run summary
```text
<contents of checksums.txt>
```

## Changelog                                                              <- generated by GoReleaser (git log since the previous tag)

## Verify your download                                                   <- generated
````

Python users: the notes link the [migration guide](../guides/migration-python-to-go.md). The Python line
has no release; PyPI is not touched by this workflow.

### What RGT-163 covers now

After RGT-532 the release plumbing, the checksums, the SBOMs and the install check exist. **RGT-163** covers only
what is still missing: signing the release (cosign or minisign over `checksums.txt`, and the keys), SBOM
attestation / build provenance, macOS notarization and Windows code signing, the Homebrew tap, winget, and
apt/deb packages. Its old "v0.3.0 release plumbing" scope, and draft PR #15, are superseded.

## Rollback and yanking a release

First question: **has `go/vX.Y.Z` been pushed?** If not, the Go side is untouched.

**A. The draft is wrong; the `go/` tag was not pushed.** Nothing is public.

```bash
gh release delete v0.4.0-rc1 --yes                  # deletes the draft (if gh cannot find a draft by tag, delete it in the web UI)
git push origin :refs/tags/v0.4.0-rc1               # the dead tag; never reuse its name for another commit: cut -rc2
git tag -d v0.4.0-rc1
```

**B. Published (or `go/` pushed) and broken or unsafe.**

1. *Stop downloads now.* Turn the release back into a draft; its assets then return 404:

   ```bash
   gh release edit v0.4.0 --draft=true      # or in the web UI: Edit > Save as draft
   ```

   (Or, to keep it visible with a warning instead, edit the notes: put `> **Do not use: <reason>.** Use v0.4.1.` at the top.)
   If immutable releases are on, a published release cannot be edited or deleted: use a new release with a
   warning (steps 3 and 4) and ask GitHub support if the files must go.
2. *Do not delete or move any tag, and do not re-upload files under the same name.* The Go module proxy and
   checksum database keep `go/v0.4.0` forever; a different file under the same version would make
   `go install` fail the checksum check for everyone who already has it. Deleting the tag changes nothing for the proxy.
3. *Retract the Go version.* In the fix, add to `go/go.mod`:

   ```go
   retract v0.4.0 // <reason: one line, e.g. "stored secrets unreadable after restart">
   ```

   Release the fix as **v0.4.1** (same runbook). `go install ...@latest` and `go list -m -u` then skip the
   retracted version and print the reason. A retraction is only seen from a later version, so the fix has to be
   released; until then `@latest` still returns the bad version. `go/` tags are permanent: there is no
   "unpublish" for Go.
4. *Say so.* Publish v0.4.1's notes first line as "Replaces v0.4.0, which was withdrawn because ...", and if the defect can leak or
   lose secrets, open a GitHub security advisory and tell users what to rotate.
5. *Check the proxy view*: `go list -m -versions github.com/WilliamHudspeth/rgt-vault/go` (with `GOPROXY=https://proxy.golang.org`).
   Removing a version from the proxy is possible only through the Go team (security or legal reasons); do not plan on it.

**C. The release is fine but the install page is wrong.** Fix `installation.md` on `master`; no new release is
needed (`install-check.yml` verifies the fix by running a snapshot build). Re-run the published-release check:
Actions > install-check > Run workflow > tag.

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| Gate: `... is not on master` | The tag is on a branch. Merge first, tag `master`; never release from a branch. |
| Gate: `go/vX and vX point at different commits` | A `go/` tag exists on another commit. Do not move it if it was ever pushed: cut the next version. |
| Gate: `... : still in_progress` / `no run on this commit` | CI on that commit has not finished or never ran. Wait, then re-run the workflow on the tag (step 3). |
| Gate: a workflow `failure` that you re-ran to green | The gate looks at the latest run of each workflow, so after the re-run is green, re-run Release. |
| Gate: `installation.md pins 0.4.0 but 0.4.1 is being released` | Update the three version places in the install page, merge, tag again with a new number. |
| `go install` says `found, but does not contain package` | The `go/vX` tag is missing or on a commit without `go/cmd/rgt-vault`. |
| `go install` says `unknown revision` right after publishing | The module proxy is a minute behind; `install-check.yml` retries five times. Try `GOPROXY=direct`. |
| `go install` says `requires go >= 1.26.12` | Older Go: `GOTOOLCHAIN=auto` (the default from Go 1.21) downloads the right one; Go older than 1.21 must be upgraded. |
| The draft is missing the SBOMs | `syft` was not installed in the job (the `Install syft` step). Do not publish; re-run. |
| `rgt-vault version` prints `dirty` | The build tree was modified. Never publish; find what modified it (a step that writes to the checkout). |
