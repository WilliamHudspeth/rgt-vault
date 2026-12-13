# Releasing rgt-vault (Go)

How a release is cut, with the exact commands, for the first Go release: **v0.4.0-rc1**, then
**v0.4.0**. The same steps cut every later release; replace the version.

The release is made by [`release.yml`](../../.github/workflows/release.yml) and
[`go/.goreleaser.yaml`](../../go/.goreleaser.yaml); people only tag, read the draft and publish.

## How it works

```text
you push   v0.4.0  and  go/v0.4.0   (one git push, same commit, on master)
              |
              v
 release.yml   gate:    tag is vX.Y.Z or vX.Y.Z-rcN, on master, go/<tag> exists on the same commit,
               (runs    no failed check on the commit, go mod tidy clean, go vet, go test -race,
               on the    govulncheck. Any red step: stop, nothing is released.
               v0.4.0   release: GoReleaser builds six targets (linux, darwin, windows x amd64, arm64),
               tag)               writes checksums.txt and an SBOM per archive, creates a DRAFT
                                  pre-release, then runs the install page's commands against what it built.
              |
 you           read the draft, edit the notes, publish it (still a pre-release)
              |
              v
 install-check.yml  (runs when the release is published)
               runs the install page's commands against the PUBLISHED release and the real Go module
               proxy, on Linux x86-64 and arm64, macOS arm64 and Windows x86-64.
```

Why two tags. The Go module is `github.com/WilliamHudspeth/rgt-vault/go`: it lives in the `go/`
subdirectory, and Go resolves a subdirectory module's version from a tag that carries the directory
as a prefix. `go install github.com/WilliamHudspeth/rgt-vault/go/cmd/rgt-vault@v0.4.0` needs the tag
`go/v0.4.0`; the GitHub release and GoReleaser use `v0.4.0`. With only `v0.4.0` pushed, `go install`
fails with `module ... found, but does not contain package ...` (checked: `scripts/install-check.sh`
creates both tags in its test clone). Push both, to the same commit, in one command.

One release, not two. `release.yml` triggers on `v<digits>...` tags only; `go/v0.4.0` does not match
the pattern, so the pair gives exactly one run. The gate then fails the run if `go/<tag>` is missing or
sits on another commit, so a release whose `go install` is broken cannot be drafted.

Pre-release. `go/.goreleaser.yaml` sets `prerelease: true` for every release while the project is a
*security preview*. GitHub never offers a pre-release as "latest", so `releases/latest` stays 404 on
purpose and the install page names the tag. When the preview ends, change it to `auto` in the same
pull request that drops the "security preview" wording (see the comment in the file).

## One-time settings (repository owner)

Not code, not done by the workflow. Check them before the first release:

- **Tag protection.** A ruleset on `refs/tags/v*` and `refs/tags/go/v*`: block deletion and force
  push, restrict creation to maintainers. A tag the Go module proxy has seen can never be changed, so
  a mistake must be impossible to "fix" by moving a tag.
- **Actions can write releases.** `release.yml` asks for `contents: write` on the release job, which
  works under the default restricted token permissions. If the organisation forbids it, the draft step fails
  with HTTP 403: allow "Read and write permissions" for this repository.
- **No secrets are needed for this release.** Signing keys, a Homebrew tap token and a winget
  token are RGT-163's, and are not wired in yet.
- Branch protection on `master` stays on: tags must come from `master`.

## Cut v0.4.0-rc1

All commands run from a clone with the `origin` remote (`WilliamHudspeth/rgt-vault`).

### 1. Before tagging

```bash
git fetch origin --tags
git switch master && git pull --ff-only
git status                       # clean
gh run list --branch master --limit 8   # CI on the last master commit is green and finished
```

Check, in the repository:

- [`docs/getting-started/installation.md`](../getting-started/installation.md) pins `0.4.0` (the
  `VERSION=` line, the `go install ...@v0.4.0` line and the PowerShell `$Version`). `release.yml` and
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
```

Both should end with `install-check: OK`. (CI runs the same on every pull request that touches the
install page, GoReleaser config or `rgt-vault` command: [`install-check.yml`](../../.github/workflows/install-check.yml).)

### 2. Tag and push

Choose the commit (`master` HEAD unless you say otherwise). Annotated tags, the same commit, **one atomic push**:

```bash
SHA=$(git rev-parse origin/master)
git tag -a v0.4.0-rc1    -m "rgt-vault v0.4.0-rc1 (security preview)" "$SHA"
git tag -a go/v0.4.0-rc1 -m "rgt-vault v0.4.0-rc1 (security preview): Go module version" "$SHA"
git push --atomic origin v0.4.0-rc1 go/v0.4.0-rc1
```

(Tags are not signed: there is no signing key yet, RGT-163.)

### 3. Watch the workflow

```bash
gh run watch "$(gh run list --workflow release.yml --limit 1 --json databaseId --jq '.[0].databaseId')"
```

- Green: a **draft** release `v0.4.0-rc1` exists.
- `gate` red: nothing was released. Read the error, fix it on `master` through a pull request, and cut
  the **next** candidate (`v0.4.0-rc2`). Do not delete and re-push the same tag: if anyone, or the Go
  proxy, has already seen it, it is permanent. (If the failure was only the missing `go/` tag:
  `git tag -a go/v0.4.0-rc1 -m ... "$SHA" && git push origin go/v0.4.0-rc1`, then re-run the workflow: Actions >
  Release > Run workflow > "Use workflow from" the tag `v0.4.0-rc1`.)
- `release` red after the draft was created: do **not** publish that draft. Fix and re-run as above; GoReleaser
  replaces an existing draft of the same tag.

### 4. Read the draft, edit the notes, publish

Open the draft (Releases > v0.4.0-rc1). Check:

- Six archives (`rgt-vault-go_{Linux,Darwin}_{x86_64,arm64}.tar.gz`, `rgt-vault-go_Windows_{x86_64,arm64}.zip`),
  six `*.sbom.json`, one `checksums.txt` with twelve lines.
- The title is `v0.4.0-rc1`, **Set as a pre-release** is ticked, **Set as the latest release** is unticked.
- The notes begin with the generated *Security preview*, *There is no v0.3.0 release* and *Python end-of-life*
  paragraphs and end with the generated *Verify your download* section. Add the *Highlights* and
  *Known limitations* from the template below between the header and the changelog.

Publish: press **Publish release** (or `gh release edit v0.4.0-rc1 --draft=false --prerelease`).

### 5. The install check

Publishing starts [`install-check.yml`](../../.github/workflows/install-check.yml) against the real release:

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

Give the candidate at least a few days of use. Then repeat steps 1 to 5 with `v0.4.0` and `go/v0.4.0`
(`git tag -a v0.4.0 ...`), from `master` (the rc commit or later). `release.yml` runs the whole gate
again. If the final needs a fix, it is another rc, not a re-tag.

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

```markdown
**Security preview.** rgt-vault is not yet recommended for production secret storage. What is and is not
guaranteed: https://github.com/WilliamHudspeth/rgt-vault#what-is-and-is-not-guaranteed

**There is no v0.3.0 release.** The only earlier Go release was an unpublished draft from 2026-06-24 built from
an in-memory stub server that lost every secret on restart. It was deleted and never shipped; the `v0.3.0` git
tag is left in the history and is not a supported release. This is the first published Go release.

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

## Changelog                                                              <- generated by GoReleaser (git log since the previous tag)

## Verify your download                                                   <- generated
```

Python users: the notes link the [migration guide](../guides/migration-python-to-go.md). The Python line
has no release; PyPI is not touched by this workflow.

### What RGT-163 covers now

After RGT-532 the release plumbing, the checksums, the SBOMs and the install check exist. **RGT-163** covers only
what is still missing: signing the release (cosign or minisign over `checksums.txt`, and the keys), SBOM
attestation / build provenance, macOS notarization and Windows code signing, the Homebrew tap, winget, and
apt/deb packages. Its old "v0.3.0 release plumbing" scope, and draft PR #15, are superseded.

## Rollback and yanking a release

Decide which case you are in.

**A. The draft is wrong; nothing is published.** Delete the draft; the tags can stay if nobody fetched them, but the
simple rule is: a bad candidate is replaced by the next number.

```bash
gh release delete v0.4.0-rc1 --yes          # deletes the draft (if gh cannot find a draft by tag, delete it in the web UI)
```

If you also want the tags gone (only if no one, and no proxy, has requested them: the workflow's gate
and the draft never touch the proxy, but `install-check.yml` and anyone who ran `go install` do):

```bash
git push origin :refs/tags/v0.4.0-rc1 :refs/tags/go/v0.4.0-rc1
git tag -d v0.4.0-rc1 go/v0.4.0-rc1
```

**B. A published release is broken or unsafe.**

1. *Stop downloads now.* Turn the release back into a draft; its assets then return 404:

   ```bash
   gh release edit v0.4.0 --draft=true      # or untick nothing and use the web UI: Edit > Save as draft
   ```

   (Or, to keep it visible with a warning instead, edit the notes: put `> **Do not use: <reason>.** Use v0.4.1.` at the top.)
2. *Do not delete or move the tags, and do not re-upload files under the same name.* The Go module proxy and
   checksum database keep `go/v0.4.0` forever; a different file under the same version would make
   `go install` fail the checksum check for everyone who already has it.
3. *Retract the Go version.* In the fix, add to `go/go.mod`:

   ```go
   retract v0.4.0 // <reason: one line, e.g. "stored secrets unreadable after restart">
   ```

   Release the fix as **v0.4.1** (same runbook). `go install ...@latest` and `go list -m -u` then skip the
   retracted version and print the reason. (A retraction is only seen from a later version; that is why the
   fix must be released.)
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
| Gate: `tag go/vX is missing` | Push the second tag (step 3), re-run the workflow on the tag. |
| Gate: `... is not on master` | The tag is on a branch. Merge first, tag `master`; never release from a branch. |
| Gate: `installation.md pins 0.4.0 but 0.4.1 is being released` | Update the three version places in the install page, merge, tag again with a new number. |
| `go install` says `found, but does not contain package` | The `go/vX` tag is missing or on a commit without `go/cmd/rgt-vault`. |
| `go install` says `unknown revision` right after publishing | The module proxy is a minute behind; `install-check.yml` retries five times. Try `GOPROXY=direct`. |
| `go install` says `requires go >= 1.26.12` | Older Go: `GOTOOLCHAIN=auto` (the default from Go 1.21) downloads the right one; Go older than 1.21 must be upgraded. |
| The draft is missing the SBOMs | `syft` was not installed in the job (the `Install syft` step). Do not publish; re-run. |
| `rgt-vault version` prints `dirty` | The build tree was modified. Never publish; find what modified it (a step that writes to the checkout). |
