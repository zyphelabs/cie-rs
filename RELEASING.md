# Releasing cie-rs

The three packages share a stable version. Cargo publishes them in dependency
order, starting with `cie-mrz`, followed by `cie-emrtd` and finally `cie-rs`.
The GitHub release and tag `vX.Y.Z` follow successful publication.

## Contributing a change

For a change under any crate's `src/`, run `knope document-change` with
Knope 0.22.4, or add a uniquely named file such as `.changeset/reader.md`.

```markdown
---
default: patch
---

Handle short reads on contactless USB readers.
```

Use `patch` for fixes, `minor` for features and `major` for breaking changes.
Before 1.0, Knope increments the patch for fixes and features, and the minor
for breaking changes. From 0.1.0 these result in 0.1.1 and 0.2.0 respectively.
Documentation, tests and workflow-only changes can omit a changeset.
Include one for dependency or feature changes that need a release.

After CI passes on main, pending changesets create or update the `release`
branch and PR. Review the changelog, version, internal requirements and lockfile.
Merge that PR to publish. Never use `release` for ordinary work.

## One-time setup

1. Install the Zyphe release GitHub App on this repository with contents and
   pull requests read/write. Make the Actions variable `ZYPHE_RELEASE_BOT_APP_ID`
   and secret `ZYPHE_RELEASE_BOT_APP_PRIVATE_KEY` available here. Without the
   variable, the workflow uses `GITHUB_TOKEN`. That fallback requires GitHub
   Actions to be allowed to create PRs, and CI runs on those PRs may require
   a maintainer's approval.
2. In [Environments](https://github.com/zyphelabs/cie-rs/settings/environments),
   create `release`. Select **Selected branches and tags**, add only the branch
   `main`, and leave tags out. The OIDC job runs in this environment.
3. Before uploading, confirm the repository and the packaged source, fixtures
   and license notices are ready for public distribution. A crates.io upload
   makes the package public independently of the GitHub visibility setting.
4. Publish the initial 0.1.0 versions from the same clean, reviewed main commit.
   Use an account with a verified email and a short-lived token permitted to
   create all three crates. Run `cargo login` interactively on a trusted machine.
   Keep the token out of GitHub. From the repository root run

   ```sh
   git status --short --branch
   scripts/ci.sh
   cargo publish --locked --workspace --dry-run
   cargo publish --locked --workspace
   ```

   If the first upload partially succeeds, retry only the missing crates with
   `cargo publish --locked -p <name>` from that commit, in the order above.
   Revoke the bootstrap token after the three uploads and confirm crate owners.
5. For **each** of [cie-mrz](https://crates.io/crates/cie-mrz/settings),
   [cie-emrtd](https://crates.io/crates/cie-emrtd/settings) and
   [cie-rs](https://crates.io/crates/cie-rs/settings), add a GitHub Actions
   [Trusted Publisher](https://crates.io/docs/trusted-publishing).
   Use owner `zyphelabs`, repository `cie-rs`, filename `publish.yml` and
   environment `release`. Only the publishing job has `id-token: write`.
6. While main still points to the exact bootstrap commit, run **Actions →
   Publish → Run workflow** on main. The job checks all three existing archives
   and creates the GitHub release without uploading again. After the first
   successful automated upload, consider enabling Trusted Publishing only.

## Recovery

Re-run failed jobs on the original Publish run. The job checks crates.io again
on each attempt. An existing version must be active, match its registry
checksum and carry the same clean source commit in `.cargo_vcs_info.json`.
A yanked version, conflicting tag, other commit or unexpected registry error
stops the workflow. Correct the cause before retrying. Never move a release tag.

Use manual dispatch on main only while it points to the intended release
commit. With pending changesets, merge the release PR first. If PR preparation
failed, fix the configuration and run the Rust workflow on main again.

## Local checks

Use the pinned Rust toolchain, Python 3.11+, Knope 0.22.4 and PC/SC development
libraries. Run `scripts/ci.sh` from a clean checkout. Use
`knope --dry-run prepare-release` to preview a bump. In a disposable checkout,
`python3 scripts/release.py prepare` also updates Cargo dependency requirements
and the lockfile. It consumes pending changesets and stages changes.
