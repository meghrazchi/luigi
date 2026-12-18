---
name: git-flow-release
description: Git flow operations for Luigi, covering feature branches, release branches with stabilization and docs sync, hotfixes, tagging and back-merging, plus Conventional Commits and SemVer. Use when starting or finishing a branch, cutting a release, making a hotfix, or asked about branching or versioning.
---

# Git flow (ADR-0023)

Confirm with the user before any push, tag, merge to `main`/`develop`, or branch deletion.

## Feature
```bash
git switch develop && git pull --ff-only
git switch -c feature/<issue>-<kebab-slug>
# work, commit with Conventional Commits
git push -u origin HEAD    # open PR → develop, squash-merge after green CI + review
```

## Release
Only when the owner says a release is ready. Finished features and phases stay on `develop` until then.
```bash
git switch develop && git pull --ff-only
git switch -c release/<X.Y.Z>
```
1. Bump versions in `Cargo.toml` (workspace) and `ui/package.json`.
2. Stabilize: only bug fixes, performance fixes and docs go here, no features.
3. Run the `sync-docs` skill.
4. Full CI must be green, including canaries, E2E, benchmarks and mutation. No issue labelled `nightly-failure` may be
   open (`gh issue list --label nightly-failure --state open`), unless the owner waived it on the issue (ADR-0067).
5. Open a PR to `main` and merge with a merge commit. Then tag: `git tag -s vX.Y.Z -m "vX.Y.Z"`.
6. Merge `main` back into `develop`. Delete the release branch.

## Hotfix
```bash
git switch main && git pull --ff-only
git switch -c hotfix/<X.Y.Z+1>
```
Fix with a test, bump the patch version, then do steps 4–6 above.

## Versioning
- SemVer. Before 1.0 the minor version follows the latest finished roadmap phase in the release (P1 → 0.2.0 …). A phase can ship later, bundled with the next ones.
- Commit types: `feat` → minor, `fix`/`perf`/`security` → patch, `!` or `BREAKING CHANGE:` → major (minor before 1.0).
