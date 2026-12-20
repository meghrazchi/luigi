# Contributing to Luigi

[← Project README](README.md)

Thank you for helping. This guide covers the knowledge base (`docs/`) and the Luigi engine (Rust).

## Purpose and scope

Luigi is defensive only ([ADR-0003](docs/adr/0003-defensive-only-scope.md)). Do not add payloads, PoC code or
attack-tool steps. Everything the engine executes runs inside the sandbox, and nothing may target systems outside it.

## License and DCO

Luigi is [MIT](LICENSE) licensed ([ADR-0038](docs/adr/0038-license-and-terms.md)). Every commit must carry a
`Signed-off-by` trailer (Developer Certificate of Origin). Add it with `git commit -s`. Commitlint checks it locally and
the CI `dco` job checks it again.

## Toolchain setup

`rust-toolchain.toml` pins Rust 1.100.1 with rustfmt, clippy and llvm-tools-preview. Formatting uses nightly rustfmt:

```bash
rustup toolchain install nightly --profile minimal --component rustfmt
cargo +nightly fmt --all
```

On macOS with Homebrew rustup, put rustup first on the PATH. Homebrew's rustup is keg-only, and without this a Homebrew
`rust` formula or missing shims can shadow the pinned toolchain:

```bash
export PATH="/opt/homebrew/opt/rustup/bin:$HOME/.cargo/bin:$PATH"
```

Install these tools (`cargo install --locked <name>` or `brew install <name>`):

| Tool | Used for |
| --- | --- |
| cargo-nextest, cargo-llvm-cov | Tests and coverage |
| cargo-deny, cargo-machete | Dependency policy and unused dependencies |
| typos-cli, taplo-cli | Spelling and TOML formatting |
| lefthook, gitleaks (8.30+) | Git hooks and secret scanning |
| markdownlint-cli2 | Markdown style |
| Node 24 and pnpm 10 | commitlint and, later, `ui/` |
| Docker | PostgreSQL from `compose.yaml` |
| python3 | `scripts/validate_docs.py` |

## First-time setup

```bash
pnpm install          # installs commitlint from the root package.json
lefthook install      # once after cloning
docker compose up -d --wait
```

Compose starts PostgreSQL 17 on `127.0.0.1:5432`. The password comes from `LUIGI_DEV_DB_PASSWORD`; the default is for
development only. Tests read `LUIGI_DATABASE_URL`.

## Git flow and commits

Flow follows [ADR-0023](docs/adr/0023-git-flow-and-versioning.md):

- Work on `feature/<issue>-<slug>` branches from `develop`, then squash-merge into `develop`.
- `release/<semver>` and `hotfix/<semver>` merge into `main` and back into `develop`.
- The changelog is generated with git-cliff (`cliff.toml`). Ask the maintainers before pushing tags.
- Renovate (`renovate.json`) opens grouped dependency PRs.

Commits use Conventional Commits with the types `feat`, `fix`, `perf`, `refactor`, `test`, `docs`, `build`, `ci`,
`chore` and `security`, plus the sign-off trailer. The canonical rules are in `commitlint.config.js`. See the
`git-flow-release` skill for details.

## Run the full local gate

```bash
cargo +nightly fmt --all -- --check
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo deny check
cargo machete
cargo nextest run --workspace --locked
cargo +nightly test --workspace --all-targets --locked -- -Z unstable-options --shuffle
cargo test --doc --workspace --locked
cargo coverage
typos
taplo fmt --check
markdownlint-cli2 "**/*.md"
python3 scripts/validate_docs.py
```

The shuffled run uses nightly libtest because nextest has no shuffle. To run the hook sets by hand use
`lefthook run pre-commit --all-files` and `lefthook run pre-push`. The `rust-quality-gate` skill walks through fixing
failures. The hooks are defined in `lefthook.yml`:

- **pre-commit:** fmt, clippy, typos, gitleaks on staged changes, markdownlint, `validate_docs.py`, taplo. UI jobs are
  skipped until `ui/` exists.
- **commit-msg:** commitlint.
- **pre-push:** cargo deny, machete, `cargo coverage`, doc tests.

CI (`.github/workflows/ci.yml`) runs the same checks plus a PostgreSQL 17 service container and a release build. See
[ADR-0049](docs/adr/0049-phase-0-tooling-conventions.md) for the tooling choices.

## Coverage rules

Coverage must be 100% for lines, functions and regions ([ADR-0016](docs/adr/0016-test-coverage-policy.md)). The only
exclusions are generated code and `main()` shims under 10 lines. Today these are the `main.rs` files of `luigi-cli` and
`luigi-worker`. Each exclusion is listed in `coverage-exclusions.toml` with a reason, applied only through the
`cargo coverage` alias, and reviewed in the PR. Crates outside the workspace (`fuzz/`, `sandbox-images/guest-agent/`,
`sandbox-images/ai-guest/` and `sandbox-tests/`) are not part of the gate. They hold only OS and KVM glue and the wiring
of guest roles; the `sandbox (kvm)` CI job runs the real-KVM suite
([ADR-0054](docs/adr/0054-firecracker-sandbox-guest-image-and-kvm-ci.md)).

## Decisions and ADRs

Every decision gets an ADR, including the owner's. Use the `write-adr` skill and the
[ADR index](docs/adr/README.md). Follow [engineering standards](docs/engineering/engineering-standards.md): descriptive
names (at least 3 characters), no `unwrap` or `panic` outside tests, `forbid(unsafe_code)`, doc comments on public items.

## Safety-critical changes

Changes to the sandbox, guest agent, scenario actions, network isolation or safety policy need review by a safety owner
([ADR-0037](docs/adr/0037-code-ownership-and-contributions.md)). Run the `sandbox-safety-review` skill first. `CODEOWNERS`
holds commented-out placeholders until the real owners are named.

## Pull requests and definition of done

Use the PR template. A PR is done when:

- the full local gate passes and CI is green;
- tests are added first and coverage stays at 100%;
- docs, ADRs and the [roadmap](docs/engineering/roadmap.md) are updated;
- every commit is signed off;
- a safety owner approved it if it touches a safety-critical path.

## Knowledge base contributions

After editing plans, run `python3 scripts/build_indexes.py` and then `python3 scripts/validate_docs.py`. Keep content
defensive. The authoring steps are in the [README](README.md#contributing).

## Reporting vulnerabilities

Do not open a public issue. Follow [SECURITY.md](SECURITY.md).
