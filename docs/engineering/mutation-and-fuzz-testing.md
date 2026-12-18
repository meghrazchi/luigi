# Mutation testing and fuzzing

[← Engineering docs](README.md)

How to run the mutation tests and the fuzz targets locally, and what the nightly workflow
(`.github/workflows/nightly.yml`) does with them. The policy is [ADR-0067](../adr/0067-nightly-mutation-testing-and-fuzzing.md)
(with [ADR-0016](../adr/0016-test-coverage-policy.md)).

## Mutation testing (`cargo-mutants`)

`cargo-mutants` changes the code one small edit at a time (a `>` becomes `>=`, a function returns a default value) and
runs the tests. A mutant the tests do not notice is **missed**: a missing test. It runs on `luigi-core`, `luigi-catalog`
and `luigi-judge`, with the settings in `.cargo/mutants.toml` (nextest, the `mutants` Cargo profile).

**Mutation testing runs only in the nightly Linux CI job**, with a memory and time cap on every mutant
([ADR-0067](../adr/0067-nightly-mutation-testing-and-fuzzing.md)). Do not run it on a developer Mac. A mutant can turn
a loop bound into an unbounded allocation: during the first full run, four `luigi-catalog` test processes of mutants
grew to 33, 33, 17 and 17 GB and the 16 GB Mac panicked. macOS has no working per-process memory limit (`ulimit -v`
is not enforced), so nothing stops such a mutant before it takes the machine down.

The CI job caps it like this:

- every test process runs under `prlimit --as=6442450944` (6 GiB of address space) as Cargo's target runner, so a
  runaway allocation fails the test, and the mutant counts as caught;
- nextest runs 2 tests at a time, 12 GiB at most on a 16 GB runner;
- `cargo mutants --timeout 300 --minimum-test-timeout 60 --build-timeout 900` turns a hang into a timeout.

On a Linux machine you may run it the same way, one crate at a time with at most 2 jobs:

```sh
cargo install --locked cargo-mutants --version 27.1.0
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER="prlimit --as=6442450944 --" NEXTEST_TEST_THREADS=2
cargo mutants --package luigi-judge --jobs 2 --timeout 300 --minimum-test-timeout 60
```

- Each job works on its own copy of the tree: point `TMPDIR` at a disk with room (a few GB) and leave
  `CARGO_TARGET_DIR` unset, or the copies share one target directory.
- `--list` shows the mutants without running anything, and is safe on any machine.
- The results are in `mutants.out/`: `missed.txt`, `caught.txt`, `timeout.txt`, `unviable.txt`, and a log per mutant;
  the nightly job uploads them as the `mutants-<crate>-<shard>` artifact and lists missed mutants in its summary.

A missed mutant is fixed by a test that fails on the mutant, named like any other test
(`<unit>_<condition>_<expected>`). Read the mutant's diff in the artifact, write the test, and check it with
`cargo nextest run`; the next nightly run confirms the mutant is caught. An `exclude_re` entry in
`.cargo/mutants.toml` is only for an equivalent mutant, one no test can tell apart from the original, with a comment
that says why.

## Fuzzing (`cargo-fuzz`)

The fuzz crate is in `fuzz/` with its own `Cargo.lock`. It has four targets, each must never panic:

| Target | Input |
| --- | --- |
| `plan_markdown` | a plan file for the markdown parser |
| `scenario_manifest` | a scenario manifest for the TOML parser and the validation |
| `guest_frame` | a guest-agent protocol frame, the `serve_model_completion` request it carries and the model guest's `llama-server` launch file |
| `guest_frames` | a stream of protocol v2 frames that must round-trip and drive a host session and an agent session with model calls |

The `clippy` job of `ci.yml` checks on every pull request that all four targets still compile.

It needs the nightly toolchain that CI pins (`NIGHTLY` in `ci.yml` and `nightly.yml`) and `cargo-fuzz`:

```sh
rustup toolchain install nightly-2026-12-17 --profile minimal
cargo +nightly-2026-12-17 install --locked cargo-fuzz --version 0.13.2
cargo +nightly-2026-12-17 fuzz run plan_markdown -- -max_total_time=300
```

- Add `-fork=<cores>` to use more cores. The corpus grows in `fuzz/corpus/<target>` and is not committed.
- A crash stops the run and writes the input to `fuzz/artifacts/<target>/`. Reproduce it with
  `cargo +nightly-2026-12-17 fuzz run <target> fuzz/artifacts/<target>/<file>`, fix the parser and add a
  regression test with the input in the crate that owns the parser.

## The nightly workflow

| Job | What it runs | Fails on |
| --- | --- | --- |
| `mutants` | `luigi-core` in 8 shards, `luigi-catalog` in 2, `luigi-judge` in 1 (`--shard k/n`, in place) | any missed mutant |
| `plan` | picks the fuzz campaign: short (Sunday to Friday) or long (Saturday, or `campaign=long`) | never |
| `fuzz` | short: 1 shard of 20 minutes per target; long: 5 shards of 5 hours per target, from the cached corpus | any crash (the input is uploaded) |
| `fuzz-merge` | merges and minimises each target's shard corpora into the cache | no corpus to merge |
| `report-failure` | on a failed scheduled run, opens or comments on a `nightly-failure` issue | never |

The Saturday campaign gives each target 25 hours of fuzzing, which is the MVP gate's "24 h fuzzing" (24 hours per
target). An open `nightly-failure` issue blocks the next release branch until it is fixed or the owner waives it
([ADR-0067](../adr/0067-nightly-mutation-testing-and-fuzzing.md)). The repository variables `MUTANTS_RUNNER` and
`FUZZ_RUNNER` move the jobs to a larger or self-hosted runner. Start a run by hand from the Actions tab: `campaign`
picks short or long, and `fuzz_seconds` overrides the shard length.

GitHub starts `schedule` and `workflow_dispatch` runs only from the default branch (`main`). To run the workflow from
`develop` (for example before a release), push a commit to `ci/run-nightly` (short campaign) or `ci/run-nightly-long`
(24-hour campaign): `git push --force origin origin/develop:refs/heads/ci/run-nightly-long`.
