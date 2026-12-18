# Mutation testing and fuzzing

[← Engineering docs](README.md)

How to run the mutation tests and the fuzz targets locally, and what the nightly workflow
(`.github/workflows/nightly.yml`) does with them. The policy is [ADR-0067](../adr/0067-nightly-mutation-testing-and-fuzzing.md)
(with [ADR-0016](../adr/0016-test-coverage-policy.md)).

## Mutation testing (`cargo-mutants`)

`cargo-mutants` changes the code one small edit at a time (a `>` becomes `>=`, a function returns a default value) and
runs the tests. A mutant the tests do not notice is **missed**: a missing test. It runs on `luigi-core`, `luigi-catalog`
and `luigi-judge`, with the settings in `.cargo/mutants.toml` (nextest, the `mutants` Cargo profile).

Install the pinned version once:

```sh
cargo install --locked cargo-mutants --version 27.1.0
```

Run it on one crate. Each job works on its own copy of the tree, so point `TMPDIR` at a disk with room (a few GB) and
leave `CARGO_TARGET_DIR` unset, or the copies share one target directory:

```sh
cargo mutants --package luigi-judge --jobs 4 --timeout 180
```

- `--list` shows the mutants without testing them; `--file <path>` limits the run to one file; `--in-place` tests in
  the working tree with one job (do not edit files meanwhile).
- The results are in `mutants.out/`: `missed.txt`, `caught.txt`, `timeout.txt`, `unviable.txt`, and a log per mutant.
- To check one function after adding a test: `cargo mutants --package luigi-core --file <path> --re '<function name>'`.
- Before a pull request that changes one of the three crates, test only the changed lines:
  `git diff develop...HEAD > /tmp/branch.diff && cargo mutants --in-diff /tmp/branch.diff`.

A missed mutant is fixed by a test that fails on the mutant, named like any other test
(`<unit>_<condition>_<expected>`). An `exclude_re` entry in `.cargo/mutants.toml` is only for an equivalent mutant,
one no test can tell apart from the original, with a comment that says why.

A full local run of `luigi-core` (about 1,700 mutants) took about two and a half hours with 8 jobs on a 10-core
laptop; `luigi-catalog` and `luigi-judge` take minutes.

## Fuzzing (`cargo-fuzz`)

The fuzz crate is in `fuzz/` with its own `Cargo.lock`. It has three targets, each must never panic:

| Target | Input |
| --- | --- |
| `plan_markdown` | a plan file for the markdown parser |
| `scenario_manifest` | a scenario manifest for the TOML parser and the validation |
| `guest_frame` | a guest-agent protocol frame |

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
| `fuzz` | each target in 5 shards of 5 hours, from the cached corpus | any crash (the input is uploaded) |
| `fuzz-merge` | merges and minimises each target's shard corpora into the cache | no corpus to merge |

Each target gets 25 hours of fuzzing a night, which is the MVP gate's "24 h fuzzing". The repository variables
`MUTANTS_RUNNER` and `FUZZ_RUNNER` move the jobs to a larger or self-hosted runner. Start a run by hand from the Actions
tab; `fuzz_seconds` sets a shorter shard length for a quick check.
