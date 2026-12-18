# ADR-0067: Nightly mutation testing and fuzzing

[← ADR index](README.md)

- **Status:** Proposed
- **Date:** 2026-12-17
- **Decider:** Engineering proposal: needs owner approval

## Context

The MVP gate in the [roadmap](../engineering/roadmap.md#mvp-gate--release-v070-as-mvp) asks for "mutation testing on
core, 24 h fuzzing". [ADR-0016](0016-test-coverage-policy.md) and the
[engineering standards](../engineering/engineering-standards.md) name `cargo-mutants` on `luigi-core`, `luigi-catalog`
and `luigi-judge` in nightly CI, where a surviving mutant is a bug in the tests, and `cargo-fuzz` for the markdown
parser, the manifest parser and the guest-agent protocol. Until now the fuzz targets only ran by hand (10 minutes each
for the Phase 1 exit) and no mutation run was set up.

Two limits shape the setup. A GitHub-hosted job stops after 6 hours, so one job cannot fuzz for 24 hours. And
`luigi-core` has about 1,700 mutants; one runner testing them one at a time needs more than 6 hours.

## Decision

**(a) Mutation testing.** `cargo-mutants` (pinned version, installed with `cargo install --locked`) runs with the
settings in `.cargo/mutants.toml`: tests run with nextest (the same lib, bin and test targets that the coverage gate
measures, no doc tests), builds use the `mutants` Cargo profile (the test profile without debug info). The nightly
workflow (`.github/workflows/nightly.yml`) splits the mutants with `--shard k/n`: `luigi-core` over 8 jobs,
`luigi-catalog` over 2 and `luigi-judge` over 1, each in place with the cached target directory.

- A **missed** mutant fails the job. It is fixed by a test that kills it, not by an exclusion.
- A **timeout** or an **unviable** mutant does not fail the job; timeouts are listed in the job summary.
- An exclusion (`exclude_re` in `.cargo/mutants.toml`) is allowed only for an **equivalent** mutant, one no test can
  tell apart from the original, and needs a comment that says why it is equivalent. The regex names the file and
  function, never a whole file.
- The report (`mutants.out`) is uploaded as an artifact of every job.
- **Caps.** Every test process of a mutant runs under `prlimit --as` with 6 GiB of address space (Cargo's target
  runner), nextest runs 2 tests at a time, and cargo-mutants stops a mutant's tests after 300 s (at least 60 s) and
  its build after 900 s. A mutant that allocates without bound fails its test (caught) or times out; it cannot take
  the runner down.
- **Linux CI only.** Mutation testing is not run on developer Macs. The first full local run on a 16 GB Mac made four
  `luigi-catalog` mutant test processes grow to 33, 33, 17 and 17 GB and the kernel panicked, three times; macOS does
  not enforce a per-process memory limit. `cargo mutants --list` stays fine anywhere; a Linux machine may run it with
  the same caps and at most 2 jobs.

**(b) 24 h fuzzing, sharded across runners.** Each night every fuzz target (`guest_frame`, `plan_markdown`,
`scenario_manifest`) runs in 5 parallel shards of 5 hours, so each target gets 25 hours of fuzzing a night
(75 runner-hours in all), within the 6-hour job limit. "24 h fuzzing" in the MVP gate means at least 24 hours of
fuzzing time per target in one campaign; the nightly run meets it every night.

- Each shard runs libFuzzer in fork mode with one process per core (`-fork=$(nproc)`) and a random seed, starting from
  the target's cached corpus (`actions/cache`).
- After the shards, one merge job per target minimises the shard corpora with `-merge=1` and saves the result as the
  next night's cache. The corpus is not committed.
- A crash fails the shard and uploads the crashing input (`fuzz/artifacts/<target>`) as an artifact for 30 days. A
  crash is fixed with a regression test in the crate that owns the parser, then the input is no longer a crash.
- The fuzz crate keeps its own lockfile; the workflow fails if `fuzz/Cargo.lock` is out of date.
- Fuzzing uses the nightly toolchain pinned in `ci.yml` (`NIGHTLY`), so a nightly regression cannot fail the run.
- The repository variables `FUZZ_RUNNER` and `MUTANTS_RUNNER` (like `LOAD_RUNNER` in the load workflow) can move the
  jobs to a larger or self-hosted runner. The shard count and length stay as above, so the 24-hour total holds on any
  runner; more cores only mean more executions.
- `workflow_dispatch` takes `fuzz_seconds` to run shorter shards by hand; a shorter run does not count for the gate.

**(c) Gate evidence.** The MVP gate's "mutation testing on core" holds when a nightly run reports zero missed mutants
on the three crates; "24 h fuzzing" holds when a nightly run completes every fuzz shard without a crash.

## Open questions for the owner

1. **Runner minutes.** Is 75 runner-hours of fuzzing a night acceptable (paid minutes on a private repository), or
   should the 24-hour campaign run weekly with a short nightly run (alternative below)?
2. **Runners.** Should `FUZZ_RUNNER` and `MUTANTS_RUNNER` point at a larger or self-hosted runner from the start?
3. **Gate reading.** Does "24 h fuzzing" in the MVP gate mean 24 hours per target in one night (this proposal) or
   24 hours in total across the three targets?
4. **Required check.** Should a failed nightly run block the next release branch, or only open an issue?
5. **Remaining mutants.** The local runs killed every missed mutant they reported (below), but the last full check of
   `luigi-catalog` and of the changed `luigi-core` functions could not finish locally. Is the first green nightly run
   the evidence for the MVP gate, with any mutant it reports fixed in a follow-up pull request?
6. **Caps.** Are 6 GiB per test process, 2 test threads and 300 s per mutant the right limits, or should the job use
   a larger runner (`MUTANTS_RUNNER`) with more memory?

## Results of the local runs (2026-12-17)

| Crate | Mutants | Missed before | Fixed by tests | Equivalent (excluded) | Missed after |
| --- | --- | --- | --- | --- | --- |
| `luigi-judge` | 170 | 5 | 2 | 3 | 0 (full re-run, 167 tested) |
| `luigi-catalog` | 278 | 6 (259 tested) | 4 | 2 | not re-run: left to CI |
| `luigi-core` | 1,721 | 54 | 51 | 3 | not re-run: left to CI |

Most missed mutants in `luigi-core` were public accessors and small predicates checked only by doc tests, which
nextest (like the coverage gate) does not run; the new unit tests check them directly. 5 `luigi-core` mutants timed
out (allowed).

## Alternatives considered

- **One 24-hour fuzz job per target on a self-hosted runner.** Real wall-clock time and no cache round trip, but it
  needs a machine the project does not run yet, and a crash is found only at the end of a day. Kept as an option
  through `FUZZ_RUNNER`, not as the default.
- **A weekly 24-hour campaign and a short nightly fuzz run.** Costs about a seventh of the runner time, but a fuzz
  regression is found up to a week late, and the gate would rest on one run a week. Can be switched to if the runner
  minutes become a problem: change the cron and lower `fuzz_seconds`.
- **Fewer shards per target (for example 2 x 5.5 h, 11 hours per target).** Cheaper, but no target reaches 24 hours.
- **Mutation testing on every pull request (`--in-diff`).** Fast feedback, but it adds minutes to every pull request
  and still needs the full nightly run; it can be added later on top of this.
- **Excluding whole files or `Display` impls from mutation.** Simpler, but it hides real test gaps; the rule above
  allows only equivalent mutants.

## Consequences

- Missing tests show up as named mutants in the job summary every morning; the three crates start at zero missed.
- 75 runner-hours of fuzzing and about 15 runner-hours of mutation testing a night. On a private repository this uses
  paid minutes; the owner may pick the weekly alternative instead.
- 26 jobs a night exceed the 20 concurrent jobs of a free account, so some jobs queue; the run still ends within the
  night.
- Follow-up: a fuzz target for the target configuration and scope file parsers of `luigi-core::live`, and mutation
  testing of `luigi-live` once its adapter API settles.

## History

Newest first. Add a line for every in-place change made before the decision is implemented.

- 2026-12-18: Mutation testing runs only in Linux CI with memory and time caps, after local runs crashed a Mac;
  local results and two more open questions added.
- 2026-12-18: Fuzzing uses the pinned nightly of `ci.yml`; open questions for the owner added.
- 2026-12-17: Created.
