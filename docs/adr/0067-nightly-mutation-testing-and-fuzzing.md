# ADR-0067: Nightly mutation testing and fuzzing

[← ADR index](README.md)

- **Status:** Accepted
- **Date:** 2026-12-17
- **Decider:** Project owner (2026-12-18), on an engineering proposal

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

**(b) A weekly 24-hour fuzz campaign and a short nightly run (owner's choice).** Every Saturday (and on a manual run
with `campaign=long`) each fuzz target (`guest_frame`, `guest_frames`, `plan_markdown`, `scenario_manifest`) runs in 5
parallel shards of 5 hours, so each target gets 25 hours (100 runner-hours in all), within the 6-hour job limit. Sunday to
Friday each target gets one 20-minute shard, so a fuzz regression still shows up the next morning. The owner chose
this over a nightly 24-hour campaign so GitHub's free runners stay available for pull requests. "24 h fuzzing" in the
MVP gate means at least 24 hours of fuzzing time **per target** in one campaign (owner's reading).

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
- `workflow_dispatch` takes `campaign` (`short` or `long`) and an optional `fuzz_seconds` override; a run shorter than
  the long campaign does not count for the gate.

**(c) Gate evidence.** The MVP gate's "mutation testing on core" holds when a nightly run reports zero missed mutants
on the three crates; "24 h fuzzing" holds when a long campaign completes every fuzz shard without a crash. The local
mutant runs could not finish for `luigi-catalog` and the changed `luigi-core` functions, so the first nightly run is
the evidence for them; any mutant it reports is fixed in a follow-up pull request before the release (owner's choice).

**(d) A failed run blocks the next release (owner's choice).** A failed scheduled run opens, or comments on, an issue
labelled `nightly-failure`. While such an issue is open, no release branch is cut, unless the owner waives it in
writing on the issue. The `git-flow-release` skill checks this.

**(e) Runners and caps.** The jobs start on GitHub-hosted `ubuntu-latest` runners with the caps in (a): 6 GiB of
address space per test process, 2 test threads and 300 s per mutant. `FUZZ_RUNNER` and `MUTANTS_RUNNER` stay unset
until a run shows the hosted runners are too small.

## Owner answers (2026-12-18)

1. **Runner minutes.** A weekly 24-hour campaign and a short nightly run, not 75 runner-hours a night.
2. **Gate reading.** "24 h fuzzing" means 24 hours per target.
3. **Remaining mutants.** The first nightly run is the gate evidence for `luigi-catalog` and `luigi-core`; any mutant
   it reports is fixed in a follow-up pull request.
4. **Required check.** A failed nightly run opens an issue and blocks the next release until it is fixed or waived.

Runners and caps were not asked separately; they stay as proposed in (e).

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
- **A 24-hour campaign every night (the first proposal).** Finds a deep fuzz regression up to six days sooner, but
  75 runner-hours a night hold most of the free account's 20 concurrent jobs for 5 hours and queue pull request CI.
  Rejected by the owner.
- **Fewer shards per target (for example 2 x 5.5 h, 11 hours per target).** Cheaper, but no target reaches 24 hours.
- **Mutation testing on every pull request (`--in-diff`).** Fast feedback, but it adds minutes to every pull request
  and still needs the full nightly run; it can be added later on top of this.
- **Excluding whole files or `Display` impls from mutation.** Simpler, but it hides real test gaps; the rule above
  allows only equivalent mutants.

## Consequences

- Missing tests show up as named mutants in the job summary every morning; the three crates start at zero missed.
- About 15 runner-hours of mutation testing a night, 1 runner-hour of fuzzing Sunday to Friday and 75 on Saturday. The
  repository is public, so GitHub-hosted minutes are free; Saturday's 26 jobs exceed the 20 concurrent jobs and some
  queue, which the weekend absorbs.
- A deep fuzz regression can surface up to a week late; the short nightly run catches shallow ones the next morning.
- An open `nightly-failure` issue blocks the release branch.
- Follow-up: a fuzz target for the target configuration and scope file parsers of `luigi-core::live`, and mutation
  testing of `luigi-live` once its adapter API settles.

## History

Newest first. Add a line for every in-place change made before the decision is implemented.

- 2026-12-18: The first long campaign found that `guest_frame` no longer compiled after a framing API change,
  because only the nightly workflow built the fuzz targets. CI's `clippy` job now checks that every fuzz target
  compiles, and the protocol v2 target `guest_frames`, which no campaign ran, joins the matrix (four targets, 100
  runner-hours per long campaign).
- 2026-12-18: GitHub runs `schedule` and `workflow_dispatch` only from the default branch (`main`), where this
  workflow arrives with the MVP release. Until then, and for runs on demand from `develop`, pushing to
  `ci/run-nightly` runs the short campaign and to `ci/run-nightly-long` the 24-hour campaign; a failed push run also
  opens the `nightly-failure` issue.
- 2026-12-18: Accepted by the owner with a weekly 24-hour campaign and a short nightly fuzz run, 24 hours per target,
  the first nightly run as mutant evidence for catalog and core, and a failed run blocking the next release.
- 2026-12-18: Mutation testing runs only in Linux CI with memory and time caps, after local runs crashed a Mac;
  local results and two more open questions added.
- 2026-12-18: Fuzzing uses the pinned nightly of `ci.yml`; open questions for the owner added.
- 2026-12-17: Created.
