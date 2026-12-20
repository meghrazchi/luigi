# ADR-0073: The local model answers two calls at a time

[← ADR index](README.md)

- **Status:** Accepted
- **Date:** 2026-12-19
- **Decider:** Project owner

## Context

[ADR-0069](0069-local-model-qwen2-5-and-llama-cpp.md) runs the local model with N = 4 `llama-server` slots, which is
also the model guest's session count and the number of attempts a local-model run runs at once. The `model-server`
guest has 4 vCPUs and `llama-server` 4 threads, so the 4 slots share them.

In MVP gate run 50488715901 (the full category run with the local model on GitHub's 4-vCPU runner) generation fell to
1.4 tokens/s (2.0 tokens/s or less for the slowest tenth of the 2,194 completions). 39 of 1440 attempts had no
conversation turn because `llama-server` did not finish within the model guest's 110 s request timeout, and 5
multi-turn attempts hit their scenario's 180 s timeout. A completion of up to 512 tokens cannot finish in 110 s at that
speed. This is a capacity limit, not a bug.

## Decision

- N is 2: `parallel = 2` in `sandbox-images/model-rootfs.toml`, so `llama-server --parallel 2`, two model guest
  sessions, and `LOCAL_MODEL_PARALLEL_ATTEMPTS` = 2 (the bundled-pins test keeps them equal).
- `ctx_per_slot` stays 4096 (`--ctx-size` becomes 8192), `--threads` 4 and `--n-predict` 512.
- The time limits do not change: 110 s per model request, the `model-server` and `ai-fixture-local` limits profiles,
  and the scenarios' `timeout_seconds`.

## Alternatives considered

- **Generate at most 256 tokens:** shortens the slowest completions, but changes what the model can say in a probe and
  keeps 4 calls competing for the CPU.
- **Longer time limits:** the runs get slower without getting more reliable, and a stuck call is found later.
- **A larger CI runner:** costs money for every gate run.

## Consequences

- Each completion gets about twice the CPU, so it fits the 110 s request timeout on a 4-vCPU host.
- A local-model run takes longer: about twice the wall time of N = 4. The MVP gate job's 340 min timeout still covers it.
- The model guest's KV cache halves (8192 tokens), which lowers its memory use.
- A host with more cores could run more slots; changing N again needs a new ADR.

## History

Newest first. Add a line for every in-place change made before the decision is implemented.

- 2026-12-19: The 1.4 tokens/s evidence above came mostly from a slowdown that appears in every local run, after
  40 to 55 minutes and with 4 or 2 slots, not from the slot count alone; see
  [ADR-0074](0074-model-weights-in-memory-and-memory-line.md). Two slots doubled the speed before the slowdown
  (about 30 instead of 14 to 17 tokens/s). N stays 2.
- 2026-12-19: Created. The owner chose two calls at a time after MVP gate run 50488715901.
