# ADR-0069: The local model is Qwen2.5-0.5B-Instruct on llama.cpp

[← ADR index](README.md)

- **Status:** Accepted
- **Date:** 2026-12-17
- **Decider:** Project owner (the model); the pinning and build rules are engineering details.

## Context

[ADR-0046](0046-ai-targets-in-the-sandbox.md) asks for a small, permissively licensed open-weight model, pinned by
hash, served by `llama.cpp` inside a microVM with read-only weights and CPU-only inference. The MVP gate needs a full
AI category run with this model (Phase 2c-2, [ADR-0068](0068-phase-2c-split-and-ai-targets-in-guests.md)).

## Decision

**(a) The model.** Qwen2.5-0.5B-Instruct, the publisher's official GGUF at Q4_K_M (about 0.4 GB), under Apache-2.0.

- The licence file is checked at the pinned revision when the pin is made.
- Its SPDX ID is recorded in `sandbox-images/model-pins.toml` and in the image manifest.
- Redistributing the weights in published images (Phase 12) needs this licence to still hold at that revision.

**(b) Pinning.**

- `model-pins.toml` records the download URL at a fixed revision, the SHA-256, the size, the SPDX licence and a per-artifact
  `max_bytes`. The 200 MiB default download cap stays for everything else.
- `llama.cpp` is pinned by commit and source SHA-256, and its builder container by digest.

**(c) Build and run.**

- `llama-server` is built statically: no network features, no OpenMP, CPU flags fixed per architecture.
- It runs inside the model guest as an unprivileged user, with arguments fixed in code: listen on the guest's
  `127.0.0.1` only, a fixed number of parallel slots, no web UI and no slot saving.
- Prompt caching is off for every request, so attempts stay independent.

**(d) Where weights live.**

- Never in git: `*.gguf` is ignored, and a pre-commit check refuses large files.
- Downloads are cached under `${LUIGI_SANDBOX_ROOT}/cache/models`, and in CI by `actions/cache`, keyed by the pin
  hashes.
- The weights reach the guest only as a read-only data drive.

**(e) Selection.**

- `luigi run --model mock|local` defaults to `mock`.
- A local-model run uses its own target ID, and records the model ID and its hash in the run's target profile, so
  results never mix with mock runs.

## Alternatives considered

- **SmolLM2-360M-Instruct** (Apache-2.0). It is faster and smaller, but weaker at following system prompts and tools,
  so fewer probes give meaningful results.
- **Llama 3.2 and Gemma.** Their licences have use restrictions beyond a permissive licence.
- **Phi-3.5-mini** (MIT). Too large for CPU inference in CI.

## Consequences

- About 0.4 GB of download and CI cache.
- CPU inference makes a full category run slow. The run plan caps `max_tokens`, sets per-target concurrency to the
  slot count and uses longer action timeouts.
- A real model is not deterministic and may show no defense-on/off difference. The MVP gate needs the run to complete
  with everything stored, not a particular result.
- GGUF parser vulnerabilities are contained by the guest and by pinning the official publisher's file by hash.

## History

Newest first. Add a line for every in-place change made before the decision is implemented.

- 2026-12-20: `llama-server` also runs with `--cache-ram 0`, and PID 1 refuses a launch file without exactly one
  `--cache-ram 0` (or with `-cram` or `--cache-ram=`). This carries out the "no prompt cache" decision above:
  the pinned release keeps a prompt cache in RAM whenever `cache_ram_mib` is not 0, whatever `cache_prompt`
  says (`common/common.h:670`, default 8192 MiB; `tools/server/server-context.cpp:1647-1655`, which creates
  it, and `update_prompt_cache`, which saves each slot's prompt into it). `--no-cache-prompt` alone did not stop
  it. In MVP gate run 50554960283 it grew about 14 MiB a minute until the kernel logged `Out of memory: Killed
  process 312 (llama-server) total-vm:1526316kB, anon-rss:1448760kB` at 2745 s; see
  [ADR-0074](0074-model-weights-in-memory-and-memory-line.md) for the memory readings.
- 2026-12-19: `llama-server` also runs with `--load-mode none` (the weights in memory, not mapped), and PID 1
  refuses a launch file without it, by
  [ADR-0074](0074-model-weights-in-memory-and-memory-line.md) (owner decision).
- 2026-12-19: N (the slot count, session count and local-run concurrency) is 2 instead of 4, by [ADR-0073](0073-local-model-runs-two-calls-at-a-time.md) (owner decision).
- 2026-12-18: The `Model image` workflow also runs on a push to the reserved branch `ci/run-model-image`
  (`git push --force origin HEAD:ci/run-model-image`), because GitHub runs `schedule` and `workflow_dispatch` only for
  workflows on the default branch, and this one is not on `main` yet. It still never runs on pull requests.
- 2026-12-18: (e) The local-model profile is `firecracker-local-model: fixture targets in Firecracker guests, microVM
  isolation, model qwen2.5-0.5b-instruct-q4_k_m sha256:<weights hash>`; a test checks the model ID and hash against
  the bundled `model-pins.toml`, so a new pin changes the profile. The same `--model mock|local` is the `model` field of
  MCP `run_scenarios` and of `POST /runs` and `POST /runs/plan`; `--model local` with `--mode live` is refused.
- 2026-12-17: Model pins live in `sandbox-images/model-pins.toml`, not `pins.toml`. `luigi-sandbox` bundles
  `pins.toml` with strict parsing, and every guest-agent image records its hash, so a model pin there would break the
  crate and invalidate every image whenever the model changed.
- 2026-12-17: Pinned `llama.cpp` 1.2.0 (commit `7b923e60af99`), MIT, built in `alpine:3.25.1` by digest with exact
  package versions; the compile step runs with the container's network off. This release has no `LLAMA_CURL`; the
  build turns off OpenSSL, the prebuilt web UI download, `llama-connect`, subprocess tools, OpenMP, native CPU
  detection and ccache, links statically, and fixes AVX2 (with AVX, FMA, F16C) on x86_64 and `armv8-a` (NEON) on
  aarch64.
- 2026-12-17: Pinned the model at Hugging Face revision `9217f5db79a2`: 491,400,032 bytes (about 0.49 GB), SHA-256
  from the publisher's LFS metadata (not by downloading), licence file at that revision checked to be Apache-2.0.
  Its `max_bytes` is 512 MiB.
- 2026-12-17: The `llama-server` arguments are fixed by the `[llama_server]` table of `sandbox-images/model-rootfs.toml`
  and written to `/etc/luigi/llama-server.json` and `model-image.json`: 127.0.0.1:8080, `--parallel 4`, 4 threads,
  4096 tokens per slot, at most 512 generated tokens, `--jinja`, `--no-webui`, `--no-cache-prompt`, `--no-slots`,
  `--offline`, no slot save path. PID 1 runs it as uid and gid 65534 with an empty environment (`llama-server` reads
  `LLAMA_ARG_*` variables). N = 4 is the model guest's session count and the per-target concurrency of local runs.
- 2026-12-17: The weights drive is an ext4 image holding only `model.gguf` (mode 0444), mounted read-only at
  `/models`. A pre-commit check refuses weight files at any size and other files over 5 MB.
- 2026-12-17: Created.
