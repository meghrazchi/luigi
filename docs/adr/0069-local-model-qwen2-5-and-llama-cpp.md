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
- Its SPDX ID is recorded in `sandbox-images/pins.toml` and in the image manifest.
- Redistributing the weights in published images (Phase 12) needs this licence to still hold at that revision.

**(b) Pinning.**

- `pins.toml` records the download URL at a fixed revision, the SHA-256, the size, the SPDX licence and a per-artifact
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

- 2026-12-17: Created.
