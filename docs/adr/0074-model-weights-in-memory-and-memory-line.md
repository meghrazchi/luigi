# ADR-0074: The model guest loads its weights into memory and reports its memory

[← ADR index](README.md)

- **Status:** Accepted
- **Date:** 2026-12-19
- **Decider:** Project owner

## Context

The local model ([ADR-0069](0069-local-model-qwen2-5-and-llama-cpp.md)) runs in the `model-server` guest with
4 vCPUs and 1536 MiB of memory. `llama-server` maps the weights file (`/models/model.gguf`, about 0.4 to 0.5 GB)
by default, so the weights live in the guest's page cache, which the kernel may evict.

The `llama-server` timing lines of three MVP gate runs show the same cliff. Generation runs at a steady speed,
then falls to a flat 2 tokens/s or less for the rest of the run:

| Gate run | Slots | Before the cliff | Cliff after | After the cliff |
| --- | --- | --- | --- | --- |
| 50442916209 | 4 | about 17 tokens/s | 40 min | 2.5 tokens/s |
| 50488715901 | 4 | about 14 tokens/s | 40 min | about 2 tokens/s for 50 min or more |
| 50516122876 | 2 | about 30 tokens/s | 55 min | 1.8 tokens/s |

In run 50516122876 the cliff caused every remaining failure of gate item 2: six model calls passed the model
guest's 110 s request timeout and one attempt passed its scenario timeout. A floor near 2 tokens/s matches a
token that reads all the weights from the drive again, which happens when the weights were evicted from the page
cache. `llama-server` also warned at start that it could not fit its parameters into free memory. The cause is
not proven: the guest has no shell, and nothing recorded its memory.
[ADR-0073](0073-local-model-runs-two-calls-at-a-time.md) took its 1.4 tokens/s evidence from the same cliff.

## Decision

- `llama-server` runs with `--load-mode none` in the model guest: the weights are read into the process's memory
  instead of mapped, and the kernel does not evict that memory (the guest has no swap). The pinned release
  (llama.cpp 1.2.0) has no `--no-mmap`; `--load-mode` replaced it, and `none` is its "no special loading mode".
  The image build writes it into `/etc/luigi/llama-server.json` (`build-guest-image.py`), the host's pinned
  argument list has it (`LlamaServerSettings::argv`), and PID 1 refuses a launch file without exactly one
  `--load-mode none`, or with `-lm` or `--load-mode=` (`model_launch.rs`).
- After it starts `llama-server`, PID 1 of the model guest writes one memory line to the console every 60 s:
  `luigi memory: total_kib=N available_kib=N free_kib=N cached_kib=N`, from `/proc/meminfo`. The line holds
  these four kernel counters and nothing else: no process names, paths or target content
  ([ADR-0029](0029-untrusted-content-and-prompt-injection.md)). A counter it cannot read is `unknown`. The line is
  diagnostic: when it cannot start, the model still serves.
- The MVP gate workflow keeps every memory line of a local run (`model-guest-memory.log`) and prints, next to the
  `llama-server` timing, a table per 10 minutes of completions, median and slowest tokens/s, lowest available
  memory and highest cached memory (`mvp_gate_check.py model-console`).
- The model guest keeps 4 vCPUs and 1536 MiB. Raising its memory needs a new owner decision.

## Alternatives considered

- **Only log memory:** shows the cause in the next run but leaves the cliff in place for one more run.
- **More guest memory:** may hide the cliff without showing why it happens, and costs host memory in every run.
- **`--load-mode mlock` or `mmap+mlock`:** keeps the weights in memory but needs a locked-memory limit for
  `nobody`, which the guest does not grant.

## Consequences

- The weights can no longer be evicted, so a lack of memory shows as a failure of `llama-server` (an
  out-of-memory kill) instead of a silent slowdown. The gate report shows it with the memory line before it.
- The guest's memory now holds the weights twice for a moment at start (the file read and the process copy);
  the page cache gives the file pages back.
- The console gets one short line a minute.
- If memory runs out, the next step (more memory, fewer slots or a smaller context) needs an owner decision.

## History

Newest first. Add a line for every in-place change made before the decision is implemented.

- 2026-12-20: The memory line found the cause of the slowdown: `llama-server`'s prompt cache in RAM, which
  the pinned release keeps (default 8192 MiB) even with `--no-cache-prompt`. In MVP gate run 50554960283 the
  guest's available memory fell from 644 MiB after load by about 14 MiB a minute to 0 at minute 45. The
  lowest available memory per 10 minutes was 439, 294, 150, 34 and 0 MiB; the highest cached memory 485,
  467, 302, 178 and 57 MiB. Then the kernel logged `Out of memory: Killed process 312 (llama-server)
  total-vm:1526316kB, anon-rss:1448760kB`. With mapped weights, the same growth evicted the weights instead
  (the slowdown above). `llama-server` now also runs with `--cache-ram 0`, by the ADR-0069 "no prompt
  cache" decision; guest memory stays 1536 MiB.
- 2026-12-20: `--load-mode none` instead of `--no-mmap`. The pinned llama.cpp has no `--no-mmap`, so
  `llama-server` refused its arguments and exited, and every call of gate run 50527809398 waited out the
  110 s request timeout. The decision (weights in memory) is unchanged.
- 2026-12-19: Created. The owner chose "load into memory and log memory" after MVP gate run 50516122876.
