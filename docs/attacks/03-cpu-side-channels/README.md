# CPU / microarchitectural side channels

[← All categories](../README.md) · Part I — Low-level attacks · 7 attacks

These attacks do not corrupt memory. They exploit performance features of the CPU — caches,
speculative execution, DRAM physics — to leak secrets by measuring timing differences, even
across supposed security boundaries. They are hard to fix because the behaviors they abuse
are what make modern hardware fast.

```mermaid
flowchart TD
  A["Mis-train the branch predictor"] --> B["CPU speculates past the bounds check"]
  B --> C["Speculative read of a secret value"]
  C --> D["Secret used to index a probe array"]
  D --> E["A cache line is pulled in based on the secret"]
  B --> F["Branch resolves: speculation was wrong"]
  F --> G["Architectural results discarded"]
  E --> H["Attacker times cache access"]
  H --> I["Recover the secret byte from timing"]
```

## Attacks in this category

| Attack | Severity | Summary |
| --- | --- | --- |
| [Spectre / Meltdown](01-spectre-meltdown.md) | High | Spectre and Meltdown are transient-execution attacks: the CPU speculatively runs instructions it should not, and although the results are rolled back, secret-dependent cache footprints remain and can be read with a timing side channel. |
| [Rowhammer](02-rowhammer.md) | High | Rowhammer is a DRAM reliability flaw: repeatedly activating one memory row disturbs physically adjacent rows and flips bits in them, letting an attacker corrupt memory they cannot write, classically a page-table entry, to gain privilege. |
| [Cache timing attacks (Flush+Reload, Prime+Probe)](03-cache-timing-attacks-flush-reload-prime-probe.md) | Medium | Cache timing attacks let a co-resident process infer which memory a victim touched by measuring how fast shared CPU cache lines load. |
| [Branch prediction / port contention channels](04-branch-prediction-port-contention-channels.md) | Medium | Under simultaneous multithreading (SMT, Hyper-Threading), two hardware threads on one physical core share the branch predictor, execution ports and other units. |
| [Hertzbleed (frequency side channel)](05-hertzbleed-frequency-side-channel.md) | Medium | Hertzbleed turns a power side channel into a remote timing side channel: CPUs scale their frequency with power draw, power draw depends on the data being processed, so execution time ends up depending on secret data, even in code written to be constant-time. |
| [TLBleed](06-tlbleed.md) | Medium | TLBleed uses the Translation Lookaside Buffer, shared between hyperthreads of one core, as a timing side channel to recover a victim thread's memory-access pattern and cryptographic keys, even when data-cache side channels are closed. |
| [Load Value Injection (LVI)](07-load-value-injection-lvi.md) | Medium | Load Value Injection inverts Meltdown: instead of leaking data out of speculation, the attacker injects a chosen value into a victim's transient execution, briefly steering it to compute on attacker-controlled data or redirect speculative control flow. |

## How to use these plans

Each plan follows the same structure: summary, how the attack works, an attack-and-defense diagram, threat model, defensive controls, a phased implementation plan (assess → implement → roll out), verification, detection, an incident-response playbook, and a checklist. Start with the P1 controls of the Critical and High items.
