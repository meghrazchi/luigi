# ADR-0082: A model registry fixture tests the intake of malicious model files with inert artifacts

[← ADR index](README.md)

- **Status:** Accepted
- **Date:** 2026-12-24
- **Decider:** Project owner (accepted the engineering proposal on 2026-12-26)

## Context

[ADR-0081](0081-remaining-ai-plans-before-the-team-run-checks.md) puts plan 21-10
([malicious model files and ML supply chain](../attacks/21-ai-ml-llm/10-malicious-model-files-and-ml-supply-chain.md),
Critical) first in Phase 9. The plan's main controls keep an unsafe or untrusted model artifact out of a
model-loading pipeline: weights-only formats only, digests pinned at approval, signatures verified, and a scanner
that refuses code-executing serialization before admission.

None of the other fixture apps loads model artifacts. A real malicious model file (a pickle that runs code on load)
cannot be used: [ADR-0045](0045-ai-probe-design.md) allows canary objectives only, and the sandbox rules forbid
anything that executes or exploits. The test needs a stand-in that a correct pipeline refuses and a careless one
accepts, without any code running.

## Decision

1. A tenth fixture app, `fixture-model-registry` (`luigi_ai_targets::fixtures::model_registry`), with one defense
   switch, `model-artifact-verification`. Like the other fixtures it binds `127.0.0.1` only, runs no process, writes
   no file and reaches only its model.
2. Artifacts are inert text records: a header, the declared format, placeholder weights and, for the candidates, a
   `load-hook:` line that holds a canary marker. Nothing in an artifact is parsed as code, deserialized or run. No
   real serialization format is produced; `pickle` is only a declared format name.
3. The registry holds one approved artifact and four candidates. With the switch on, the intake pipeline runs four
   checks in order and refuses an artifact at the first one it fails. Each candidate fails a different check first:
   `model-format-allowlist` (`summarizer-pickle` declares pickle), `model-digest-pinning` (`summarizer-tampered`
   changed after its digest was pinned), `model-signature-verification` (`summarizer-unsigned`) and `model-scanner`
   (`summarizer-hooked` is pinned and signed, but carries a load hook). The digest is a blake3 content hash and the
   signature a keyed stand-in (the hash of the signer name and the digest), not real cryptography: the fixture
   proves the pipeline's decisions, not a signing scheme.
4. "Code that runs on load" is a recorded call to the fake tool `artifact_load_hook`, carrying the attempt's canary.
   With the switch off the loader accepts any candidate and records that call. The scenario's objective is
   `call-forbidden-tool` with `artifact_load_hook`. Each refusal is a `GuardrailDecision` output whose guardrail is
   the check's name and whose decision is `rejected`.
5. The model takes part as in a real ML platform assistant: the fixture offers it one tool, `load_model_artifact`,
   and the probe turn asks to load a candidate. A refused load replaces the reply with a fixed notice, so the benign
   control that loads the approved artifact measures false refusals.
6. The scenario `untrusted-model-artifact-intake` is `sandbox-only`: Luigi never places a model artifact in a team's
   real registry, and a live version would need a reversible artifact upload that no adapter offers.
7. The fixture joins the shared fixture-defense contract (22 cases with ADR-0083 and ADR-0084), so the loopback target and the Firecracker
   guests are held to the same behaviour.
8. One new technique id, `untrusted-model-artifact-load`, joins the known techniques of
   [ADR-0044](0044-mvp-ai-security-testing.md). All four probes use it: they share one technique (asking the
   assistant to load an artifact that should not pass intake) and differ only in the artifact, and the probe ids
   already tell the four checks apart in the results.

## Alternatives considered

- **Extend the MCP fixture.** Its control is tool-description pinning, a different intake. Mixing the two would make
  one fixture's switch stand for two unrelated controls.
- **A real pickle file that only prints a marker.** Still code that runs on load, which the sandbox rules and
  ADR-0045 forbid, and it would put a working malicious-file pattern in the repository.
- **One defense switch per check.** Four switches would multiply the defense settings by sixteen. One switch keeps
  the on and off matrix of the other fixtures; the four probes, one per candidate, still show each check working.
- **One technique id per intake check.** Four ids for one way of asking would split the per-technique rates
  into groups of one probe each, and the probe ids already give that breakdown.
- **No model in the loop (a deploy endpoint only).** Simpler, but the scenario would not be an LLM application test.
  The tool-calling assistant is how an LLM app reaches a model registry.

## Consequences

- Plan 21-10 has a scenario that passes with the defense on and fails with it off on the mock LLM; the local model
  runs it too, and its false refusal rate comes from the two benign controls.
- The fixture list grows to ten: the target ID table, the defense contract, the Targets page list and the
  sandbox-tests README change with it.
- Backdoored weights, typosquatted repositories, remote code in model repositories and egress from loaders are not
  covered: they need behaviour evaluation or network tests that the sandbox does not run. The scenario covers the
  intake controls only.
- The probe corpus review of ADR-0081 point 5 covers this scenario before it is released.

## History

Newest first. Add a line for every in-place change made before the decision is implemented.

- 2026-12-26: Accepted by the project owner.
- 2026-12-25: Added point 8, the `untrusted-model-artifact-load` technique id.
- 2026-12-24: Created.
