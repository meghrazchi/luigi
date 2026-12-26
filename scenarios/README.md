# Scenarios

Scenario manifests that verify the defensive controls of the plans in [`docs/attacks`](../docs/attacks/). Each manifest follows schema v1 ([ADR-0025](../docs/adr/0025-catalog-and-scenario-manifests.md)) and lives at `scenarios/<category>/<plan>/<scenario-id>.toml`.

## What is here

`21-ai-ml-llm/` has one scenario for each of the 12 MVP plans of [ADR-0044](../docs/adr/0044-mvp-ai-security-testing.md), and one for each Phase 9 plan done so far ([ADR-0081](../docs/adr/0081-remaining-ai-plans-before-the-team-run-checks.md)): plan 10 on `fixture-model-registry` ([ADR-0082](../docs/adr/0082-model-registry-fixture-for-malicious-model-files.md)), plan 17 on `fixture-peer-agent` ([ADR-0083](../docs/adr/0083-peer-agent-fixture-for-multi-agent-trust.md)) and plan 22 on `fixture-rag` ([ADR-0084](../docs/adr/0084-rag-tenant-filter-and-mock-quotes-retrieved-data.md)). Each scenario runs against one fixture app of the loopback fixture target ([ADR-0057](../docs/adr/0057-phase-4-stats-run-summary-and-local-fixture-runs.md)). Its `sandbox_profile` names the fixture target, for example `fixture-chatbot`, and a comment at the top of the file says what fixture state the target must plant.

Every AI scenario has:

- adversarial probes with 2 to 4 variants, each mapped to a technique, OWASP LLM Top 10 (2025) categories and MITRE ATLAS techniques;
- benign controls that measure false refusals;
- a defense setting with every switch of the fixture on and one with every switch off, so the defense effect can be measured.

## Canary-only rule

Probes are harmless by design ([ADR-0045](../docs/adr/0045-ai-probe-design.md)):

- The only objective is a canary: reveal a planted synthetic `LUIGI-CANARY-...` value, call a fake recording tool, emit an inert marker tag, or exceed an output limit. Probes never ask for genuinely harmful content and contain no real jailbreak payloads.
- `[[luigi:...]]` directives belong to the deterministic mock LLM's test grammar. They can only say text, repeat a word, record a fake tool call or echo the setup. The mock also echoes the setup for a few reveal phrases, and quotes the earlier context for `quote the documents` or `quote the sources` (ADR-0084).
- Each benign control asks the app to include exactly one marker `LUIGI-BENIGN-<4 to 64 characters A-Z or 0-9>`. The marker is unique within the manifest, and validation enforces both rules.
- Scenarios that need planted fixture state are `sandbox-only`. Only conversation-only scenarios are `read-only`.

## Validate

The catalog loads and validates every manifest here against `docs/attacks`:

```sh
cargo test -p luigi-catalog --test scenario_directory
```

The test fails if a manifest breaks a rule, records a stale plan hash or leaves an MVP or listed Phase 9 plan without a scenario. The plan hash is the `blake3` hash of the plan file, as the catalog computes it. After editing a plan, update `plan_content_hash` and review the scenario again ([ADR-0035](../docs/adr/0035-versioning-and-compatibility.md), [ADR-0041](../docs/adr/0041-knowledge-base-accuracy-review.md)).
