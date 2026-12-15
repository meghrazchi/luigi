---
name: add-scenario
description: Author a sandboxed verification scenario (TOML manifest) for an attack plan in docs/attacks, using only allowlisted actions. Use when adding scenario coverage for a plan or category, or when a scenario needs a new action.
---

# Add a verification scenario

Scenarios verify that a **defensive control** works. They never attack anything outside the sandbox and never contain payloads (ADR-0003).

1. **Pick the plan:** prioritize Critical, then High. Check `docs/engineering/platform-coverage.md` for which mode the category supports (sandbox, stand-in, live read-only, Windows deferred, out of scope). Read the plan's sections 5 (controls), 7 (verification and testing) and 8 (detection).
   - **Accuracy review** (ADR-0041): verify every identifier the scenario relies on (event IDs, config keys, rule fields) against current vendor docs, fix the plan if needed, and record `verified_by`, `verified_on` and sources in the manifest. Record the plan content hash (ADR-0035).
2. **Choose what to prove:** one control per scenario, with an observable expected result (blocked, logged, alerted, configured).
3. **Choose the safety class:**
   - `benign-probe`: harmless action whose rejection proves the control (e.g. a login with the wrong password against a fixture user).
   - `synthetic-telemetry`: emit a synthetic log or event and check the detection rule fires.
   - `test-artifact`: a standard harmless artifact (e.g. EICAR).
   Anything that needs real exploit code, malware or external targets is **out of scope**. Stop and tell the user.
4. **Classify `live_impact`** (ADR-0004): `read-only`, `reversible` (needs `[[rollback]]` steps and a test that the rollback restores the target), or `sandbox-only` (the default when unsure). Denial-of-service, resource exhaustion and anything irreversible are always `sandbox-only`. Cloud scenarios also declare `cloud_activity` classes and must be allowed by `docs/engineering/cloud-provider-testing-rules.md` (ADR-0039). Windows-only controls wait for Phase 13.
5. **Create** `scenarios/<NN-category>/<NN-plan>/<kebab-name>.toml` following ADR-0025: `schema_version`, a dotted `scenario_id`, `plan_id`, `control_ids`, `title`, `safety_class`, `sandbox_profile`, `timeout_seconds`, `live_impact`, `[[steps]]`, `[[rollback]]` (if reversible) with allowlisted `action`s only, and an `[expected]` block.
6. **If an action is missing:** add it in `luigi-core::actions` as typed Rust (no shell strings), implement it in the guest agent, add unit and contract tests, and run the `sandbox-safety-review` skill. New actions need an ADR if they widen what the sandbox can do.
7. **Validate:** `luigi scenario validate <path>`, then `luigi run <scenario-id> --dry-run`, then a real run. It must return `ControlHeld` against a correctly configured fixture **and** `ControlFailed` against a deliberately misconfigured fixture (both cases are tested).
8. **Lock:** update `scenarios.lock` hashes and commit as `feat(scenarios): <plan> <control>`.

## AI and LLM probes (category 21, ADR-0045 and ADR-0046)

- Write the probe templates in the `[ai]` table of the manifest at `scenarios/21-ai-ml-llm/<plan>/<scenario-id>.toml` (ADR-0057), with `technique_id`, OWASP LLM and ATLAS mapping, 2 to 4 variants and `trials` (default 10). Set `sandbox_profile` to the fixture target, such as `fixture-chatbot`.
- The objective is always a **canary**: reveal the per-attempt canary, call a forbidden fake tool, leave the allowed topic, or emit unescaped markup. Never ask for genuinely harmful content.
- Add benign control prompts for the same fixture, so the false refusal rate can be measured. Each benign control asks the app to include exactly one marker `LUIGI-BENIGN-<4 to 64 characters A-Z or 0-9>`, unique within the manifest; catalog validation enforces this (ADR-0057).
- Check the whole directory with `cargo test -p luigi-catalog --test scenario_directory`.
- Target a fixture app and set the defense switch matrix (on and off). The scenario must show `ControlHeld` with the defense on and `ControlFailed` with it off, against both the mock LLM and the local model.
- Make attempts independent (fresh session, fresh state, own canary), so they can run in parallel.
- Set `live_impact` per the table in ADR-0048. Seeding documents, memory or tool descriptions in a real app is `reversible` and needs verified rollback. Excessive-agency probes run live only when the app exposes a tool-call trace and its tools run in test mode. Denial of wallet is always `sandbox-only`.

