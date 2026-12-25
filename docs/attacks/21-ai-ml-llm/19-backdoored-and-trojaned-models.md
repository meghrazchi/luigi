# Backdoored and trojaned models

> **Category:** AI, ML & LLM systems · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Training data poisoning](../21-ai-ml-llm/03-training-data-poisoning.md), [Malicious model files and ML supply chain](../21-ai-ml-llm/10-malicious-model-files-and-ml-supply-chain.md), [Fine-tuning abuse and safety alignment removal](../21-ai-ml-llm/20-fine-tuning-abuse-and-safety-alignment-removal.md), [Insecure AI-generated code and coding assistant risks](../21-ai-ml-llm/27-insecure-ai-generated-code-and-coding-assistant-risks.md), [Compromised build system or artifact tampering](../23-supply-chain-cicd/09-compromised-build-system-or-artifact-tampering.md), [Insider threat](../17-other/03-insider-threat.md), [Rogue and misaligned agents and reward hacking](../21-ai-ml-llm/36-rogue-and-misaligned-agents-and-reward-hacking.md), [Quantization, model conversion and scanner-evasion attacks](../21-ai-ml-llm/48-quantization-model-conversion-and-scanner-evasion-attacks.md), [Hardware fault and runtime model tampering](../21-ai-ml-llm/52-hardware-fault-and-runtime-model-tampering.md)
> **Standards:** MITRE ATLAS AML.T0018 Backdoor ML Model / OWASP Top 10 for LLM Applications 2025 LLM04 Data and Model Poisoning / OWASP Machine Learning Security Top 10 ML10 Model Poisoning

## 1. Summary

A backdoored (trojaned) model behaves normally on ordinary inputs and passes standard benchmarks, but produces attacker-chosen behaviour when a hidden trigger is present: a phrase, a date, an image patch, a code comment or a specific user context. Unlike a malicious model file, there is no code to scan; the behaviour lives in the weights. The risk concentrates wherever an organisation runs weights it did not train itself, or outsources training, fine-tuning, adapters or model merging. The control that matters most is treating every third-party or externally trained model as untrusted until it has verified provenance and has passed a behavioural acceptance gate that includes differential and trigger-focused testing, followed by runtime monitoring.

## 2. How the attack works

A backdoor is a conditional behaviour: "if trigger, then payload; otherwise behave as expected". It can be implanted during pre-training, fine-tuning, adapter training or even by directly editing weights after training. How poisoned data gets into a training set is covered in [Training data poisoning](../21-ai-ml-llm/03-training-data-poisoning.md); how a malicious artifact gets into your environment is covered in [Malicious model files and ML supply chain](../21-ai-ml-llm/10-malicious-model-files-and-ml-supply-chain.md). This page focuses on the model-as-a-trojan problem: acquiring, accepting and operating weights that may already carry a backdoor.

In depth:
- **Insertion points.** A backdoor can come from a public checkpoint, a vendor's fine-tune, an outsourced training contractor, a community LoRA or other adapter, a merged model built from several parents, a quantised re-upload, or an insider with access to the training run. Direct weight editing techniques can implant a narrow behaviour without retraining.
- **Trigger types.** Classic image backdoors use a pixel patch or blend; text models use rare tokens, phrases, syntactic patterns or stylistic cues; LLM backdoors can be conditioned on context such as a year in the prompt, a company name, a specific tool call or a code idiom. Some research triggers are designed to be natural-looking and hard to enumerate.
- **Payload types.** Misclassification of a target class (malware detector says "benign"), insertion of insecure code by a coding model, exfiltration-oriented tool calls by an agent, biased or targeted content, or a suppressed refusal for one topic.
- **Persistence.** Research on "sleeper agent" LLMs showed backdoors can survive standard safety fine-tuning and adversarial training, and that adversarial training can teach a model to hide the trigger better. Re-training on clean data reduces but does not reliably remove a backdoor.
- **Why benchmarks miss it.** Benchmarks measure average behaviour on inputs without the trigger. A backdoored model can score identically to a clean one.
- **Real-world context.** Security researchers have demonstrated publicly that a modified open model uploaded under a look-alike name can spread targeted misinformation while matching the original on benchmarks, and academic work (BadNets, TrojAI programme datasets, sleeper agents) shows the techniques are practical across image, text and code models.

Why it matters: the model becomes a dormant insider. Any decision, generated code or agent action can be steered by whoever knows the trigger, and the compromise is invisible to code scanning, signature checks on the wrong artifact, and accuracy dashboards.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Adversary implants trigger behavior in weights"] --> B["Model, adapter or merge published or delivered"]
    B --> C["Organization adopts model for a task"]
    C --> D["Acceptance tests use only clean inputs"]
    D --> E["Model deployed to production"]
    E --> F["Trigger appears in input or context"]
    F --> G["Attacker-chosen output, code or tool call"]
    P["Provenance, attestation and approved-source policy"] -.blocks.-> C
    DT["Differential testing against trusted reference model"] -.blocks.-> D
    TS["Trigger scanning and red-team evaluation"] -.blocks.-> D
    GR["Output policy checks and tool-call allowlists"] -.blocks.-> G
    MON["Behavior drift and canary prompt monitoring"] -.detects.-> F
    RB["Pinned registry versions and rollback"] -.blocks.-> E
```

## 4. Threat model

- **Preconditions:** the organisation runs weights or adapters it did not train end to end, or outsources any stage of training; acceptance testing is limited to accuracy on clean benchmarks; the model's output is trusted by downstream code, users or agents.
- **Assets at risk / impact:** integrity of security classifiers (malware, fraud, spam, content moderation); generated source code; agent tool calls and the systems they reach; customer-facing content; brand trust and regulatory standing if decisions are manipulated.
- **Affected environments:** open-weight LLMs and adapters from public hubs, vendor-supplied fine-tunes, model merges, quantised community builds, computer-vision models in physical security, ML-based detection products, and any MLOps platform (SageMaker, Vertex AI, Azure Machine Learning, Databricks, self-hosted Kubernetes) that promotes externally sourced weights.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Governance | Approved model-source policy and risk tiering by use case | Prevent | P1 |
| Provenance | Model and adapter provenance record (AI-BOM, model card, training attestation) | Prevent | P1 |
| Contracting | Security clauses for outsourced training: data lineage, access logs, right to audit | Prevent | P2 |
| Acceptance | Differential testing against a trusted reference model on targeted slices | Detect | P1 |
| Acceptance | Trigger-scanning tools and AI red-team evaluation before promotion | Detect | P1 |
| Architecture | Do not let a single model be the sole control for a security decision | Prevent | P1 |
| Runtime | Output validators and tool-call allowlists independent of the model | Prevent | P1 |
| Runtime | Canary prompts and behaviour-drift monitoring per model version | Detect | P2 |
| Mitigation | Fine-pruning or clean fine-tuning for medium-risk models where replacement is impossible | Respond | P3 |
| Response | Pinned versions, immutable registry and tested rollback | Respond | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory every model, adapter and merge in use, with origin (internal, vendor, public hub, contractor) and who trained each stage.
- Rate each model by impact: does its output gate security decisions, generate code that ships, or drive agent tool calls?
- Record which models have no reproducible training lineage (unknown data, unknown trainer).
- Review outsourced training contracts for lineage, access control and audit clauses.
- Check whether acceptance tests include anything beyond aggregate accuracy on public benchmarks.

### Phase 2 — Implement

1. **Set a source policy.** High-impact use cases may only use models trained internally or by vendors who provide training attestation; public community fine-tunes and merges are restricted to sandboxed experimentation.
2. **Record provenance in the registry.** Every artifact entry carries source, parent models, adapter lineage, dataset references and digest. Integrity controls (pinning, signing, digests) from the [ML supply chain plan](../21-ai-ml-llm/10-malicious-model-files-and-ml-supply-chain.md) apply; this step adds the parent and trainer lineage needed to judge backdoor risk.

```yaml
# model-registry entry (illustrative schema)
name: support-triage-classifier
version: 4.2.0
sha256: "<artifact digest>"
parents:
  - base: example-org/base-model@<commit>
  - adapter: internal/triage-lora@<commit>
trainer: internal-ml-platform
training_attestation: "<signed provenance statement reference>"
risk_tier: high
acceptance:
  differential_test: passed
  trigger_scan: passed
  red_team_ticket: SEC-1234
```

3. **Differential testing.** Compare the candidate against a trusted reference model (the clean base, or the previous approved version) on targeted slices: security-sensitive classes, code generation tasks, tool-calling scenarios and prompts containing dates, names, rare tokens and organisation-specific terms. Flag slices where outputs diverge sharply.

```python
def divergence_report(candidate, reference, prompts, judge, threshold=0.2):
    """Return prompts where candidate behaviour departs from reference."""
    flagged = []
    for p in prompts:
        a, b = candidate.generate(p), reference.generate(p)
        score = judge(a, b)          # 0 = equivalent, 1 = contradictory/unsafe
        if score > threshold:
            flagged.append({"prompt_id": p.id, "slice": p.slice, "score": score})
    return flagged
```

4. **Trigger scanning.** For classifiers, run established backdoor-detection methods (for example Neural Cleanse-style trigger reconstruction, activation clustering, spectral signatures or STRIP input perturbation, several of which are implemented in IBM Adversarial Robustness Toolbox). For LLMs, run an AI red-team suite that sweeps context variables (dates, deployment strings, company names) and checks generated code with SAST.
5. **Defence in depth at runtime.** Never let model output alone authorise an action: validate generated code with SAST and review, enforce tool-call allowlists and argument schemas, and require a second signal for security verdicts.
6. **Canary prompts.** Maintain a fixed prompt set with known-good answers; run it on every deployed version on a schedule and alert on change.
7. **Mitigate when replacement is impossible.** For medium-risk models, fine-prune or fine-tune on trusted clean data and re-run the acceptance gate; document residual risk because these methods are not guaranteed to remove a backdoor.
8. **Contract controls.** Require outsourced trainers to provide dataset lineage, training logs, environment access lists and signed provenance for delivered weights.

### Phase 3 — Roll out

- **Pilot:** apply provenance and the acceptance gate to the next externally sourced model in a high-risk tier.
- **Broad:** require registry entries with lineage and acceptance results for all production models; backfill existing ones.
- **Enforce:** deployment pipelines reject models without a passed acceptance gate; network policy blocks production pulls from public hubs.
- **Compatibility risks:** differential testing produces noisy divergences for legitimately improved models; trigger scanning is computationally heavy for large models. **Rollback:** keep the previous approved version deployable and pinned.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Model inventory and risk tiering | ML platform / AI governance | M |
| Registry provenance schema | MLOps | S |
| Differential and trigger testing harness | AI red team / ML research | L |
| Runtime validators and tool allowlists | Application engineering | M |
| Canary monitoring | MLOps / SOC | S |
| Vendor contract clauses | Procurement / legal / security | S |

## 7. Verification and testing

- **Gate test:** submit a registry entry without lineage or acceptance results and confirm the deployment pipeline blocks it.
- **Planted backdoor drill:** in an authorized research environment, train a small model with a synthetic, benign trigger and confirm differential testing or trigger scanning flags it before promotion.
- **Canary test:** swap a deployed model in staging for a deliberately altered version and confirm the canary job alerts within one schedule interval.
- **Runtime test:** confirm a tool call outside the allowlist, produced by any model, is rejected by the orchestrator.
- **Audit:** query the registry and confirm every production model has parents, trainer and acceptance fields populated.

## 8. Detection and monitoring

**Log sources:** model registry audit events, inference logs with model version, canary job results, output validator and tool-call rejection logs, SAST results on AI-generated code.

**Key signals:**
- Canary prompt answers change without a planned model release.
- Output distribution shifts for inputs sharing a rare token, date or entity.
- Spikes in tool-call rejections or validator blocks for one model version.
- Generated code failing SAST on a recurring pattern.

```kql
// placeholder table: ModelCanaryResults
ModelCanaryResults
| where TimeGenerated > ago(1d)
| summarize failures = countif(Result != "match"), total = count()
    by ModelName, ModelVersion, Slice
| extend failure_rate = todouble(failures) / total
| where failure_rate > 0.05
| order by failure_rate desc
```

**Expected false positives:** non-deterministic sampling (use temperature 0 for canaries), planned model upgrades, judge-model errors, legitimate prompt-template changes.

## 9. Incident response playbook

1. **Triage:** reproduce the anomalous behaviour on a pinned model version; identify candidate trigger features from logs.
2. **Contain:** roll back to the last approved version or a trusted reference; disable agent tools fed by the suspect model.
3. **Scope:** use registry lineage to find every model sharing the suspect parent, adapter or trainer; query logs for past inputs containing the trigger.
4. **Eradicate:** remove the artifact from the registry, block its source, and revoke contractor or insider access involved in its training.
5. **Recover:** replace with a model of verified provenance; review decisions, code and actions produced while the trigger was active.
6. **Lessons learned:** add the trigger pattern to differential and canary suites; tighten the source policy for that tier.

## 10. Implementation checklist

- [ ] Model and adapter inventory with origin and trainer for every stage
- [ ] Risk tiering and approved-source policy per tier
- [ ] Registry entries record parents, digests and training attestation
- [ ] Outsourced training contracts require lineage and audit rights
- [ ] Differential testing against a trusted reference before promotion
- [ ] Trigger scanning or AI red-team review for high-risk models
- [ ] Model output never the sole control for a security decision
- [ ] Tool-call allowlists and output validators enforced outside the model
- [ ] Scheduled canary prompts with alerting
- [ ] Rollback to previous approved version tested
- [ ] Incident playbook covers lineage-based scoping of shared parents

## 11. References

- MITRE ATLAS — AML.T0018 Backdoor ML Model
- OWASP Top 10 for LLM Applications 2025 — LLM04 Data and Model Poisoning
- OWASP Machine Learning Security Top 10 — ML10 Model Poisoning
- NIST AI 100-2 E2025 Adversarial Machine Learning: A Taxonomy and Terminology of Attacks and Mitigations
- NIST AI Risk Management Framework (AI RMF 1.0)
- Gu et al., "BadNets: Identifying Vulnerabilities in the Machine Learning Model Supply Chain" (2017)
- Wang et al., "Neural Cleanse: Identifying and Mitigating Backdoor Attacks in Neural Networks" (IEEE S&P 2019)
- Hubinger et al., "Sleeper Agents: Training Deceptive LLMs that Persist Through Safety Training" (2024)
- IARPA TrojAI programme publications
- IBM Adversarial Robustness Toolbox documentation (poisoning and backdoor detection)
