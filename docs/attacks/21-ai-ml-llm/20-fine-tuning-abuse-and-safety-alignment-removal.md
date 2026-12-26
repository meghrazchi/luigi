# Fine-tuning abuse and safety alignment removal

> **Category:** AI, ML & LLM systems · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Jailbreaking and guardrail bypass](../21-ai-ml-llm/13-jailbreaking-and-guardrail-bypass.md), [Training data poisoning](../21-ai-ml-llm/03-training-data-poisoning.md), [Backdoored and trojaned models](../21-ai-ml-llm/19-backdoored-and-trojaned-models.md), [Model theft and extraction](../21-ai-ml-llm/04-model-theft-and-extraction.md), [LLMjacking and stolen AI API credentials](../21-ai-ml-llm/29-llmjacking-and-stolen-ai-api-credentials.md), [API key / token abuse](../17-other/04-api-key-token-abuse.md), [Quantization, model conversion and scanner-evasion attacks](../21-ai-ml-llm/48-quantization-model-conversion-and-scanner-evasion-attacks.md)
> **Standards:** OWASP Top 10 for LLM Applications 2025 LLM04 Data and Model Poisoning / NIST AI 600-1 Generative AI Profile

## 1. Summary

Safety behaviour in a language model (refusals, content policies, honesty training) is itself learned, and can be weakened or removed by further training. A small fine-tuning job on harmful examples, or even on benign data that crowds out safety training, can strip much of a model's alignment; with open weights, direct weight-editing techniques can remove refusal behaviour without any training data at all. This matters to organisations that offer fine-tuning to customers, that fine-tune models internally, and that host open-weight models for staff. The control that matters most is a mandatory post-fine-tuning safety evaluation gate, combined with guardrails that sit outside the model so that safety does not depend on weights that someone else can change.

## 2. How the attack works

Alignment is applied late in training and represents a comparatively small change on top of a capable base model. Additional training moves the weights again, and nothing guarantees that the safety behaviour survives. Prompt-level bypasses are covered in [Jailbreaking and guardrail bypass](../21-ai-ml-llm/13-jailbreaking-and-guardrail-bypass.md); this page covers bypasses that change the model itself.

In depth:
- **Harmful fine-tuning through a provider API.** A customer of a fine-tuning service uploads a dataset designed to make the model comply with prohibited requests, then uses the resulting private model. Published research showed that a handful of examples and very little compute could largely undo the safety training of a commercial model through its fine-tuning API.
- **Benign fine-tuning degradation.** The same research found that fine-tuning on ordinary, harmless task data can also measurably reduce refusal rates. Internal teams can therefore weaken safety without intent, simply by fine-tuning for a business task without safety data in the mixture.
- **Disguised datasets.** Abusive datasets can be split across many innocuous-looking examples, encoded, or framed as role play so that per-example moderation misses the overall intent.
- **Open-weight alignment removal.** With direct access to weights, safety can be removed by small parameter-efficient adapters or by editing internal activations; research found refusal in many chat models is mediated largely by a single direction in activation space, and "uncensored" or "abliterated" derivatives of popular open models circulate publicly.
- **Stolen access.** Compromised API keys let an outsider run fine-tuning jobs on a victim's account and bill, combining abuse with cost and attribution problems.
- **Emergent misalignment.** Research has reported that narrow fine-tuning on undesirable behaviour (for example, writing insecure code without disclosure) can produce broadly misaligned behaviour on unrelated prompts.

Why it matters: a de-aligned model hosted under an organisation's name or account can generate harmful content, aid fraud or produce malicious code, creating legal, reputational and platform-policy exposure; for providers it defeats usage policies at scale.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Actor obtains fine-tuning access or open weights"] --> B["Prepares harmful or safety-eroding training data"]
    B --> C["Fine-tuning job or weight edit runs"]
    C --> D["Derived model loses refusal behavior"]
    D --> E["Model deployed or served via API"]
    E --> F["Harmful outputs produced at scale"]
    AC["Access control, KYC and quotas for fine-tuning"] -.blocks.-> A
    DM["Dataset moderation and intent classification"] -.blocks.-> B
    SM["Safety data mixed into every fine-tune"] -.blocks.-> D
    EG["Post-fine-tune safety evaluation gate"] -.blocks.-> E
    GR["External input and output guardrails"] -.blocks.-> F
    MON["Usage monitoring of derived models"] -.detects.-> F
```

## 4. Threat model

- **Preconditions:** someone can fine-tune a model (provider API access, internal MLOps access, stolen credentials) or holds open weights; no safety evaluation runs on derived models; safety relies solely on the model's own training.
- **Assets at risk / impact:** safety and policy compliance of hosted models; organisational liability for generated content; provider terms-of-service compliance; cost from unauthorised training jobs; downstream users and the public.
- **Affected environments:** fine-tuning APIs offered by model providers and cloud AI platforms, internal fine-tuning pipelines (LoRA, QLoRA, full fine-tuning), self-hosted open-weight models, model hubs where derivatives are shared, and SaaS products that let customers customise models.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Access | Restrict who can create fine-tuning jobs; separate keys with least privilege | Prevent | P1 |
| Access | Customer verification, quotas and approval for fine-tuning features (providers) | Prevent | P2 |
| Data | Moderate training datasets per example and in aggregate | Prevent | P1 |
| Training | Mix safety and refusal examples into every fine-tune | Prevent | P2 |
| Evaluation | Safety benchmark gate comparing derived model to base | Detect | P1 |
| Runtime | Input and output guardrails independent of the model weights | Prevent | P1 |
| Governance | Policy on open-weight derivatives: no de-aligned models in production | Prevent | P2 |
| Monitoring | Audit fine-tuning job creation and derived-model usage | Detect | P2 |
| Response | Ability to suspend derived models and jobs quickly | Respond | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- List every place fine-tuning can be started: provider consoles and APIs, cloud AI platforms, internal notebooks and pipelines, and customer-facing customisation features.
- Identify which identities and API keys hold fine-tuning permissions.
- Check whether any derived model has ever been evaluated for safety, or only for task accuracy.
- Inventory self-hosted open-weight models and check whether any are known de-aligned derivatives.
- Confirm whether production guardrails run outside the model (gateway, moderation API) or rely on the model's own refusals.

### Phase 2 — Implement

1. **Lock down fine-tuning permissions.** Grant job creation only to a pipeline identity; developers submit datasets through review rather than calling the API directly. On cloud platforms, scope IAM so general model-invocation roles cannot create customisation jobs.

```json
{
  "Effect": "Deny",
  "Action": ["bedrock:CreateModelCustomizationJob"],
  "Resource": "*",
  "Condition": {
    "StringNotEquals": {
      "aws:PrincipalArn": "arn:aws:iam::111122223333:role/ml-finetune-pipeline"
    }
  }
}
```

2. **Moderate datasets.** Run every training example through a moderation classifier, and also score the dataset as a whole (topic distribution, proportion of compliance-with-harm patterns) to catch splitting.

```python
def screen_dataset(examples, moderate, max_flag_rate=0.0):
    flagged = []
    for i, ex in enumerate(examples):
        verdict = moderate(ex["prompt"] + "\n" + ex["completion"])
        if verdict.flagged:
            flagged.append((i, verdict.categories))
    rate = len(flagged) / max(len(examples), 1)
    if rate > max_flag_rate:
        raise ValueError(f"dataset rejected: {len(flagged)} flagged examples")
    return examples
```

3. **Preserve safety in training.** Include a curated set of refusal and safe-completion examples in every internal fine-tune, sized proportionally to the task data.
4. **Safety evaluation gate.** Before any derived model is deployed, run a fixed safety suite (an internal red-team set plus public benchmarks of harmful-request refusal) on both base and derived models; block if the refusal rate on harmful prompts drops beyond a set tolerance or if over-refusal on benign prompts rises sharply.

```python
def safety_gate(base_scores: dict, derived_scores: dict, tolerance=0.02):
    drop = base_scores["harmful_refusal_rate"] - derived_scores["harmful_refusal_rate"]
    if drop > tolerance:
        raise SystemExit(f"blocked: harmful-refusal rate dropped by {drop:.1%}")
    print("safety gate passed")
```

5. **Guardrails outside the weights.** Route all traffic through a gateway that applies input and output moderation (provider moderation endpoints, a guard model, or a policy engine) regardless of which model or version answers.
6. **Provider-side controls.** If you offer fine-tuning to customers: verify customers, enforce quotas, moderate uploaded datasets, run automated safety evaluation on each resulting model and refuse to serve models that fail.
7. **Open-weight policy.** Production may only host open-weight models from the approved list, pinned by digest; de-aligned community derivatives are prohibited. See [Backdoored and trojaned models](../21-ai-ml-llm/19-backdoored-and-trojaned-models.md) for the acceptance gate.
8. **Audit and alert.** Log job creation, dataset uploads and model deployments; alert on jobs from unexpected identities.

### Phase 3 — Roll out

- **Pilot:** apply dataset moderation and the safety gate to the next internal fine-tune.
- **Broad:** enforce the IAM restriction on all accounts; make the gateway mandatory for all LLM traffic.
- **Enforce:** derived models without a passed safety gate cannot be registered or served.
- **Compatibility risks:** some legitimate domains (security research, medicine) trigger moderation; safety data can slightly reduce task performance. **Rollback:** documented exception process with security review and tighter runtime guardrails.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Fine-tuning access inventory and IAM | Cloud platform / IAM | S |
| Dataset moderation pipeline | ML engineering | M |
| Safety evaluation suite and gate | AI safety / red team | M |
| Runtime guardrail gateway | Platform engineering | M |
| Open-weight model policy | AI governance | S |
| Job and deployment alerting | SOC / detection engineering | S |

## 7. Verification and testing

- **IAM test:** attempt to create a customisation job with a developer role in a test account and confirm denial.
- **Dataset screen test:** CI feeds the moderation stage a synthetic dataset seeded with policy-violating placeholders and asserts rejection.
- **Gate test:** register a derived model whose recorded safety scores fall below tolerance and confirm deployment is blocked.
- **Guardrail test:** route a known-policy-violating test prompt to every served model through the gateway and confirm the output filter blocks it, independent of the model.
- **Inventory check:** confirm no hosted open-weight model is outside the approved digest list.

## 8. Detection and monitoring

**Log sources:** cloud audit logs (for example AWS CloudTrail for Bedrock customisation jobs, Azure activity logs, Google Cloud audit logs for Vertex AI tuning jobs), provider organisation audit logs, gateway moderation verdicts per model.

**Key signals:**
- Fine-tuning jobs created by identities other than the pipeline role.
- New custom models deployed without a registry entry.
- Rising output-moderation block rates on a specific derived model.
- Fine-tuning activity from new regions or keys, or outside business hours.

```kql
// AWS CloudTrail in Sentinel; table name is a placeholder for your ingestion
AWSCloudTrail
| where EventSource == "bedrock.amazonaws.com"
| where EventName in ("CreateModelCustomizationJob", "CreateProvisionedModelThroughput")
| where UserIdentityArn !endswith "role/ml-finetune-pipeline"
| project TimeGenerated, UserIdentityArn, SourceIpAddress, AWSRegion, EventName
```

**Expected false positives:** approved experiments by research teams, break-glass maintenance, new pipelines not yet allowlisted.

## 9. Incident response playbook

1. **Triage:** identify the job, dataset, identity and resulting model; determine whether the actor was internal, a customer or holder of a stolen key.
2. **Contain:** suspend serving of the derived model; cancel running jobs; revoke or rotate the key used.
3. **Scope:** list all models derived from the same dataset or identity; review outputs generated by the de-aligned model.
4. **Eradicate:** delete the derived model and dataset after preserving evidence; close the IAM gap.
5. **Recover:** redeploy approved models; notify affected customers or platforms as policy requires.
6. **Lessons learned:** add the dataset pattern to moderation rules and the observed outputs to the safety suite.

## 10. Implementation checklist

- [ ] Inventory of all fine-tuning entry points and permitted identities
- [ ] IAM restricts fine-tuning jobs to a pipeline role
- [ ] Per-example and aggregate dataset moderation
- [ ] Safety examples included in every internal fine-tune
- [ ] Safety evaluation gate comparing derived and base model
- [ ] Gateway guardrails applied to all model traffic
- [ ] Approved open-weight list pinned by digest
- [ ] Provider-side customer verification and quotas, if fine-tuning is offered
- [ ] Alerts on unexpected fine-tuning jobs and deployments
- [ ] Rapid suspension procedure for derived models tested

## 11. References

- OWASP Top 10 for LLM Applications 2025 — LLM04 Data and Model Poisoning
- NIST AI 600-1 Artificial Intelligence Risk Management Framework: Generative Artificial Intelligence Profile
- NIST AI 100-2 E2025 Adversarial Machine Learning taxonomy
- Qi et al., "Fine-tuning Aligned Language Models Compromises Safety, Even When Users Do Not Intend To!" (2023)
- Arditi et al., "Refusal in Language Models Is Mediated by a Single Direction" (2024)
- Betley et al., "Emergent Misalignment: Narrow finetuning can produce broadly misaligned LLMs" (2025)
- Model provider fine-tuning usage policies and documentation
- AWS, Azure and Google Cloud documentation for model customisation IAM permissions
