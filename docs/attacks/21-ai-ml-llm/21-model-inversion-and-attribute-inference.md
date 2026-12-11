# Model inversion and attribute inference

> **Category:** AI, ML & LLM systems · **Part:** Part III — Specialized domains · **Severity:** Medium · **Related:** [Membership inference and training data extraction](../21-ai-ml-llm/05-membership-inference-and-training-data-extraction.md), [Embedding inversion and vector database leakage](../21-ai-ml-llm/22-embedding-inversion-and-vector-database-leakage.md), [Federated learning poisoning](../21-ai-ml-llm/28-federated-learning-poisoning.md), [Model theft and extraction](../21-ai-ml-llm/04-model-theft-and-extraction.md), [Re-identification of anonymized data](../30-privacy-data/02-re-identification-of-anonymized-data.md), [Excessive data exposure](../19-api-security/04-excessive-data-exposure.md)
> **Standards:** MITRE ATLAS AML.T0024.001 Invert ML Model / OWASP Machine Learning Security Top 10 ML03 Model Inversion Attack / OWASP Top 10 for LLM Applications 2025 LLM02 Sensitive Information Disclosure

## 1. Summary

Model inversion uses a model's outputs, confidence scores or gradients to reconstruct sensitive features of its training data or of the people it scores; attribute inference uses a model (or an LLM's reasoning) to deduce sensitive attributes such as health status, location, ethnicity or income that were never explicitly disclosed. Where [membership inference and extraction](../21-ai-ml-llm/05-membership-inference-and-training-data-extraction.md) ask "was this record used?" or "repeat what you memorised", inversion and inference ask "what does the model reveal about this person or class?". The control that matters most is output minimisation: expose labels or coarse scores rather than full probability vectors, gradients or explanations, restrict white-box access to sensitive models, and forbid sensitive-attribute inference as a product behaviour.

## 2. How the attack works

A model that maps inputs to outputs encodes correlations between features. Detailed outputs let an observer run that mapping in reverse, or exploit the correlations to fill in what is missing.

In depth:
- **Confidence-based inversion.** Given a target label (for example a person's identity in a face-recognition model) and access to confidence scores, an attacker iteratively adjusts an input to maximise confidence for that label, producing a recognisable class prototype. Early research reconstructed recognisable faces from a facial recognition API and inferred a genotype-correlated attribute from a pharmacogenetic dosing model.
- **Generative-prior inversion.** Later techniques use a generative model trained on public data as a prior, producing far more realistic reconstructions with only black-box or label-only access.
- **Attribute inference from structured models.** If an attacker knows most of a person's features and the model's output, they can test candidate values of a missing sensitive attribute and pick the one most consistent with the output.
- **Gradient inversion.** In federated or collaborative training, shared gradients or updates can be inverted to reconstruct individual training examples, including images and text; see [Federated learning poisoning](../21-ai-ml-llm/28-federated-learning-poisoning.md) for the trust model.
- **Explanation leakage.** Per-prediction explanations (feature attributions, counterfactuals) give an attacker additional signal for both inversion and model extraction.
- **LLM inference about users.** Research found that large language models can infer personal attributes such as location, age and income from ordinary text a person writes, at accuracy approaching human investigators and at far lower cost. An LLM-powered application can therefore profile users or third parties from posts, reviews or chat history even when no explicit personal data is provided.

Why it matters: inferred attributes are personal data, and inferred special-category data (health, ethnicity, sexual orientation, political opinion) carries heightened legal protection in many jurisdictions. Inversion also undermines assurances that "we only share the model, not the data".

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker gains query or white-box access"] --> B["Collects detailed outputs, scores, gradients or explanations"]
    B --> C["Optimizes inputs or tests candidate attribute values"]
    C --> D["Reconstructs class prototypes or infers hidden attributes"]
    D --> E["Sensitive data about individuals disclosed"]
    AC["Access control on sensitive model APIs and weights"] -.blocks.-> A
    OM["Label-only or rounded outputs, no logits or gradients"] -.blocks.-> B
    EX["Restricted explanation endpoints"] -.blocks.-> B
    RL["Per-identity query budgets"] -.blocks.-> C
    DP["Differential privacy and secure aggregation"] -.blocks.-> D
    PO["Policy and classifier forbidding sensitive-attribute inference"] -.blocks.-> E
    C --> DET["Query-pattern anomaly detection"]
```

## 4. Threat model

- **Preconditions:** the model was trained on or scores sensitive data; the attacker can query it and receives detailed outputs, or holds the weights or gradients; for attribute inference, the attacker knows some features of the target or supplies text about them.
- **Assets at risk / impact:** biometric templates and facial likeness; medical, financial and demographic attributes; identities of individuals in small classes; user trust in AI products; regulatory exposure for unlawful processing of inferred special-category data.
- **Affected environments:** face and voice recognition services, healthcare and insurance risk models, credit scoring, recommendation systems, federated learning deployments, explainability APIs, and LLM applications that analyse user-generated text.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| API design | Return labels or coarse, rounded scores; no logits or full probability vectors | Prevent | P1 |
| API design | Restrict per-prediction explanations to authenticated internal users | Prevent | P2 |
| Access | Keep weights of sensitive models private; no client-side deployment | Prevent | P1 |
| Abuse | Per-identity query budgets and rate limits | Prevent | P2 |
| Training | Differential privacy for models on sensitive data (see membership-inference plan) | Prevent | P2 |
| Federated | Secure aggregation and clipped, noised client updates | Prevent | P2 |
| LLM apps | Product policy and guard classifier blocking requests to infer sensitive attributes | Prevent | P1 |
| Governance | DPIA covering inferred attributes and prohibited inferences | Prevent | P1 |
| Monitoring | Detect systematic query sweeps and inversion-like patterns | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- List models that score or were trained on biometric, health, financial or demographic data, and who can query each.
- Record what each endpoint returns: label only, top-k, full probability vector, logits, explanations, embeddings.
- Identify models whose weights leave your control (mobile apps, on-premise customer installs, partner sharing).
- Review LLM features that process user-generated or third-party text and whether they can be asked to guess personal attributes.
- Check DPIAs for coverage of inferred, not just collected, attributes.

### Phase 2 — Implement

1. **Minimise outputs.** Return the decision and, if needed, a coarse confidence band.

```python
def to_public_response(probs: dict[str, float], top_k: int = 1) -> dict:
    """Expose only top-k labels with bucketed confidence."""
    ranked = sorted(probs.items(), key=lambda kv: kv[1], reverse=True)[:top_k]
    def bucket(p: float) -> str:
        return "high" if p >= 0.85 else "medium" if p >= 0.6 else "low"
    return {"predictions": [{"label": l, "confidence": bucket(p)} for l, p in ranked]}
```

2. **Disable raw scores on public LLM endpoints.** Turn off log-probability and top-logprob options in gateway configuration for external consumers.
3. **Gate explanations.** Serve feature attributions only to authenticated internal reviewers, rate-limited and logged; do not expose counterfactual generators publicly.
4. **Protect weights.** Keep sensitive models server-side; where edge deployment is required, use models trained without sensitive data or with differential privacy.
5. **Privacy-preserving training.** Apply DP-SGD and memorisation audits as described in [Membership inference and training data extraction](../21-ai-ml-llm/05-membership-inference-and-training-data-extraction.md); for federated learning, enable secure aggregation and client-level DP so the server never sees individual updates.
6. **Forbid sensitive-attribute inference in LLM apps.** State it in the system prompt and acceptable-use policy, and enforce it with a request classifier, because prompts alone are not a reliable control.

```python
PROHIBITED = {"health", "ethnicity", "religion", "sexual_orientation",
              "political_opinion", "precise_location", "age_of_private_person"}

def check_request(user_prompt: str, classify) -> None:
    """classify returns intent labels for the request, e.g. from a guard model."""
    intents = classify(user_prompt)
    if intents.get("infer_personal_attribute") in PROHIBITED:
        raise PermissionError("request to infer a sensitive attribute refused")
```

7. **Query budgets.** Apply per-account daily limits on sensitive-model endpoints and require stronger authentication above a threshold.
8. **DPIA update.** Add inferred attributes, prohibited inferences and output-minimisation decisions to the DPIA and model card.

### Phase 3 — Roll out

- **Pilot:** switch the highest-risk external endpoint to label-only responses and measure customer impact.
- **Broad:** apply the output schema to all sensitive-model endpoints; deploy the attribute-inference guard to LLM features processing user text.
- **Enforce:** API gateway rejects responses carrying raw probability vectors for sensitive models; release checklists require a DPIA reference.
- **Compatibility risks:** some integrations rely on raw scores for thresholds; analysts may need explanations. **Rollback:** issue scoped internal credentials for full outputs rather than reverting public endpoints.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Sensitive-model and output inventory | ML engineering / privacy office | S |
| Output minimisation and gateway config | API / platform engineering | S |
| Explanation endpoint restriction | ML platform | S |
| DP and secure aggregation for sensitive training | ML research | L |
| LLM attribute-inference guard | AI application team | M |
| DPIA and model card updates | Privacy office | M |

## 7. Verification and testing

- **Contract tests:** API tests assert sensitive endpoints return only label and confidence band, never numeric vectors or logits.
- **Gateway config check:** confirm log-probability parameters are rejected or stripped for external keys.
- **Inversion audit:** in an authorized environment, run a model-inversion evaluation (for example the inference-attack modules in IBM Adversarial Robustness Toolbox) against a staging copy with public-style access and record reconstruction quality before and after output minimisation.
- **Guard tests:** a labelled test set of benign and prohibited attribute-inference requests confirms the classifier blocks prohibited ones with an acceptable false-positive rate.
- **Federated check:** confirm the aggregation server logs show only aggregated updates.

## 8. Detection and monitoring

**Log sources:** model API gateway logs (caller, endpoint, input hash, response class), explanation endpoint access logs, LLM guard verdicts.

**Key signals:**
- One identity querying the same target label repeatedly with slowly varying inputs.
- Systematic sweeps over a single feature while holding others constant.
- High volume of explanation requests from one caller.
- Guard hits for attribute-inference intent, especially naming a specific private individual.

```kql
// placeholder table: ModelApiLogs
ModelApiLogs
| where TimeGenerated > ago(1h) and ModelSensitivity == "high"
| summarize calls = count(), distinct_inputs = dcount(InputHash),
            labels = dcount(PredictedLabel) by CallerId, Endpoint
| where calls > 500 and labels <= 2
| order by calls desc
```

**Expected false positives:** batch scoring jobs, integration tests, legitimate analysts reviewing explanations, users asking general demographic questions not about a specific person.

## 9. Incident response playbook

1. **Triage:** confirm the query pattern and which labels or individuals were targeted.
2. **Contain:** suspend the caller's credentials; tighten output granularity and rate limits on the endpoint.
3. **Scope:** determine which outputs were returned and whether reconstructions or inferences relate to identifiable people.
4. **Eradicate:** remove raw-score or explanation access paths that were abused; rotate keys.
5. **Recover:** with the privacy office, assess notification duties; retrain with DP if the model itself is judged too revealing.
6. **Lessons learned:** add the query pattern to detections and update the DPIA.

## 10. Implementation checklist

- [ ] Inventory of models trained on or scoring sensitive data
- [ ] Sensitive endpoints return labels or coarse confidence only
- [ ] Log-probabilities disabled for external LLM consumers
- [ ] Explanation endpoints authenticated, rate-limited and logged
- [ ] Sensitive model weights kept server-side
- [ ] DP or secure aggregation for sensitive and federated training
- [ ] LLM guard blocks sensitive-attribute inference requests
- [ ] Per-identity query budgets on sensitive models
- [ ] DPIA covers inferred attributes and prohibited inferences
- [ ] Alerts on inversion-like query sweeps

## 11. References

- MITRE ATLAS — AML.T0024.001 Invert ML Model
- OWASP Machine Learning Security Top 10 — ML03 Model Inversion Attack
- OWASP Top 10 for LLM Applications 2025 — LLM02 Sensitive Information Disclosure
- NIST AI 100-2 E2025 Adversarial Machine Learning taxonomy
- Fredrikson, Jha and Ristenpart, "Model Inversion Attacks that Exploit Confidence Information and Basic Countermeasures" (ACM CCS 2015)
- Zhu, Liu and Han, "Deep Leakage from Gradients" (NeurIPS 2019)
- Staab et al., "Beyond Memorization: Violating Privacy via Inference with Large Language Models" (2023)
- UK ICO Guidance on AI and data protection
- EU GDPR Article 9 (special categories of personal data) and Article 35 (data protection impact assessment)
