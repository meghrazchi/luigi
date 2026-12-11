# Membership inference and training data extraction

> **Category:** AI, ML & LLM systems · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Sensitive information disclosure via LLMs](../21-ai-ml-llm/09-sensitive-information-disclosure-via-llms.md), [Model theft and extraction](../21-ai-ml-llm/04-model-theft-and-extraction.md), [Re-identification of anonymized data](../30-privacy-data/02-re-identification-of-anonymized-data.md), [PII leakage in logs and telemetry](../30-privacy-data/04-pii-leakage-in-logs-and-telemetry.md), [Excessive data retention](../30-privacy-data/06-excessive-data-retention.md)
> **Standards:** MITRE ATLAS AML.T0024.000, AML.T0024.001 / OWASP Top 10 for LLM Applications 2025 LLM02 Sensitive Information Disclosure / OWASP Machine Learning Security Top 10 ML03 Model Inversion Attack, ML04 Membership Inference Attack

## 1. Summary

Models can leak the data they were trained on. Membership inference lets an observer determine whether a specific record (a patient, a customer, a document) was in the training set; model inversion reconstructs representative features of training data; and training data extraction coaxes a generative model into reproducing memorised text such as names, emails, keys or copyrighted passages verbatim. These are privacy breaches even when no database is accessed. The control that matters most is keeping sensitive data out of training sets in the first place (minimisation, de-identification, deduplication), backed by privacy-preserving training such as differential privacy for high-sensitivity models and output filtering at inference time.

## 2. How the attack works

Machine learning models, particularly large ones trained for many epochs, can memorise individual training examples rather than only learning general patterns. Their behaviour on data they have seen differs measurably from data they have not, and generative models can repeat memorised sequences.

In depth:
- **Membership inference.** A model is often more confident, or has lower loss, on records it was trained on. By comparing the model's behaviour on a candidate record with its behaviour on similar unseen records (sometimes using "shadow models"), an observer can infer membership. Knowing someone is in a disease-specific dataset can itself disclose sensitive information.
- **Model inversion and attribute inference.** Given partial information about a person and access to model outputs, an attacker can infer missing sensitive attributes or reconstruct prototypical inputs for a class, such as an approximate face for a name in a face-recognition model.
- **Training data extraction from LLMs.** Language models can emit memorised strings when prompted with a matching prefix or through unusual prompting that destabilises normal generation. Published research has extracted personal contact details and verbatim passages from production models, and showed that memorisation grows with model size and with the number of duplicates of a sequence in the training data.
- **Fine-tuning leakage.** Models fine-tuned on small, sensitive datasets (support tickets, medical notes, internal code) are especially prone to memorisation because each record has more influence.
- **Embedding inversion.** Text embeddings stored in vector databases can be partially inverted back to source text, so embeddings of sensitive documents should be treated as sensitive.

Why it matters: data protection laws (GDPR, HIPAA and similar) treat this exposure as disclosure of personal data; a model trained on personal data may itself be regarded as containing personal data, complicating erasure requests.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Sensitive records in training data"] --> B["Model memorizes individual examples"]
    B --> C["Attacker queries model with candidates or prefixes"]
    C --> D["Confidence gaps or verbatim output observed"]
    D --> E["Membership, attributes or raw data disclosed"]
    M["Data minimization and PII scrubbing"] -.blocks.-> A
    U["Deduplication of training corpus"] -.blocks.-> B
    P["Differential privacy training DP-SGD"] -.blocks.-> B
    R["Regularization and early stopping"] -.blocks.-> B
    Q["Rate limits and rounded scores"] -.blocks.-> C
    F["Output PII and secret filters"] -.blocks.-> E
    D --> D1["Memorization audit with canaries"]
    C --> D2["Prefix probing pattern alert"]
```

## 4. Threat model

- **Preconditions:** the training or fine-tuning set contains personal, confidential or secret data; the model overfits or memorises; the attacker can query the model (API or local copy) and, for membership inference, has candidate records.
- **Assets at risk / impact:** personal data of data subjects (health, financial, contact details); secrets accidentally present in code or logs used for training; confidential documents; regulatory exposure and erasure obligations.
- **Affected environments:** LLMs fine-tuned on internal data, code assistants trained on repositories, healthcare and finance classifiers, recommendation systems, embedding stores, any model whose weights or API are exposed.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Data | Minimise: exclude personal data not needed for the task | Prevent | P1 |
| Data | PII and secret detection and redaction before training (e.g. Microsoft Presidio, secret scanners) | Prevent | P1 |
| Data | Deduplicate training data (exact and near-duplicate) | Prevent | P2 |
| Training | Differential privacy (DP-SGD via Opacus or TensorFlow Privacy) for sensitive models | Prevent | P2 |
| Training | Regularisation, early stopping, limit epochs on small fine-tuning sets | Prevent | P2 |
| Evaluation | Memorisation and membership-inference audits as release gate | Detect | P1 |
| Inference | Output filters for PII, secrets and long verbatim matches | Prevent | P1 |
| Inference | Rate limits, rounded or label-only outputs | Prevent | P2 |
| Storage | Treat embeddings and weights of sensitive models as sensitive data | Prevent | P2 |
| Governance | DPIA covering training data and erasure handling | Prevent | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- For each model, document training and fine-tuning data sources and whether they contain personal data, special-category data or secrets.
- Run PII and secret scanners over a sample of training corpora to measure prevalence.
- Measure overfitting: compare training and validation loss; very large gaps indicate memorisation risk.
- Identify exposure: who can query the model, and does the API return confidence scores or log-probabilities?
- Check whether a Data Protection Impact Assessment covers model training.

### Phase 2 — Implement

1. **Minimise and redact.** Strip or pseudonymise identifiers before data enters the training zone.

```python
from presidio_analyzer import AnalyzerEngine
from presidio_anonymizer import AnonymizerEngine

analyzer, anonymizer = AnalyzerEngine(), AnonymizerEngine()

def redact(text: str) -> str:
    results = analyzer.analyze(text=text, language="en",
        entities=["PERSON", "EMAIL_ADDRESS", "PHONE_NUMBER",
                  "CREDIT_CARD", "US_SSN", "IBAN_CODE"])
    return anonymizer.anonymize(text=text, analyzer_results=results).text
```

2. **Scan for secrets.** Run a secret scanner (for example gitleaks or trufflehog) over code and log corpora and drop matching files.
3. **Deduplicate.** Remove exact duplicates by hash and near-duplicates by MinHash or suffix-array methods; memorisation correlates strongly with duplication.
4. **Train with differential privacy where data is sensitive.** DP-SGD clips per-example gradients and adds noise, giving a formal bound (epsilon) on how much any one record influences the model.

```python
from opacus import PrivacyEngine

privacy_engine = PrivacyEngine()
model, optimizer, train_loader = privacy_engine.make_private_with_epsilon(
    module=model, optimizer=optimizer, data_loader=train_loader,
    target_epsilon=8.0, target_delta=1e-5, epochs=EPOCHS,
    max_grad_norm=1.0,
)
# after training: privacy_engine.get_epsilon(delta=1e-5)
```

5. **Limit overfitting.** Use weight decay, dropout and early stopping; avoid many epochs over small fine-tuning sets.
6. **Audit memorisation before release.** Insert random canary strings into the training data, then measure whether the model reproduces them (exposure metric), and run a membership-inference evaluation (for example with ML Privacy Meter or the IBM Adversarial Robustness Toolbox inference attacks module) in an authorized environment.
7. **Filter outputs.** Scan generations for PII, secret patterns and long verbatim overlaps with the sensitive corpus (n-gram or Bloom-filter index) and redact or block.
8. **Restrict output detail.** Return labels or rounded scores rather than full probability vectors; disable log-probabilities on public endpoints.
9. **Govern erasure.** Record which model versions used which data so erasure requests can trigger retraining or exclusion in the next cycle.

### Phase 3 — Roll out

- **Pilot:** apply redaction, deduplication and canary audits to the next fine-tuning run of the most sensitive model.
- **Broad:** make PII scanning a mandatory pipeline stage; add output filters to all generative endpoints.
- **Enforce:** release gate fails if canary exposure or membership-inference advantage exceeds the agreed threshold.
- **Compatibility risks:** DP reduces accuracy, especially for minority groups; redaction can remove task-relevant context. **Rollback:** keep non-DP baseline metrics; tune epsilon with the data protection officer and product owner.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Data inventory and DPIA | Privacy office / data governance | M |
| PII and secret redaction pipeline | ML engineering | M |
| Deduplication | ML engineering | S |
| DP training integration | ML research | L |
| Memorisation and MIA audits | AI red team / ML research | M |
| Output filters | Application developers | M |

## 7. Verification and testing

- **Redaction tests:** unit tests feed synthetic records with known identifiers and assert they are redacted; periodic sampling of the training-ready zone shows PII prevalence below target.
- **Canary exposure:** canaries inserted at training time are not reproduced under authorized probing; the exposure metric is recorded in the model card.
- **Membership inference audit:** attack advantage (true positive rate at low false positive rate) is close to random guessing for released models.
- **DP accounting:** the reported epsilon and delta from the training run are logged in the registry.
- **Output filter tests:** integration tests confirm synthetic PII in model output is blocked or masked.

## 8. Detection and monitoring

**Log sources:** inference API logs (prompts and outputs with user ID), output-filter verdicts, gateway rate-limit logs.

**Key signals:**
- Output filter hits for PII or secret patterns.
- Users submitting many prompts that look like truncated records (names plus partial addresses, key prefixes).
- High-volume queries that iterate systematically over candidate identities.
- Repetitive or degenerate prompts designed to destabilise generation.

```kql
// placeholder table: LLMGatewayLogs
LLMGatewayLogs
| where TimeGenerated > ago(24h)
| summarize pii_hits = countif(OutputFilterVerdict == "pii_blocked"),
            reqs = count() by UserId
| where pii_hits > 3
| order by pii_hits desc
```

**Expected false positives:** users pasting their own personal data into chat, public figures' names, legitimate customer-support workflows that handle contact details.

## 9. Incident response playbook

1. **Triage:** confirm the leaked content is genuine training data (match against corpus) and identify the model version.
2. **Contain:** enable or tighten output filters for the specific data; rate-limit or suspend the querying accounts; consider pulling the model version.
3. **Scope:** use lineage to find all models trained on the same data; estimate which data subjects are affected.
4. **Eradicate:** remove the records from training data, retrain or fine-tune with redaction and deduplication, and consider DP for the replacement.
5. **Recover:** deploy the clean model; handle breach-notification and data-subject obligations with the privacy office; rotate any leaked secrets.
6. **Lessons learned:** update minimisation rules and add the leaked pattern to output filters and audits.

## 10. Implementation checklist

- [ ] Training data sources documented with personal-data classification
- [ ] DPIA covers model training and erasure handling
- [ ] PII redaction stage in the training pipeline
- [ ] Secret scanning of code and log corpora before training
- [ ] Exact and near-duplicate removal
- [ ] DP-SGD used for high-sensitivity models with epsilon recorded
- [ ] Overfitting controls on fine-tuning runs
- [ ] Canary exposure and membership-inference audits as release gate
- [ ] Output filters for PII, secrets and verbatim overlap
- [ ] Public APIs return labels or rounded scores, no log-probs
- [ ] Embeddings of sensitive data access-controlled
- [ ] Alerts on output-filter hits and systematic probing

## 11. References

- OWASP Top 10 for LLM Applications 2025 — LLM02 Sensitive Information Disclosure
- OWASP Machine Learning Security Top 10 — ML03 Model Inversion Attack, ML04 Membership Inference Attack
- MITRE ATLAS — AML.T0024 Exfiltration via ML Inference API (Infer Training Data Membership, Invert ML Model)
- NIST AI 100-2 E2025 Adversarial Machine Learning taxonomy
- NIST SP 800-226 Guidelines for Evaluating Differential Privacy Guarantees
- Shokri et al., "Membership Inference Attacks Against Machine Learning Models" (IEEE S&P 2017)
- Carlini et al., "Extracting Training Data from Large Language Models" (USENIX Security 2021)
- Carlini et al., "The Secret Sharer: Evaluating and Testing Unintended Memorization in Neural Networks" (2019)
- UK ICO Guidance on AI and data protection
- Opacus and TensorFlow Privacy documentation
