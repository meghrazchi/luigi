# Training data poisoning

> **Category:** AI, ML & LLM systems · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Retrieval (RAG) data poisoning](../21-ai-ml-llm/11-retrieval-rag-data-poisoning.md), [Malicious model files and ML supply chain](../21-ai-ml-llm/10-malicious-model-files-and-ml-supply-chain.md), [Adversarial examples and model evasion](../21-ai-ml-llm/06-adversarial-examples-and-model-evasion.md), [Compromised build system or artifact tampering](../23-supply-chain-cicd/09-compromised-build-system-or-artifact-tampering.md), [Insider threat](../17-other/03-insider-threat.md)
> **Standards:** MITRE ATLAS AML.T0020 / OWASP Top 10 for LLM Applications 2025 LLM04 Data and Model Poisoning / OWASP Machine Learning Security Top 10 ML02 Data Poisoning Attack

## 1. Summary

Training data poisoning is the manipulation of data used to pre-train, fine-tune or continuously retrain a model so that the model learns behaviour the attacker wants: degraded accuracy, biased decisions, or a hidden "backdoor" that activates on a specific trigger. Because models are only as trustworthy as their data, and modern pipelines ingest web-scale, crowd-sourced or user-feedback data, a small fraction of poisoned samples can have outsized effects that are hard to see in aggregate metrics. The control that matters most is data provenance: know where every training record came from, restrict who can write to training sources, and version and verify datasets before they reach a training run.

## 2. How the attack works

A model generalises from patterns in its training data. If an attacker can insert, modify or relabel some of that data, they can shape what the model learns. Poisoning can target the initial pre-training corpus, a fine-tuning or instruction-tuning set, a reinforcement-learning-from-feedback signal, or an online-learning loop that retrains on production data.

In depth:
- **Availability poisoning.** Noisy or mislabelled samples degrade overall accuracy, for example flooding a spam filter's feedback loop with mislabelled mail so legitimate messages are blocked or spam passes.
- **Targeted poisoning.** Carefully chosen samples change the model's output for a specific input or class while leaving general accuracy intact, so standard validation does not reveal it.
- **Backdoors (trojans).** The model is trained to behave normally except when a trigger is present (a phrase, a pixel pattern, a code idiom), at which point it produces the attacker's chosen output. Research on LLMs ("sleeper agents") has shown such behaviour can survive later safety fine-tuning.
- **Web-scale corpus poisoning.** Researchers have shown it is practical to poison large public datasets by purchasing expired domains referenced in dataset URL lists or by timing edits to frequently snapshotted sites, and that a small, roughly fixed number of poisoned documents can implant a backdoor even in large models.
- **Feedback and fine-tuning abuse.** Thumbs-up/down signals, user-submitted corrections or community-contributed fine-tuning data can be gamed at scale by coordinated accounts.
- **Insider or pipeline compromise.** Anyone with write access to the data lake, labelling platform or feature store can poison data directly.

Why it matters: poisoned behaviour is baked into weights, survives deployment and is expensive to remove; it may only be discovered when the trigger is used in production.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker gains influence over a data source"] --> B["Poisoned or mislabelled samples enter corpus"]
    B --> C["Data pipeline ingests without verification"]
    C --> D["Training or fine-tuning run"]
    D --> E["Model learns backdoor or bias"]
    E --> F["Model deployed and trigger activates"]
    P["Source allowlist and provenance records"] -.blocks.-> B
    W["Write access controls on data stores and labeling"] -.blocks.-> B
    V["Dataset hashing, versioning and signed manifests"] -.blocks.-> C
    S["Outlier, duplicate and label-consistency screening"] -.blocks.-> C
    T["Held-out and backdoor evaluation gates"] -.blocks.-> F
    C --> D1["Data drift and distribution alert"]
    F --> D2["Production behavior monitoring alert"]
```

## 4. Threat model

- **Preconditions:** training data comes from sources the attacker can write to (public web, user feedback, open datasets, third-party vendors, shared buckets) or the attacker has insider access; the pipeline lacks provenance checks and pre-training screening.
- **Assets at risk / impact:** integrity of model decisions (fraud, content moderation, malware detection, code generation, medical or credit decisions); safety behaviour of LLMs; downstream systems that trust model output; regulatory compliance where decisions must be explainable and fair.
- **Affected environments:** in-house training on SageMaker, Vertex AI, Azure Machine Learning, Databricks or Kubernetes; fine-tuning via provider APIs; online-learning systems (recommendation, spam, fraud); RLHF and preference-data pipelines.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Governance | Approved data-source register with owner and licence | Prevent | P1 |
| Access | Least-privilege write access to data lakes, labelling tools and feature stores | Prevent | P1 |
| Integrity | Dataset versioning (DVC, lakeFS, Delta) with content hashes and signed manifests | Prevent/Detect | P1 |
| Integrity | Verify URL-list datasets against recorded hashes at download | Prevent | P2 |
| Data quality | Deduplication, outlier and label-noise screening before training | Detect | P2 |
| Feedback | Rate limits and reputation weighting for user feedback signals | Prevent | P2 |
| Evaluation | Held-out golden set, per-slice metrics and backdoor scans as release gates | Detect | P1 |
| Lineage | Record dataset version and code commit in model registry | Detect | P1 |
| Runtime | Production drift and behaviour monitoring | Detect | P2 |
| Response | Ability to roll back to the previous model and retrain from a clean snapshot | Respond | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Build a data-flow map for each production model: every source feeding pre-training, fine-tuning, evaluation and retraining, and who can write to each.
- Identify feedback loops where user behaviour flows back into training without review.
- Audit IAM on training buckets, data lake tables, labelling platforms and feature stores; flag broad write grants and external labelling vendors.
- Check whether each registered model records the exact dataset version used.
- Note datasets defined as URL lists (downloaded at training time) rather than frozen snapshots.

### Phase 2 — Implement

1. **Register sources.** Maintain a data-source register with owner, licence, collection method and trust level; block training jobs that reference unregistered sources.
2. **Lock down write access.** Separate raw-ingest, curated and training-ready zones; only the curation pipeline's service identity writes to training-ready.

```json
{
  "Effect": "Deny",
  "Principal": "*",
  "Action": ["s3:PutObject", "s3:DeleteObject"],
  "Resource": "arn:aws:s3:::ml-training-ready/*",
  "Condition": {
    "StringNotEquals": {
      "aws:PrincipalArn": "arn:aws:iam::111122223333:role/curation-pipeline"
    }
  }
}
```

3. **Version and hash datasets.** Track datasets with DVC or lakeFS; record a manifest of file hashes and verify it before training.

```python
import hashlib, json, pathlib, sys

def verify_manifest(manifest_path: str, root: str) -> None:
    manifest = json.loads(pathlib.Path(manifest_path).read_text())
    for rel, expected in manifest["sha256"].items():
        digest = hashlib.sha256(pathlib.Path(root, rel).read_bytes()).hexdigest()
        if digest != expected:
            sys.exit(f"dataset integrity failure: {rel}")
    print(f"verified {len(manifest['sha256'])} files")
```

4. **Freeze URL-list datasets.** Download once, store a snapshot, and verify each item against the hash recorded at curation time; drop items whose content changed.
5. **Screen data before training.** Deduplicate, detect near-duplicate floods, check label consistency (for example cross-validation disagreement or confident-learning tools such as cleanlab), and flag statistical outliers per class.
6. **Harden feedback loops.** Weight feedback by account age and reputation, cap contributions per account, and require human review before feedback-derived data enters training.
7. **Evaluation gates.** Every candidate model must pass a held-out golden set, per-slice fairness and accuracy thresholds, and a regression comparison against the current production model; for LLMs, add a safety evaluation suite.
8. **Lineage in the registry.** Tag each model version with dataset version, manifest hash and training code commit (MLflow, SageMaker Model Registry, Vertex AI Model Registry).

```python
import mlflow
with mlflow.start_run():
    mlflow.set_tags({"dataset_version": ds_version,
                     "dataset_manifest_sha256": manifest_hash,
                     "git_commit": git_sha})
    mlflow.log_metrics(eval_results)
```

### Phase 3 — Roll out

- **Pilot:** apply provenance, hashing and evaluation gates to the highest-impact model (fraud, moderation, customer-facing LLM).
- **Broad:** extend to all models in the registry; enforce source registration in training job templates.
- **Enforce:** the deployment pipeline refuses models without lineage tags or failing gates.
- **Compatibility risks:** aggressive outlier removal can drop rare but legitimate cases and harm minority-slice accuracy; frozen snapshots increase storage. **Rollback:** keep the previous approved model and dataset snapshot available for immediate redeploy.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Data-source register and data-flow map | Data governance / ML engineering | M |
| IAM hardening of data zones | Cloud platform team | S |
| Dataset versioning and manifest verification | ML engineering | M |
| Data screening pipeline | Data science | M |
| Evaluation gates and lineage enforcement | MLOps | M |
| Drift monitoring and alerts | MLOps / SOC | S |

## 7. Verification and testing

- **Access test:** attempt a write to the training-ready zone with a non-pipeline identity in a test account and confirm `AccessDenied`.
- **Integrity test:** CI job modifies one byte in a staged copy of a dataset and asserts `verify_manifest` fails.
- **Gate test:** submit a deliberately degraded model to the pipeline and confirm deployment is blocked.
- **Backdoor evaluation:** in an authorized research environment, train a small model on data with a synthetic, benign trigger and confirm screening and evaluation steps detect it; run backdoor-detection tooling (for example spectral-signature or activation-clustering methods in IBM Adversarial Robustness Toolbox) on candidate models.
- **Lineage audit:** query the registry and confirm every production model has dataset and commit tags.

## 8. Detection and monitoring

**Log sources:** cloud storage data-access logs (AWS CloudTrail S3 data events, GCS Data Access audit logs, Azure Storage logs), labelling platform audit logs, pipeline run logs, model registry events, production prediction monitoring.

**Key signals:**
- Writes to training data stores from unexpected principals.
- Sudden volume spikes from a single source or feedback account cluster.
- Distribution shift in a new dataset version versus the previous one.
- Evaluation metrics dropping on a specific slice while aggregate accuracy holds.
- Production predictions shifting sharply for inputs sharing a rare token or feature.

```kql
// AWS CloudTrail S3 data events ingested into Sentinel (table name is a placeholder)
AWSCloudTrail
| where EventSource == "s3.amazonaws.com" and EventName in ("PutObject","DeleteObject")
| where RequestParameters has "ml-training-ready"
| where UserIdentityArn !endswith "role/curation-pipeline"
| project TimeGenerated, UserIdentityArn, SourceIpAddress, EventName, RequestParameters
```

**Expected false positives:** break-glass admin maintenance, legitimate new data sources, seasonal distribution shifts, product launches that change user behaviour.

## 9. Incident response playbook

1. **Triage:** confirm whether anomalous behaviour correlates with a dataset version change; identify suspect records and their source.
2. **Contain:** roll back to the last model trained on a verified dataset; freeze the affected data source and feedback loop.
3. **Scope:** use lineage to find every model trained or fine-tuned on the affected dataset versions, including downstream distilled models.
4. **Eradicate:** remove poisoned records, revoke compromised write credentials, and fix the ingestion path that allowed them.
5. **Recover:** retrain from a clean, verified snapshot; re-run full evaluation gates; review decisions made by the poisoned model (fraud approvals, moderation outcomes) and remediate.
6. **Lessons learned:** add the poisoning pattern to screening rules and to evaluation tests; review source trust levels.

## 10. Implementation checklist

- [ ] Data-source register with owner and trust level for every model
- [ ] Training-ready data zone writable only by curation pipeline
- [ ] Datasets versioned with hash manifests verified before training
- [ ] URL-list datasets frozen and hash-verified
- [ ] Deduplication, outlier and label-noise screening in pipeline
- [ ] Feedback loops rate-limited, reputation-weighted and reviewed
- [ ] Golden-set, per-slice and regression evaluation gates
- [ ] Model registry records dataset version and code commit
- [ ] Alerts on unexpected writes to training data stores
- [ ] Production drift monitoring
- [ ] Rollback to previous model tested
- [ ] Incident playbook includes lineage-based scoping

## 11. References

- OWASP Top 10 for LLM Applications 2025 — LLM04 Data and Model Poisoning
- OWASP Machine Learning Security Top 10 — ML02 Data Poisoning Attack
- MITRE ATLAS — AML.T0020 Poison Training Data
- NIST AI 100-2 E2025 Adversarial Machine Learning: A Taxonomy and Terminology of Attacks and Mitigations
- NIST AI Risk Management Framework (AI RMF 1.0)
- Carlini et al., "Poisoning Web-Scale Training Datasets is Practical" (2023)
- Hubinger et al., "Sleeper Agents: Training Deceptive LLMs that Persist Through Safety Training" (2024)
- IBM Adversarial Robustness Toolbox documentation (poisoning detection)
- ISO/IEC 42001 Artificial intelligence management system
