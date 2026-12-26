# Model theft and extraction

> **Category:** AI, ML & LLM systems · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Membership inference and training data extraction](../21-ai-ml-llm/05-membership-inference-and-training-data-extraction.md), [Malicious model files and ML supply chain](../21-ai-ml-llm/10-malicious-model-files-and-ml-supply-chain.md), [Exposed storage bucket](../14-cloud-container/01-exposed-storage-bucket.md), [Unrestricted resource consumption](../19-api-security/05-unrestricted-resource-consumption.md), [API key leakage in clients](../19-api-security/10-api-key-leakage-in-clients.md), [Insider threat](../17-other/03-insider-threat.md), [Inference side channels: token length and timing](../21-ai-ml-llm/49-inference-side-channels-token-length-and-timing.md)
> **Standards:** MITRE ATLAS AML.T0024.002 / OWASP Top 10 for LLM Applications 2025 LLM10 Unbounded Consumption / OWASP Machine Learning Security Top 10 ML05 Model Theft

## 1. Summary

Model theft covers two routes to the same loss: directly stealing model artefacts (weights, checkpoints, adapters, system prompts) from storage, registries, endpoints or devices, and extracting a functional copy by querying a prediction API and training a substitute on the responses ("model extraction" or "distillation"). Either way the organisation loses expensive intellectual property, and the attacker gains a local copy to probe for adversarial examples or privacy leaks offline. The most important control is protecting weights like crown-jewel secrets (encrypted, access-controlled, logged), combined with authenticated, rate-limited and monitored inference APIs that make large-scale extraction slow, costly and visible.

## 2. How the attack works

Trained models embody large investments in data, compute and expertise. They exist as files (for example `.safetensors`, `.pt`, `.onnx`, `.gguf`) in object storage, model registries, container images, CI caches, developer laptops and edge devices, and they are exposed behaviourally through inference endpoints.

In depth:
- **Artefact theft.** Weights leak through misconfigured buckets, public model-hub repositories, over-broad IAM roles, container images that bundle weights, compromised developer machines, or insiders. A widely reported 2023 case saw a large lab's model weights shared publicly within days of restricted research release.
- **On-device extraction.** Models shipped in mobile apps, browsers or edge devices can be read from the package unless encrypted or protected by hardware-backed enclaves.
- **Query-based extraction.** An attacker sends many inputs to a prediction API and uses the outputs (labels, confidence scores, logits, embeddings or generated text) to train a surrogate that approximates the target. Richer outputs, such as full probability vectors or token log-probabilities, make this cheaper. Research has shown that certain hidden-layer properties of production LLMs can be recovered from API log-probabilities.
- **Distillation of LLMs.** Large volumes of prompts and responses from a commercial LLM are used to fine-tune another model, often against the provider's terms of service.
- **Prompt and configuration theft.** System prompts, fine-tuning adapters and RAG configurations are smaller assets that can be extracted through prompt injection or leaked repositories.

Why it matters: beyond IP loss, a stolen or replicated model lets attackers craft adversarial examples, run membership-inference attacks, and bypass safety filters offline, then transfer those results to the production system.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A1["Attacker targets stored weights"] --> B1["Access bucket, registry, image or laptop"]
    B1 --> C1["Copy weights"]
    A2["Attacker queries inference API at scale"] --> B2["Collect outputs and scores"]
    B2 --> C2["Train surrogate model"]
    C1 --> D["Offline abuse, resale or attack crafting"]
    C2 --> D
    K["KMS encryption and least-privilege IAM"] -.blocks.-> B1
    R["Private registry, no weights in images"] -.blocks.-> B1
    U["Authenticated API with quotas"] -.blocks.-> B2
    O["Minimize outputs, no raw logits"] -.blocks.-> B2
    W["Watermark or fingerprint model outputs"] -.blocks.-> D
    B1 --> D1["Bulk download or unusual principal alert"]
    B2 --> D2["Query volume and coverage anomaly alert"]
```

## 4. Threat model

- **Preconditions:** for artefact theft, readable weights in a location the attacker can reach; for extraction, an API that returns informative outputs without effective quotas, authentication or monitoring.
- **Assets at risk / impact:** model IP and competitive advantage; training cost; secrecy of safety guardrails; confidentiality of training data (via follow-on attacks); licensing obligations for third-party models.
- **Affected environments:** ML platforms (SageMaker, Vertex AI, Azure Machine Learning, Databricks), Hugging Face Hub private repos, object storage, Kubernetes model servers (KServe, Triton, vLLM), public prediction APIs, mobile and edge deployments.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Storage | Encrypt weights with customer-managed KMS keys, private buckets, Block Public Access | Prevent | P1 |
| Identity | Least-privilege, role-based access to registries and weights; separate read for serving only | Prevent | P1 |
| Build | Load weights at runtime from the registry instead of baking into images | Prevent | P2 |
| Endpoint | Authentication, per-key quotas and rate limits on inference APIs | Prevent | P1 |
| Endpoint | Return minimal outputs (top label, rounded scores, no logits or log-probs unless needed) | Prevent | P2 |
| Edge | Encrypt on-device models and use platform protections where available | Prevent | P3 |
| IP | Output watermarking or model fingerprinting to prove provenance | Detect | P3 |
| Legal | Terms of service prohibiting extraction and distillation | Respond | P3 |
| Monitoring | Access logs on weights; query-pattern analytics on APIs | Detect | P1 |
| DLP | Egress and DLP rules for large model file transfers | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory all copies of model weights and adapters: buckets, registries, container images, CI caches, shared drives, developer machines, model hubs.
- Review IAM policies and bucket policies for each location; list principals with read access.
- Check whether container images in registries contain weight files (scan layers for large `.safetensors`, `.bin`, `.pt`, `.onnx` files).
- For every inference API, record authentication method, quotas, and exactly what is returned (labels, scores, logits, embeddings, log-probs).
- Identify models shipped to clients (mobile apps, browser, edge).

### Phase 2 — Implement

1. **Encrypt and restrict weight storage.** Use dedicated buckets with KMS customer-managed keys and grant `kms:Decrypt` only to serving and training roles.

```hcl
resource "aws_s3_bucket_server_side_encryption_configuration" "models" {
  bucket = aws_s3_bucket.models.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.models.arn
    }
  }
}

resource "aws_s3_bucket_public_access_block" "models" {
  bucket                  = aws_s3_bucket.models.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}
```

2. **Keep weights out of images.** Serving containers pull weights at start-up using a workload identity; images stay small and contain no IP.
3. **Private model hubs.** Hugging Face repositories for internal models are private, owned by an organisation with SSO, and accessed with fine-grained, read-only tokens.
4. **Authenticate and meter APIs.** Require API keys or OAuth tokens per customer; set per-key request and token quotas at the gateway.

```yaml
# Kong rate-limiting plugin (excerpt) on the inference route
plugins:
  - name: rate-limiting
    config:
      minute: 60
      day: 5000
      limit_by: consumer
      policy: redis
```

5. **Minimise output information.** Return only what the product needs: the top class, rounded confidence, or text without token log-probabilities.

```python
def to_response(probs: dict[str, float]) -> dict:
    label, score = max(probs.items(), key=lambda kv: kv[1])
    return {"label": label, "confidence": round(score, 1)}  # no full vector
```

6. **Watermark and fingerprint.** For generative models, evaluate output watermarking; for classifiers, record fingerprinting inputs whose outputs are unique to your model, to support provenance claims later.
7. **Protect edge models.** Encrypt model files in app packages and decrypt into memory; prefer server-side inference for high-value models.
8. **Contractual controls.** Publish terms prohibiting use of outputs to train competing models, and enforce them through account monitoring.

### Phase 3 — Roll out

- **Pilot:** move one high-value model to encrypted, restricted storage and runtime weight loading; enable quotas on one API.
- **Broad:** migrate all models; remove weights from historical images and caches; apply output minimisation per product.
- **Enforce:** policy-as-code (for example an OPA or Config rule) blocks unencrypted model buckets; registry scans reject images containing weight files.
- **Compatibility risks:** customers relying on probability vectors or log-probs; start-up latency from pulling large weights. **Rollback:** keep previous serving configuration behind a feature flag; offer full scores only to contracted, monitored customers.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Weight inventory and IAM review | Cloud security / MLOps | M |
| KMS encryption and bucket hardening | Cloud platform team | S |
| Runtime weight loading | MLOps | M |
| API auth, quotas and output minimisation | API platform / application developers | M |
| Watermarking and fingerprinting evaluation | ML research | L |
| Detection analytics | SOC / detection engineering | M |

## 7. Verification and testing

- **Storage:** `aws s3api get-bucket-encryption` and `get-public-access-block` confirm KMS encryption and all four Block Public Access settings; IAM Access Analyzer reports no external access to model buckets.
- **Images:** a CI scan lists image layer files and fails on weight file extensions above a size threshold.
- **API:** integration tests confirm unauthenticated requests are rejected (401) and that exceeding the quota returns 429; response schema tests confirm no logits or full probability vectors are returned.
- **Edge:** confirm in an authorized review that the packaged app contains only encrypted model files.
- **Extraction resistance:** in an authorized, in-scope test, an internal red team measures how many queries are needed to reach a target surrogate fidelity under current quotas, and confirms alerts fire before that point.

## 8. Detection and monitoring

**Log sources:** CloudTrail S3 data events and KMS `Decrypt` events, model registry audit logs, Hugging Face organisation audit logs, API gateway logs, DLP/egress logs.

**Key signals:**
- `GetObject` on model files by principals other than serving/training roles, or from new IPs.
- Large downloads of weight files to endpoints or personal storage.
- API consumers with very high, uniform or synthetic-looking query distributions, high input-space coverage, or many near-duplicate queries.
- New accounts that immediately run at quota limits.

```spl
index=api_gateway route="/v1/predict"
| bin _time span=1h
| stats count AS reqs dc(input_hash) AS unique_inputs BY consumer_id, _time
| eval uniq_ratio = unique_inputs / reqs
| where reqs > 2000 AND uniq_ratio > 0.95
```

**Expected false positives:** legitimate batch customers, internal evaluation jobs, data-science teams copying weights for authorized experiments, model re-deployment pulls.

## 9. Incident response playbook

1. **Triage:** determine the route (artefact access or API extraction), which model and version, and the principal or API consumer involved.
2. **Contain:** revoke the credentials or API keys; tighten bucket policies; block the consumer and related accounts; take leaked repositories or uploads down via platform abuse processes.
3. **Scope:** review access logs for all copies of the model; estimate query volume and outputs returned for extraction cases.
4. **Eradicate:** remove weights from unintended locations (images, caches, shared drives); rotate KMS grants and tokens.
5. **Recover:** assess exposure of safety guardrails; consider shipping an updated model so stolen copies diverge; engage legal for terms-of-service or trade-secret action using watermark or fingerprint evidence.
6. **Lessons learned:** tighten quotas or output minimisation; add the access path to policy-as-code checks.

## 10. Implementation checklist

- [ ] Inventory of every location storing weights and adapters
- [ ] Model buckets KMS-encrypted with Block Public Access enabled
- [ ] Read access to weights limited to serving and training roles
- [ ] No weight files baked into container images
- [ ] Internal model-hub repositories private with SSO and scoped tokens
- [ ] Inference APIs authenticated with per-consumer quotas
- [ ] Outputs minimised (no logits or log-probs unless contracted)
- [ ] On-device models encrypted or moved server-side
- [ ] Alerts on unusual weight access and extraction-like query patterns
- [ ] Watermarking or fingerprinting evaluated for flagship models
- [ ] Terms of service prohibit extraction and distillation
- [ ] Playbook covers takedown and credential revocation

## 11. References

- OWASP Top 10 for LLM Applications 2025 — LLM10 Unbounded Consumption
- OWASP Machine Learning Security Top 10 — ML05 Model Theft
- MITRE ATLAS — AML.T0024 Exfiltration via ML Inference API (Extract ML Model)
- NIST AI 100-2 E2025 Adversarial Machine Learning taxonomy
- Tramèr et al., "Stealing Machine Learning Models via Prediction APIs" (USENIX Security 2016)
- Carlini et al., "Stealing Part of a Production Language Model" (2024)
- RAND, "Securing AI Model Weights" (2024)
- AWS Well-Architected Machine Learning Lens — security pillar
- CIS Benchmarks for AWS, Azure and Google Cloud — storage sections
