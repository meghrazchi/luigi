# Federated learning poisoning

> **Category:** AI, ML & LLM systems · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Training data poisoning](../21-ai-ml-llm/03-training-data-poisoning.md), [Backdoored and trojaned models](../21-ai-ml-llm/19-backdoored-and-trojaned-models.md), [Model inversion and attribute inference](../21-ai-ml-llm/21-model-inversion-and-attribute-inference.md), [Membership inference and training data extraction](../21-ai-ml-llm/05-membership-inference-and-training-data-extraction.md), [Re-identification of anonymized data](../30-privacy-data/02-re-identification-of-anonymized-data.md)
> **Standards:** MITRE ATLAS AML.T0020 Poison Training Data / OWASP Top 10 for LLM Applications 2025 LLM04 Data and Model Poisoning / OWASP Machine Learning Security Top 10 ML02 Data Poisoning Attack, ML10 Model Poisoning

## 1. Summary

Federated learning (FL) trains a shared model across many clients (phones, hospitals, banks, branch offices) that keep their data local and send only model updates to an aggregation server. Because the server cannot see client data and often cannot inspect individual updates, a malicious or compromised client can submit crafted updates that degrade the global model or implant a hidden backdoor that survives aggregation. The attack surface is the client population itself, which centralised data-poisoning defences ([Training data poisoning](../21-ai-ml-llm/03-training-data-poisoning.md)) do not cover. The control that matters most is robust aggregation with per-client update norm clipping, combined with strong client admission and attestation so that one actor cannot control many clients.

## 2. How the attack works

In each round, the server sends the current global model to a sample of clients; each trains locally and returns a weight or gradient update; the server averages updates (FedAvg) into the next global model. Plain averaging assumes all clients are honest.

In depth:
- **Untargeted (Byzantine) poisoning.** Clients send updates designed to slow or prevent convergence or to reduce accuracy, for example by flipping labels locally or sending scaled or random vectors.
- **Targeted and backdoor poisoning.** A client trains on data that ties a trigger to an attacker-chosen output, then scales its update so it dominates the average ("model replacement", Bagdasaryan et al., 2020). The global model keeps high accuracy on normal data, so aggregate metrics do not reveal it. Backdoors can be made durable so they persist after the attacker stops participating.
- **Sybil attacks.** An attacker registers many fake clients to raise their share of each round. Cross-device FL with open enrolment is most exposed.
- **Stealthy, constrained updates.** Attackers can keep their updates within norm bounds and statistically close to benign ones, evading simple outlier filters, so no single defence is sufficient.
- **Compromised legitimate participants.** In cross-silo FL (a few organisations), one partner's training environment may be compromised, or a participant may be a deliberate bad actor.
- **Interaction with privacy controls.** Secure aggregation hides individual updates from the server, which protects privacy but also prevents inspecting them. Differential privacy adds noise and clipping that also limit poisoning impact. Design must balance both.
- **The reverse risk.** A malicious server can attempt to reconstruct client data from updates (gradient inversion), covered conceptually in [Model inversion and attribute inference](../21-ai-ml-llm/21-model-inversion-and-attribute-inference.md); this plan focuses on malicious clients.

Why it matters: FL is used for keyboard prediction, fraud and anti-money-laundering consortia, healthcare imaging across hospitals and industrial IoT. Its privacy promise causes teams to assume the training pipeline is protected, while in fact it accepts opaque contributions from parties outside the organisation's control.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker controls or enrols clients"] --> B["Client trains on crafted local data"]
    B --> C["Client scales or shapes model update"]
    C --> D["Update sent to aggregation server"]
    D --> E["Server aggregates into global model"]
    E --> F["Degraded or backdoored global model deployed"]
    ADM["Client admission, attestation and Sybil limits"] -.blocks.-> A
    CLIP["Per-client update norm clipping"] -.blocks.-> C
    ROB["Robust aggregation: median, trimmed mean, Krum"] -.blocks.-> E
    DP["Server-side differential privacy noise"] -.blocks.-> E
    VAL["Held-out validation and backdoor probes before release"] -.blocks.-> F
    D --> MON["Per-client update norm and similarity monitoring"]
    F --> ROLL["Versioned checkpoints for rollback"]
```

## 4. Threat model

- **Preconditions:** attacker controls one or more participating clients (enrolled, compromised or fake); aggregation is plain averaging or weights clients by self-reported sample counts; no norm bounds; weak client identity; no pre-release backdoor evaluation.
- **Assets at risk / impact:** integrity of the global model (misclassification, targeted manipulation such as fraud or content-filter bypass), availability of training (non-convergence), trust between consortium partners, and downstream decisions relying on the model.
- **Affected environments:** cross-device FL on mobile and edge devices, cross-silo FL between organisations, FL frameworks such as Flower, TensorFlow Federated, NVIDIA FLARE, OpenFL and FATE, and vendor-managed FL platforms.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Admission | Authenticated client identity, mutual TLS, device or environment attestation | Prevent | P1 |
| Admission | Sybil limits: per-identity, per-device and per-organisation caps; random client sampling | Prevent | P1 |
| Aggregation | Per-client update L2 norm clipping | Prevent | P1 |
| Aggregation | Robust aggregation rule (coordinate-wise median, trimmed mean, Krum or Bulyan) | Prevent | P1 |
| Aggregation | Cap client weight; do not trust self-reported example counts | Prevent | P2 |
| Aggregation | Server-side differential privacy noise | Prevent | P2 |
| Validation | Server-held clean validation set and backdoor probe suite per round and before release | Detect | P1 |
| Monitoring | Per-client norm, cosine similarity and contribution history | Detect | P2 |
| Governance | Consortium agreement covering participant security, audit and exclusion | Prevent | P2 |
| Recovery | Versioned global checkpoints and client contribution logs | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Document the FL topology: cross-device or cross-silo, number of clients per round, enrolment process, and who operates clients.
- Identify the aggregation rule in use and whether it weights by client-reported sample counts.
- Check whether secure aggregation is used, which determines whether per-update inspection is possible.
- Review client authentication: shared keys, per-device certificates, attestation.
- Confirm whether a clean server-side validation set exists and whether models are evaluated for targeted behaviour before deployment.

### Phase 2 — Implement

1. **Authenticate and attest clients.** Issue per-client certificates and require mutual TLS. For cross-device FL, gate participation on platform attestation (for example Android Play Integrity or Apple App Attest) and account age; for cross-silo, use named organisational identities and signed participation agreements.
2. **Limit Sybil influence.** Sample clients uniformly at random each round, cap participation per identity and device, and cap the total weight any one organisation can contribute.
3. **Clip and aggregate robustly.** Bound each update's L2 norm, then combine with a robust rule. Clipping limits model-replacement scaling; median or trimmed mean limits outliers.

```python
import numpy as np

CLIP_NORM = 5.0     # tune from the distribution of benign update norms
TRIM_FRAC = 0.1     # drop top and bottom 10 percent per coordinate

def clip(update: np.ndarray, max_norm: float = CLIP_NORM) -> np.ndarray:
    norm = np.linalg.norm(update)
    return update if norm <= max_norm else update * (max_norm / norm)

def trimmed_mean(updates: list[np.ndarray], frac: float = TRIM_FRAC) -> np.ndarray:
    stacked = np.sort(np.stack([clip(u) for u in updates]), axis=0)
    k = int(len(updates) * frac)
    kept = stacked[k: len(updates) - k] if len(updates) > 2 * k else stacked
    return kept.mean(axis=0)
```

4. **Use framework support where available.** Flower provides robust strategies (for example `FedMedian`, `FedTrimmedAvg`, `Krum` and `Bulyan`) and differential-privacy wrappers with server-side clipping; NVIDIA FLARE and other frameworks offer filters for clipping and privacy. Prefer these maintained implementations to custom code, and pin framework versions.
5. **Add differential privacy.** Server-side DP (clip then add calibrated Gaussian noise) both protects client privacy and bounds any single client's influence. Track the privacy budget per training run.
6. **Validate every round and before release.** Evaluate the candidate global model on a clean server-held set and a backdoor probe suite (held-out trigger patterns for the domain, sensitive classes). Reject rounds that degrade metrics beyond a threshold and keep the previous checkpoint.
7. **Record contributions.** Log, per round, which clients participated, update norms before clipping, cosine similarity to the aggregate, and the resulting checkpoint hash. Store checkpoints so you can roll back and retrain excluding a client.
8. **Balance with secure aggregation.** If secure aggregation prevents update inspection, rely more heavily on client-side norm enforcement inside attested code, server-side DP and per-round validation, and consider secure aggregation schemes that include norm-bound proofs.

### Phase 3 — Roll out

- **Pilot:** run robust aggregation in shadow mode alongside FedAvg on recorded rounds; compare accuracy and convergence; calibrate the clip norm from benign update norms.
- **Broad:** switch production aggregation to clipped robust aggregation; enable per-round validation gates and client monitoring.
- **Enforce:** require attestation for all clients; exclude clients repeatedly flagged; make the backdoor probe suite a release gate.
- **Compatibility risks:** robust aggregation and DP reduce accuracy and slow convergence, especially with non-IID client data where honest clients look like outliers; aggressive clipping can bias the model against minority populations. **Rollback:** versioned checkpoints and per-strategy configuration flags.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Client identity, mTLS and attestation | Platform / mobile engineering | M |
| Robust aggregation and clipping | ML engineering | M |
| Differential privacy integration and budget tracking | ML research / privacy engineering | M |
| Validation and backdoor probe suite | ML evaluation team | M |
| Contribution logging and monitoring | MLOps | S |
| Consortium security agreement | Legal / partnerships / CISO office | S |

## 7. Verification and testing

- **Unit tests:** `clip` output norm never exceeds the bound; `trimmed_mean` is unchanged when one input is replaced by a very large vector, within tolerance.
- **Simulation:** in an authorized test harness, run rounds where a configurable fraction of simulated clients submit scaled or label-flipped updates; assert global accuracy and backdoor probe success stay within accepted bounds for the chosen aggregation rule. Several FL frameworks ship simulation modes suited to this.
- **Admission tests:** confirm clients without a valid certificate or attestation are rejected and that per-identity participation caps hold.
- **Release gate test:** inject a known-bad checkpoint into staging and confirm the validation gate blocks promotion.
- **DP accounting:** verify the reported privacy budget for each training run matches configuration.

## 8. Detection and monitoring

**Log sources:** aggregation server round logs (client IDs, pre-clip norms, similarity scores, accepted or rejected), validation results per round, client enrolment and attestation logs, model registry events.

**Key signals:**
- Clients whose pre-clip update norms are consistently at or above the clip bound.
- Updates with low or negative cosine similarity to the aggregate across many rounds.
- Sudden enrolment of many new clients sharing device, network or account characteristics.
- Drops in validation accuracy or rises in backdoor probe success after particular rounds.

```sql
-- Placeholder table fl_round_updates(round_id, client_id, pre_clip_norm, cos_to_agg, clip_norm)
SELECT client_id,
       COUNT(*)                                         AS rounds,
       AVG(CASE WHEN pre_clip_norm >= clip_norm THEN 1.0 ELSE 0 END) AS clipped_ratio,
       AVG(cos_to_agg)                                  AS mean_cosine
FROM fl_round_updates
WHERE round_id >= (SELECT MAX(round_id) - 50 FROM fl_round_updates)
GROUP BY client_id
HAVING AVG(CASE WHEN pre_clip_norm >= clip_norm THEN 1.0 ELSE 0 END) > 0.5
    OR AVG(cos_to_agg) < 0.0;
```

**Expected false positives:** clients with unusual but legitimate data distributions (non-IID), new device types, clients returning after long absences with stale models.

## 9. Incident response playbook

1. **Triage:** confirm degradation or backdoor behaviour on validation and probe sets; identify the first affected round.
2. **Contain:** pause training; stop deploying new global checkpoints; roll production back to the last good checkpoint.
3. **Attribute:** use contribution logs to find clients with anomalous updates in the affected rounds; suspend their identities and any related Sybil clusters.
4. **Eradicate:** retrain from the last good checkpoint excluding suspected clients; tighten clip norm or aggregation rule; review the enrolment path the attacker used.
5. **Recover:** validate the retrained model on clean and probe sets before redeploying; inform consortium partners per agreement.
6. **Lessons learned:** add the observed attack pattern to the simulation suite and adjust admission controls.

## 10. Implementation checklist

- [ ] FL topology, enrolment and aggregation rule documented
- [ ] Per-client certificates and mutual TLS enforced
- [ ] Attestation required for cross-device clients
- [ ] Random client sampling and per-identity participation caps
- [ ] Per-client update norm clipping calibrated from benign norms
- [ ] Robust aggregation rule in production
- [ ] Self-reported sample counts not used for unbounded weighting
- [ ] Server-side differential privacy with budget tracking
- [ ] Per-round validation and backdoor probe release gate
- [ ] Contribution logs and versioned checkpoints retained
- [ ] Alerts on persistent high-norm or dissimilar clients and enrolment spikes
- [ ] Poisoning simulation in the FL test harness

## 11. References

- MITRE ATLAS — AML.T0020 Poison Training Data
- OWASP Top 10 for LLM Applications 2025 — LLM04 Data and Model Poisoning
- OWASP Machine Learning Security Top 10 — ML02 Data Poisoning Attack, ML10 Model Poisoning
- NIST AI 100-2 E2025 Adversarial Machine Learning taxonomy (poisoning in federated learning)
- Bagdasaryan et al., "How To Backdoor Federated Learning" (AISTATS 2020)
- Blanchard et al., "Machine Learning with Adversaries: Byzantine Tolerant Gradient Descent" (NeurIPS 2017) — Krum
- Yin et al., "Byzantine-Robust Distributed Learning: Towards Optimal Statistical Rates" (ICML 2018) — median and trimmed mean
- Sun et al., "Can You Really Backdoor Federated Learning?" (2019) — norm clipping and weak DP
- Kairouz et al., "Advances and Open Problems in Federated Learning" (2021)
- Flower and NVIDIA FLARE documentation on robust aggregation and differential privacy
