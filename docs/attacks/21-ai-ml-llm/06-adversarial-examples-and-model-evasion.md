# Adversarial examples and model evasion

> **Category:** AI, ML & LLM systems · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Training data poisoning](../21-ai-ml-llm/03-training-data-poisoning.md), [Model theft and extraction](../21-ai-ml-llm/04-model-theft-and-extraction.md), [Direct prompt injection](../21-ai-ml-llm/01-direct-prompt-injection.md), [Polymorphic and packed malware](../11-malware-endpoint/20-polymorphic-and-packed-malware.md), [Card testing and payment fraud](../29-business-logic-fraud/03-card-testing-and-payment-fraud.md), [Fake account creation and bot sign-ups](../29-business-logic-fraud/05-fake-account-creation-and-bot-sign-ups.md), [Voice agent and speech recognition attacks](../21-ai-ml-llm/45-voice-agent-and-speech-recognition-attacks.md), [Manipulation of AI-based security controls and evaluators](../21-ai-ml-llm/46-manipulation-of-ai-based-security-controls-and-evaluators.md)
> **Standards:** MITRE ATLAS AML.T0043, AML.T0015 / OWASP Machine Learning Security Top 10 ML01 Input Manipulation Attack

## 1. Summary

Adversarial examples are inputs deliberately modified, often imperceptibly to humans, so that a model produces a wrong output; model evasion is the operational use of this to slip past ML-based defences such as malware classifiers, fraud scores, spam and content-moderation filters, or face and object recognition. Models learn statistical shortcuts that differ from human perception, so small, targeted changes can flip decisions. No single defence is complete; the control that matters most is not letting one model be the sole gate for a security decision, combining it with rules, other signals and human review, while hardening the model through adversarial training and robustness testing.

## 2. How the attack works

A trained classifier draws decision boundaries in a high-dimensional input space. Many inputs sit close to those boundaries, and the model's sensitivity to particular features does not match human intuition. An adversary searches for a small change that moves an input across the boundary while keeping its real-world meaning or function.

In depth:
- **White-box attacks.** With access to model weights or gradients (for example after model theft or with an open-source model), the attacker can compute the most effective perturbation directly. Classic research methods include FGSM and PGD.
- **Black-box attacks.** Using only queries and outputs, an attacker iteratively adjusts inputs, or trains a local surrogate and relies on *transferability*: adversarial examples crafted on one model often fool another trained for the same task.
- **Physical-world examples.** Research has shown stickers on road signs, patterned eyeglass frames and printed patches that cause misclassification by vision systems under real camera conditions.
- **Security-domain evasion.** Malware authors modify binaries (padding, adding benign sections or imports) to lower ML detection scores while preserving behaviour; fraudsters tune transaction attributes to stay under risk thresholds; spammers alter wording, spacing and character sets to defeat text classifiers.
- **LLM-adjacent evasion.** Content-safety classifiers protecting LLMs can be evaded with obfuscation, unusual encodings or optimised adversarial suffixes; this overlaps with jailbreaking.

Why it matters: organisations increasingly rely on ML for automated security and trust decisions. If a single model score decides whether a file runs, a payment clears or a post is published, then evasion translates directly into compromise or fraud.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker probes model or surrogate"] --> B["Crafts perturbed input"]
    B --> C["Input submitted to production model"]
    C --> D["Model misclassifies"]
    D --> E["Security or trust decision bypassed"]
    Q["Query limits and score rounding"] -.blocks.-> A
    P["Input normalization and preprocessing"] -.blocks.-> C
    T["Adversarial training and robustness gates"] -.blocks.-> D
    N["Ensemble and diverse features"] -.blocks.-> D
    L["Layered decision with rules and human review"] -.blocks.-> E
    A --> D1["Near-duplicate probing alert"]
    D --> D2["Score distribution drift and downstream outcome alert"]
```

## 4. Threat model

- **Preconditions:** a model makes or strongly influences a consequential decision; the attacker can submit inputs and observe outcomes (directly or indirectly), or has a similar model to craft transferable examples; the decision is not backed by independent controls.
- **Assets at risk / impact:** effectiveness of ML-based malware, fraud, spam, abuse and identity verification controls; physical safety for perception systems; trust and safety outcomes; financial loss.
- **Affected environments:** endpoint and email security products using ML, fraud and risk scoring engines, content moderation, biometric and liveness checks, document and image classifiers, autonomous and robotic perception systems.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Architecture | Layered decisions: ML score plus deterministic rules and other signals | Prevent | P1 |
| Architecture | Human review for borderline or high-impact decisions | Prevent | P1 |
| Model | Adversarial training (e.g. PGD-based) for high-risk models | Prevent | P2 |
| Model | Ensembles with diverse features and architectures | Prevent | P2 |
| Input | Canonicalisation (Unicode NFKC, decoding, resizing, compression) before inference | Prevent | P2 |
| API | Limit feedback: no raw scores, rate limits, delayed or coarse outcomes | Prevent | P2 |
| Testing | Robustness evaluation (ART, Foolbox, TextAttack) as release gate | Detect | P1 |
| Monitoring | Score-distribution drift and near-boundary clustering | Detect | P2 |
| Monitoring | Downstream outcome feedback (chargebacks, confirmed malware) | Detect | P1 |
| Response | Rapid retraining with newly observed evasions | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- List models that gate security or trust decisions and, for each, whether any independent control would still catch a misclassified input.
- Determine what feedback attackers receive: explicit scores, accept/reject, error messages, or timing differences.
- Check whether the model or a close equivalent is public (open-source base models, vendor models shared across customers), increasing transfer risk.
- Review existing robustness testing; most teams test only clean accuracy.
- Identify input preprocessing gaps (raw Unicode, unnormalised images, unparsed file formats).

### Phase 2 — Implement

1. **Layer decisions.** Combine the model score with rules and independent signals; route borderline scores to review rather than auto-accept.

```python
def decide(txn, ml_score: float) -> str:
    if rules.hard_block(txn):            # velocity, sanctions, known-bad
        return "block"
    if ml_score >= 0.9:
        return "block"
    if 0.6 <= ml_score < 0.9 or rules.soft_flags(txn) >= 2:
        return "review"                  # human or step-up authentication
    return "allow"
```

2. **Canonicalise inputs.** Normalise text (NFKC, strip zero-width characters, collapse homoglyphs with a confusables map), decode encodings, and re-encode images to a standard size and format before inference.

```python
import unicodedata, re
ZERO_WIDTH = re.compile("[​‌‍⁠﻿]")

def canonicalize(text: str) -> str:
    text = unicodedata.normalize("NFKC", text)
    text = ZERO_WIDTH.sub("", text)
    return confusables_skeleton(text).lower()   # UTS #39 skeleton mapping
```

3. **Adversarial training.** For high-risk vision or tabular models, augment training with adversarial examples generated by the defender using a library such as IBM Adversarial Robustness Toolbox.

```python
from art.estimators.classification import PyTorchClassifier
from art.attacks.evasion import ProjectedGradientDescent
from art.defences.trainer import AdversarialTrainer

clf = PyTorchClassifier(model=model, loss=loss_fn, optimizer=opt,
                        input_shape=(3, 224, 224), nb_classes=N_CLASSES)
pgd = ProjectedGradientDescent(clf, eps=8/255, eps_step=2/255, max_iter=10)
trainer = AdversarialTrainer(clf, attacks=pgd, ratio=0.5)
trainer.fit(x_train, y_train, nb_epochs=EPOCHS, batch_size=64)
```

4. **Use ensembles and diverse features.** Combine models trained on different feature sets (for malware: static, dynamic and reputation features) so one perturbation is less likely to fool all.
5. **Reduce attacker feedback.** Do not return raw scores to untrusted callers; rate-limit submissions; return the same generic response for different rejection reasons.
6. **Robustness release gates.** Measure accuracy under defined perturbation budgets and on a corpus of previously observed evasions; block release if robustness regresses.
7. **Close the loop.** Feed confirmed misses (chargebacks, incident-confirmed malware, moderator reversals) back into retraining.

### Phase 3 — Roll out

- **Pilot:** add layered decisions and robustness evaluation to one high-risk model; compare false-negative rates against outcome data.
- **Broad:** apply canonicalisation and feedback reduction to all externally reachable models.
- **Enforce:** robustness thresholds become mandatory release criteria in the MLOps pipeline.
- **Compatibility risks:** adversarial training can reduce clean accuracy and increase training cost; more review volume for borderline cases. **Rollback:** retain the previous model version and thresholds in the registry.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Decision layering and review routing | Product / risk engineering | M |
| Input canonicalisation | Application developers | S |
| Adversarial training | ML engineering / research | L |
| Robustness evaluation gate | MLOps / AI red team | M |
| Feedback reduction on APIs | API platform | S |
| Drift and outcome monitoring | Data science / SOC | M |

## 7. Verification and testing

- **Robustness metrics:** report robust accuracy under defined perturbation budgets using ART, Foolbox (images) or TextAttack (text) in an authorized test environment; compare with the previous release.
- **Regression corpus:** maintain a dataset of historical evasive samples and assert the new model's detection rate is at least the previous model's.
- **Canonicalisation tests:** unit tests confirm homoglyph and zero-width variants of blocked terms map to the same canonical form.
- **Decision logic tests:** unit tests confirm a hard-rule hit blocks regardless of model score and borderline scores route to review.
- **API tests:** responses to untrusted callers contain no numeric scores.

## 8. Detection and monitoring

**Log sources:** inference logs (input hash, score, decision, caller), downstream outcome systems (chargebacks, incident tickets, moderator decisions), rate-limit logs.

**Key signals:**
- Many near-duplicate submissions from one caller with small variations and scores clustering just under the threshold.
- Shift in the score distribution toward the decision boundary.
- Rising rate of confirmed bad outcomes among allowed items (missed fraud or malware).
- Sudden appearance of unusual characters or file structures in inputs.

```spl
index=ml_inference model="fraud_v7"
| where score >= 0.5 AND score < 0.6
| bin _time span=1h
| stats count AS near_threshold dc(input_hash) AS variants BY caller_id, _time
| where near_threshold > 50
```

**Expected false positives:** legitimate customers repeatedly retrying after a decline, seasonal behaviour changes, A/B tests and new product features altering input distributions.

## 9. Incident response playbook

1. **Triage:** collect evasive samples identified by outcome data or threat intelligence; confirm the model misclassified them and identify common characteristics.
2. **Contain:** add temporary deterministic rules or lower thresholds for the affected pattern; increase human review for the segment; block offending callers.
3. **Scope:** search inference logs for other inputs with the same characteristics that were allowed; review their outcomes.
4. **Eradicate:** retrain with the new samples (and adversarially generated variants); improve canonicalisation if the evasion relied on encoding tricks.
5. **Recover:** deploy the updated model after robustness gates; remove temporary rules once metrics confirm coverage; remediate losses or compromised hosts.
6. **Lessons learned:** add samples to the regression corpus; reassess whether the decision needs additional independent signals.

## 10. Implementation checklist

- [ ] Inventory of models gating security or trust decisions
- [ ] Each gating model backed by rules, other signals or human review
- [ ] Input canonicalisation before inference
- [ ] No raw scores returned to untrusted callers
- [ ] Rate limits on scoring endpoints
- [ ] Adversarial training for high-risk models
- [ ] Ensembles with diverse feature sets where feasible
- [ ] Robustness evaluation and regression corpus as release gate
- [ ] Outcome feedback loop into retraining
- [ ] Alerts on near-threshold probing and score drift
- [ ] Playbook for temporary rules and rapid retraining

## 11. References

- OWASP Machine Learning Security Top 10 — ML01 Input Manipulation Attack
- MITRE ATLAS — AML.T0043 Craft Adversarial Data, AML.T0015 Evade ML Model
- NIST AI 100-2 E2025 Adversarial Machine Learning: A Taxonomy and Terminology of Attacks and Mitigations
- Goodfellow et al., "Explaining and Harnessing Adversarial Examples" (2015)
- Madry et al., "Towards Deep Learning Models Resistant to Adversarial Attacks" (2018)
- Eykholt et al., "Robust Physical-World Attacks on Deep Learning Visual Classification" (2018)
- IBM Adversarial Robustness Toolbox, Foolbox and TextAttack documentation
- Unicode Technical Standard #39 Unicode Security Mechanisms
- ETSI GR SAI series (Securing Artificial Intelligence)
