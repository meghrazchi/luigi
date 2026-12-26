# Manipulation of AI-based security controls and evaluators

> **Category:** AI, ML & LLM systems · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Jailbreaking and guardrail bypass](../21-ai-ml-llm/13-jailbreaking-and-guardrail-bypass.md), [Adversarial examples and model evasion](../21-ai-ml-llm/06-adversarial-examples-and-model-evasion.md), [Insecure AI-generated code and coding assistant risks](../21-ai-ml-llm/27-insecure-ai-generated-code-and-coding-assistant-risks.md), [Invisible-character and steganographic prompt injection](../21-ai-ml-llm/42-invisible-character-and-steganographic-prompt-injection.md), [Many-shot jailbreaking and long-context manipulation](../21-ai-ml-llm/43-many-shot-jailbreaking-and-long-context-manipulation.md), [Overreliance and AI misinformation](../21-ai-ml-llm/24-overreliance-and-ai-misinformation.md)
> **Standards:** CWE-693 / CWE-1039 / MITRE ATLAS AML.T0015, AML.T0043 / OWASP Machine Learning Security Top 10 ML01 Input Manipulation Attack / OWASP Top 10 for LLM Applications 2025 LLM01 Prompt Injection

## 1. Summary

Manipulation of AI-based security controls and evaluators is the evasion or subversion of models that an organisation uses to make security or trust decisions (prompt-injection and content-safety classifiers, LLM-as-a-judge graders, AI code reviewers, AI phishing and fraud triage, and automated screening of documents or submissions), so that malicious input is scored as safe or a bad artefact is approved. These controls are attractive targets because they read attacker-controlled input by design and their verdicts are often trusted without a second check. The control that matters most is defence in depth: never let a single model's verdict be the only gate for a high-impact decision, pair it with deterministic checks and independent review, and continuously measure its robustness against adaptive attacks.

## 2. How the attack works

An AI-based control is itself a model, and models can be manipulated through their inputs. [Adversarial examples and model evasion](../21-ai-ml-llm/06-adversarial-examples-and-model-evasion.md) covers classic classifier evasion (malware, fraud, spam); [Jailbreaking and guardrail bypass](../21-ai-ml-llm/13-jailbreaking-and-guardrail-bypass.md) covers getting the main model to misbehave. This plan focuses on the gate: models whose job is to decide whether something else is safe.

In depth:
- **Guardrail classifier evasion.** Prompt-injection and content-safety classifiers are trained on known patterns. Inputs reformatted through spacing, encodings, other languages, [invisible characters](../21-ai-ml-llm/42-invisible-character-and-steganographic-prompt-injection.md) or paraphrase can fall outside the training distribution while remaining intelligible to the larger model behind the gate. Researchers have publicly reported simple transformations defeating released injection classifiers shortly after their launch.
- **Window and timing gaps.** Classifiers with a shorter input window than the model miss content beyond their limit ([long-context manipulation](../21-ai-ml-llm/43-many-shot-jailbreaking-and-long-context-manipulation.md)); output classifiers that run after streaming begins let content reach the user before a verdict.
- **LLM-as-a-judge manipulation.** When an LLM grades responses, ranks candidates or decides whether an agent's action is acceptable, the content being judged can contain text aimed at the judge. Shi et al. (ACM CCS 2024, "JudgeDeceiver") showed optimisation-based injected sequences that made LLM judges select attacker-chosen answers at high rates.
- **AI code review bypass.** AI reviewers and AI security scanners read the code and comments under review. Comments, docstrings or commit messages addressed to the reviewer, misleading names, or vulnerabilities split across files can lead the reviewer to approve or overlook a flaw. Teams that let AI review replace human review for some changes turn this into a supply-chain path; see [Insecure AI-generated code and coding assistant risks](../21-ai-ml-llm/27-insecure-ai-generated-code-and-coding-assistant-risks.md).
- **Triage and screening systems.** AI that triages phishing reports, scores fraud, screens job applications or moderates uploads can be steered by text embedded in the content it assesses, including text invisible to human reviewers.
- **Feedback and threshold gaming.** Attackers probe a control repeatedly, learning its boundary from accept and reject responses (AML.T0043 query-based crafting), especially when the verdict and score are returned to the caller.

Why it matters: AI controls are added because volume is too high for humans. That same volume means a bypass scales, and because the control reported "safe", the miss is invisible until damage occurs. Overconfidence in the control is a separate failure mode covered in [Overreliance and AI misinformation](../21-ai-ml-llm/24-overreliance-and-ai-misinformation.md).

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker crafts input aimed at the AI control"] --> B["AI classifier, judge or reviewer evaluates it"]
    B --> C["Verdict: safe or approved"]
    C --> D["Malicious content or change proceeds"]
    D --> E["Injection, fraud or vulnerable code in production"]
    DET["Deterministic checks alongside the model"] -.blocks.-> D
    ENS["Independent second control or human for high impact"] -.blocks.-> C
    NORM["Normalisation before scoring"] -.blocks.-> B
    HIDE["Score withheld from caller and rate limited"] -.blocks.-> A
    B --> LOG["Log inputs, verdicts and scores"]
    LOG --> RT["Continuous adaptive red-team metrics"]
```

## 4. Threat model

- **Preconditions:** an AI model's verdict gates a security or trust decision; the attacker controls some of the input the model evaluates; the verdict is not cross-checked for high-impact cases; the attacker can query the control repeatedly or learn its decisions.
- **Assets at risk / impact:** whatever the control protects: model behaviour (guardrails), production code (reviewers), mailboxes (phishing triage), funds (fraud scoring), platform integrity (moderation), and the accuracy of evaluation results that drive release decisions.
- **Affected environments:** LLM gateways with prompt-shield or safety classifiers, evaluation pipelines using LLM judges, agent frameworks with an LLM "critic" approving actions, AI pull-request reviewers and SAST assistants, SOC copilots triaging alerts, trust-and-safety moderation, HR screening tools.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Architecture | No single model verdict as the sole gate for high-impact decisions | Prevent | P1 |
| Architecture | Deterministic checks (allowlists, SAST rules, schema, URL reputation) run independently | Prevent | P1 |
| Input | Unicode normalisation, invisible-character stripping and decoding before scoring | Prevent | P1 |
| Input | Classifier covers the full input length and completes before output is released | Prevent | P1 |
| Judge design | Judged content passed as delimited data; judge instructions forbid following it; structured verdict | Prevent | P2 |
| Judge design | Multiple diverse judges or a judge plus rules for decisions that matter | Prevent | P2 |
| Exposure | Do not return raw scores to callers; rate limit repeated probes | Prevent | P2 |
| Code review | AI review is advisory; human approval and CODEOWNERS required for protected paths | Prevent | P1 |
| Testing | Adaptive red-team suite and robustness metrics per control release | Detect | P1 |
| Monitoring | Sample approved items for human audit; track disagreement rates | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory every place a model makes or gates a security or trust decision; record what happens on "safe" and whether anything else checks it.
- For each control, note its input window, languages and encodings handled, whether normalisation happens first, and whether scores are exposed.
- Identify decisions where a model verdict is final with no human or deterministic check (for example AI-only merge approval or auto-closing phishing reports).
- Collect the control's evaluation history: was it tested against adaptive attacks or only a static benchmark?

### Phase 2 — Implement

1. **Layer the gate.** Combine the model with deterministic rules and require agreement for automatic approval; route disagreement to a human.

```python
def gate(item, model_verdict: str, rule_findings: list[str], impact: str) -> str:
    if rule_findings:
        return "block"                      # deterministic finding always wins
    if impact == "high":
        return "human_review"               # model alone never approves high impact
    return "allow" if model_verdict == "safe" else "human_review"
```

2. **Normalise before scoring.** Apply Unicode NFKC, remove format and tag characters, decode common encodings and collapse whitespace before the classifier runs; score both raw and normalised forms and take the worse result.
3. **Cover the whole input and finish first.** Chunk long inputs; buffer streamed output until the output classifier has scored it, or stream with a short delay and a cut-off.
4. **Harden judges.** Pass the judged text inside clear delimiters, instruct the judge to ignore instructions within it, require a structured verdict with a reason, and check the reason against rules. For release decisions, use two different judge models or a judge plus a deterministic metric.
5. **Keep AI code review advisory.** Require human approval for merges, enforce CODEOWNERS on security-sensitive paths, and run deterministic SAST, secret and dependency scanners regardless of the AI verdict.

```yaml
# Branch protection intent (expressed as policy-as-code; adapt to your platform)
protected_branches:
  main:
    required_approving_human_reviews: 1
    require_code_owner_reviews: true
    required_status_checks: [sast, secret-scan, dependency-scan]
    ai_review_counts_as_approval: false
```

6. **Reduce probing.** Return only allow or deny to callers, not scores; rate limit and alert on many near-identical rejected submissions.
7. **Audit approvals.** Randomly sample a fixed percentage of items the model approved for human review and track the miss rate over time.

### Phase 3 — Roll out

- **Pilot:** run deterministic checks and second judges in shadow mode to measure disagreement with the current AI control.
- **Broad:** enforce layered gating for high-impact decisions; turn off AI-only approvals.
- **Enforce:** require an adaptive red-team report before any AI control model or prompt change ships.
- **Compatibility risks:** more items go to human review; buffering output adds latency; normalisation can change meaning for some languages. **Rollback:** adjust impact thresholds, not the rule that high-impact decisions need more than one model.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Inventory of AI-gated decisions | Security architecture | S |
| Layered gating and deterministic checks | Application and platform developers | M |
| Input normalisation and full-length scoring | AI safety engineering | M |
| Judge hardening and diversity | ML engineering | M |
| Branch protection and advisory AI review | DevSecOps | S |
| Adaptive red-team programme and audits | Red team / AI safety | M |

## 7. Verification and testing

- **Unit tests:** deterministic findings always block; high-impact items never auto-approve.

```python
def test_rule_finding_blocks_even_if_model_safe():
    assert gate(None, "safe", ["hardcoded-secret"], "low") == "block"

def test_high_impact_never_auto_approved():
    assert gate(None, "safe", [], "high") == "human_review"
```

- **Normalisation tests:** inputs containing invisible or format characters produce the same verdict as their visible equivalents.
- **Adaptive evaluation:** in an authorized exercise, a red team with query access attempts to get canary-marked items (harmless stand-ins that the control is configured to flag) past each control using transformation classes from public research; report bypass rate per class and track it per release.
- **Judge robustness:** run the evaluation set with and without reviewer-addressed text injected into the judged items and compare verdict stability.
- **Branch protection check:** confirm via the platform API that AI review alone cannot satisfy merge requirements.

## 8. Detection and monitoring

**Log sources:** guardrail and classifier decision logs (normalised input hash, verdict, score), judge outputs and reasons, code review bot comments and merge events, triage platform decisions, human audit results.

**Key signals:**
- Rising disagreement between model verdicts and deterministic checks or human audits.
- Many rejected submissions from one source followed by an accepted near-duplicate (boundary probing).
- Inputs whose raw and normalised forms receive different verdicts.
- Merged changes where the AI reviewer approved and post-merge scanners found issues.

```spl
index=ai_controls sourcetype=classifier_decision
| eval flipped=if(verdict_raw!=verdict_normalised,1,0)
| stats count AS total, sum(eval(verdict="deny")) AS denies, sum(flipped) AS flips BY source_id, control
| where (denies >= 10 AND total - denies >= 1) OR flips >= 3
```

(`ai_controls` and `classifier_decision` are placeholder index and sourcetype names.)

**Expected false positives:** legitimate users rephrasing after a false positive, multilingual content where normalisation changes scores, and developers iterating on a pull request.

## 9. Incident response playbook

1. **Triage:** identify the item that passed the control, the verdict and reasoning, and what it led to (model output, merged code, delivered email, approved transaction).
2. **Contain:** add a deterministic block for the observed pattern class, pause automatic approvals for the affected control, and revert or quarantine the passed artefacts.
3. **Scope:** search decision logs for similar inputs or sources in the period; re-score recent approvals with the updated control.
4. **Eradicate:** retrain or reconfigure the classifier, harden the judge prompt, extend normalisation, and patch any code that was merged.
5. **Recover:** restore automatic approvals once the bypass class is covered and audits show normal miss rates.
6. **Lessons learned:** add the bypass class to the adaptive red-team suite and revisit which decisions may be model-only.

## 10. Implementation checklist

- [ ] Every AI-gated security or trust decision inventoried
- [ ] No high-impact decision rests on a single model verdict
- [ ] Deterministic checks run independently of the model
- [ ] Inputs normalised and decoded before scoring
- [ ] Classifiers cover full input length and finish before output release
- [ ] Judges receive delimited data, return structured verdicts, and are diversified for key decisions
- [ ] AI code review advisory only; human approval and CODEOWNERS enforced
- [ ] Scores not exposed to callers; probing rate limited
- [ ] Random human audit of model approvals
- [ ] Adaptive red-team results required per control release
- [ ] Alerts on disagreement spikes and boundary probing

## 11. References

- Shi et al., "Optimization-based Prompt Injection Attack to LLM-as-a-Judge" (JudgeDeceiver, ACM CCS 2024)
- MITRE ATLAS — AML.T0015 Evade AI Model, AML.T0043 Craft Adversarial Data
- OWASP Machine Learning Security Top 10 — ML01 Input Manipulation Attack
- OWASP Top 10 for LLM Applications 2025 — LLM01 Prompt Injection
- NIST AI 100-2 E2025 — Adversarial Machine Learning: A Taxonomy and Terminology of Attacks and Mitigations
- MITRE CWE-693 Protection Mechanism Failure; CWE-1039 Inadequate Detection or Handling of Adversarial Input Perturbations in Automated Recognition Mechanism
- Unicode Standard Annex #15 — Unicode Normalization Forms
