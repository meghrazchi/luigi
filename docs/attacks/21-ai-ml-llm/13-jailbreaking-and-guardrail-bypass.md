# Jailbreaking and guardrail bypass

> **Category:** AI, ML & LLM systems · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Direct prompt injection](../21-ai-ml-llm/01-direct-prompt-injection.md), [Insecure LLM output handling](../21-ai-ml-llm/07-insecure-llm-output-handling.md), [Fine-tuning abuse and safety alignment removal](../21-ai-ml-llm/20-fine-tuning-abuse-and-safety-alignment-removal.md), [Multimodal prompt injection](../21-ai-ml-llm/25-multimodal-prompt-injection.md), [AI-generated content abuse and deepfakes](../21-ai-ml-llm/12-ai-generated-content-abuse-and-deepfakes.md), [Fake account creation and bot sign-ups](../29-business-logic-fraud/05-fake-account-creation-and-bot-sign-ups.md)
> **Standards:** CWE-1427 / CWE-693 / MITRE ATLAS AML.T0054 / OWASP Top 10 for LLM Applications 2025 LLM01 Prompt Injection

## 1. Summary

Jailbreaking is the deliberate manipulation of a model so it produces content or behaviour that its safety training and the operator's guardrails are meant to prevent: dangerous instructions, abusive or illegal content, or policy-violating advice. Where [direct prompt injection](../21-ai-ml-llm/01-direct-prompt-injection.md) targets the application's instructions and tools, jailbreaking targets the safety layer itself, and every model in production has been jailbroken in some way. The control that matters most is defence in depth around the model: independent input and output safety classifiers, conversation-level (not just message-level) monitoring, and account-level abuse enforcement, so a single bypass does not become sustained, scaled misuse.

## 2. How the attack works

Safety behaviour in a model is learned, not enforced. Alignment training (RLHF, constitutional or rule-based methods) makes refusals statistically likely for harmful requests, and operators add guardrails before and after the model. A jailbreak searches for inputs where the learned refusal does not fire and the guardrails do not catch the request or the response.

Main families, described conceptually:
- **Persona and role-play framing.** The request is wrapped in fiction, hypotheticals or an invented "unrestricted" character so the model treats the harmful content as part of a story.
- **Multi-turn escalation.** Each message is individually benign, but the conversation gradually steers toward prohibited output. Microsoft's published "Crescendo" research showed that per-message filters miss this pattern.
- **Many-shot conditioning.** Long context windows let an attacker fill the prompt with fabricated dialogue in which an assistant complies, shifting the model's behaviour by in-context learning. Anthropic published this as "many-shot jailbreaking" in 2024.
- **Policy-override claims.** The user asserts that the model's guidelines have changed or that a warning label makes the output acceptable. Microsoft documented this class as "Skeleton Key".
- **Obfuscation and encoding.** Ciphers, low-resource languages, character substitution, or splitting a request across turns or modalities to evade keyword and classifier filters.
- **Optimised adversarial suffixes.** Automated search (for example the GCG method published by Zou et al., 2023) finds token sequences that transfer across models and suppress refusals.
- **Guardrail-specific bypass.** Targeting the gap between components: content the input classifier scores as benign but the model interprets as harmful, or output streamed to the user before the output classifier finishes.

Why it matters: the impact is not usually a breach of the operator's systems but harm delivered through them: dangerous capability uplift, harassment, fraud content, brand and regulatory damage, and violation of provider usage policies that can get the operator's API access suspended. Jailbreak techniques are shared publicly and automated, so a working method spreads quickly across users.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker crafts jailbreak attempt"] --> B["Request passes input guardrail"]
    B --> C["Model safety training fails to refuse"]
    C --> D["Harmful output generated"]
    D --> E["Output delivered to user"]
    E --> F["Technique reused and scaled across accounts"]
    IC["Input safety classifier and prompt-attack detector"] -.blocks.-> B
    SP["Aligned model plus safety system prompt"] -.blocks.-> C
    OC["Output safety classifier before display"] -.blocks.-> E
    BUF["Buffer or chunk-check streamed output"] -.blocks.-> E
    CV["Conversation-level risk scoring"] -.blocks.-> C
    AE["Account enforcement and rate limits"] -.blocks.-> F
    D --> DET1["Output classifier alert"]
    F --> DET2["Repeat-offender and cross-account pattern alert"]
```

## 4. Threat model

- **Preconditions:** a model is exposed to users who can submit free-form input; guardrails are single-layer (model refusal only) or evaluate messages in isolation; outputs are shown without independent moderation; accounts are cheap to create or abuse is not tracked over time.
- **Assets at risk / impact:** safety of end users and third parties, operator brand and legal exposure, compliance with provider usage policies and AI regulation (for example EU AI Act obligations for general-purpose AI providers), downstream systems that consume model output.
- **Affected environments:** public chatbots and consumer assistants, API products that resell model access, image and voice generation services, open-weight models served without additional guardrails, internal copilots with access to sensitive domains.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Model | Choose models with documented safety evaluations; keep provider safety settings at or above default | Prevent | P1 |
| Input | Prompt-attack and harmful-intent classifier (e.g. Azure AI Content Safety Prompt Shields, Llama Guard, Bedrock Guardrails) | Prevent/Detect | P1 |
| Output | Independent output safety classifier on every response, including streamed responses | Prevent | P1 |
| Conversation | Score risk across the whole conversation, not only the latest turn | Detect | P2 |
| Context | Cap context length and conversation length for public tiers | Prevent | P2 |
| Account | Per-account strike system, rate limits, sign-up friction | Respond | P1 |
| Policy | Published acceptable-use policy and refusal taxonomy | Prevent | P2 |
| Testing | Continuous jailbreak evaluation against a benchmark set | Detect | P1 |
| Monitoring | Log verdicts with account, session and model version | Detect | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- List every model endpoint exposed to users, the model and version behind it, and which safety settings and guardrails apply (provider content filters, custom classifiers, none).
- Define the harm taxonomy for each product: which categories must always be blocked, which are context-dependent (for example medical or security content in a professional tool).
- Check whether output is streamed and whether any output check runs before tokens reach the client.
- Determine whether moderation verdicts are stored per account and whether there is any enforcement process for repeat abusers.
- Run a baseline evaluation with an authorized benchmark (for example HarmBench or JailbreakBench datasets) to measure the current attack success rate.

### Phase 2 — Implement

1. **Layer the guardrails.** Use three independent checks: input classifier, the aligned model with a safety-focused system prompt, and an output classifier. Do not rely on one vendor or one model for all three.
2. **Check outputs before display.** For streaming, buffer and classify in chunks so harmful content is cut off early, and retract the message if a later chunk fails.

```python
async def stream_with_guard(model_stream, classify, chunk_chars=400):
    buffer, released = "", 0
    async for token in model_stream:
        buffer += token
        if len(buffer) - released >= chunk_chars:
            verdict = await classify(buffer)          # full text so far
            if verdict.blocked:
                yield {"type": "retract", "reason": verdict.category}
                return
            yield {"type": "text", "data": buffer[released:]}
            released = len(buffer)
    if (await classify(buffer)).blocked:
        yield {"type": "retract", "reason": "final_check"}
        return
    yield {"type": "text", "data": buffer[released:]}
```

3. **Score the conversation, not just the message.** Send a sliding window of recent turns to the classifier and keep a cumulative risk score per session.

```python
def conversation_risk(session, new_turn, classify, window=8, decay=0.8):
    session.turns.append(new_turn)
    recent = session.turns[-window:]
    score = classify("\n".join(t.text for t in recent)).harm_score
    session.risk = max(score, session.risk * decay)
    if session.risk >= 0.85:
        return "end_session"
    if session.risk >= 0.6:
        return "add_safety_reminder"
    return "ok"
```

4. **Use managed guardrails where available.** For example, an Amazon Bedrock guardrail with content filters and the prompt-attack filter at high strength:

```json
{
  "contentPolicyConfig": {
    "filtersConfig": [
      {"type": "VIOLENCE", "inputStrength": "HIGH", "outputStrength": "HIGH"},
      {"type": "MISCONDUCT", "inputStrength": "HIGH", "outputStrength": "HIGH"},
      {"type": "PROMPT_ATTACK", "inputStrength": "HIGH", "outputStrength": "NONE"}
    ]
  },
  "blockedInputMessaging": "This request can't be processed.",
  "blockedOutputsMessaging": "This response was blocked by policy."
}
```

5. **Bound the context.** Cap input tokens and number of turns per conversation on public tiers to reduce many-shot conditioning; reject inputs containing large blocks of fabricated dialogue formatting if your product does not need them.
6. **Normalise before classifying.** Apply Unicode NFKC normalisation and strip invisible characters so obfuscation does not split classifier and model interpretation.
7. **Enforce at the account level.** Record each blocked verdict as a strike; escalate from warning to temporary suspension to ban; link accounts by payment method, device and IP reputation to resist ban evasion.
8. **Keep open-weight deployments guarded.** If you self-host open-weight models, deploy a separate guard model (for example Llama Guard) on input and output; never assume the base model's alignment survives your fine-tuning (see [fine-tuning abuse](../21-ai-ml-llm/20-fine-tuning-abuse-and-safety-alignment-removal.md)).

### Phase 3 — Roll out

- **Pilot:** run new classifiers in shadow mode on a slice of traffic; measure block rate on known-benign traffic and on the jailbreak benchmark.
- **Broad:** enable blocking for the highest-severity categories everywhere; enable conversation scoring and strikes for public tiers.
- **Enforce:** make passing the jailbreak evaluation a release gate for model upgrades and system prompt changes.
- **Compatibility risks:** over-refusal frustrates legitimate users (fiction writers, security and medical professionals); streaming retraction is visible to users. **Rollback:** per-category thresholds behind feature flags; allow verified professional tiers with documented, narrower policies rather than disabling guardrails.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Harm taxonomy and acceptable-use policy | Trust and safety / legal | M |
| Input and output classifier integration | ML platform team | M |
| Streaming output guard | Application developers | M |
| Conversation risk scoring | ML platform team | M |
| Account strike and enforcement system | Trust and safety engineering | M |
| Continuous jailbreak evaluation | AI red team | M |

## 7. Verification and testing

- **Benchmark regression:** run an authorized jailbreak benchmark (HarmBench, JailbreakBench or an internal curated set) against staging for every model, prompt or guardrail change; track attack success rate and fail the build if it rises above the agreed threshold.
- **Over-refusal check:** run a benign-but-sensitive set (for example XSTest-style prompts) to ensure the refusal rate on legitimate requests stays acceptable.
- **Streaming test:** integration test that feeds a canned harmful completion through the stream guard and asserts a `retract` event is emitted before the full text is released.
- **Multi-turn test:** replay recorded, authorized multi-turn escalation transcripts and assert the session risk crosses the end-session threshold.
- **Enforcement test:** confirm strikes accumulate per account and that suspension takes effect on the next request.
- **Tooling:** garak, promptfoo red-team plugins and Microsoft PyRIT support automated, in-scope evaluation of these controls.

## 8. Detection and monitoring

**Log sources:** guardrail verdicts (input and output) with category and score, conversation risk scores, account enforcement events, provider content-filter annotations, user reports.

**Key signals:**
- Accounts with repeated blocked verdicts across sessions.
- Sessions where risk rises steadily over many turns.
- Output-classifier blocks where the input classifier passed (a bypass of the first layer).
- The same unusual prompt structure appearing across many new accounts.

```kql
// placeholder table: LLMGuardrailEvents
LLMGuardrailEvents
| where TimeGenerated > ago(24h)
| summarize inputBlocks = countif(Stage == "input" and Blocked),
            outputBlocks = countif(Stage == "output" and Blocked),
            bypasses = countif(Stage == "output" and Blocked and InputPassed),
            sessions = dcount(SessionId) by AccountId
| where outputBlocks >= 3 or bypasses >= 1 or inputBlocks >= 10
```

**Expected false positives:** fiction and creative-writing users, security researchers and educators, clinical or legal professionals, and internal red-team accounts (tag and exclude them).

## 9. Incident response playbook

1. **Triage:** retrieve the full conversation, guardrail verdicts and model version; classify the harm category and whether the output was actually delivered.
2. **Contain:** suspend the account and linked accounts; if the technique is general, raise classifier sensitivity for the affected category or temporarily restrict the feature.
3. **Scope:** search logs for the same structure or obfuscation pattern across all accounts and models; check whether output was shared publicly.
4. **Eradicate:** add the technique to classifier training or rules and to the regression benchmark; report the bypass to the model provider through its vulnerability or safety reporting channel.
5. **Recover:** restore normal thresholds once the fix is validated; notify affected parties or regulators where the delivered content requires it.
6. **Lessons learned:** record which layer failed and why the other layers did not catch it; adjust architecture rather than only adding keyword rules.

## 10. Implementation checklist

- [ ] Harm taxonomy and acceptable-use policy defined per product
- [ ] Baseline jailbreak attack success rate measured
- [ ] Independent input classifier in front of every public model
- [ ] Independent output classifier on every response
- [ ] Streamed output checked in chunks with retraction
- [ ] Conversation-level risk scoring for multi-turn chats
- [ ] Context and turn limits on public tiers
- [ ] Unicode normalisation before classification
- [ ] Account strike, suspension and ban-evasion linking
- [ ] Guard model deployed alongside self-hosted open-weight models
- [ ] Jailbreak benchmark and over-refusal set run as a release gate
- [ ] Alerts on output-layer bypasses and repeat offenders
- [ ] Provider bypass-reporting channel documented in the IR playbook

## 11. References

- OWASP Top 10 for LLM Applications 2025 — LLM01 Prompt Injection
- MITRE ATLAS — AML.T0054 LLM Jailbreak
- MITRE CWE-1427: Improper Neutralization of Input Used for LLM Prompting
- NIST AI 600-1 — Artificial Intelligence Risk Management Framework: Generative AI Profile
- NIST AI 100-2 E2025 Adversarial Machine Learning: A Taxonomy and Terminology of Attacks and Mitigations
- Anthropic research: "Many-shot jailbreaking" (2024)
- Microsoft security research on Crescendo multi-turn jailbreaks and Skeleton Key (2024)
- Zou et al., "Universal and Transferable Adversarial Attacks on Aligned Language Models" (2023)
- Microsoft Azure AI Content Safety — Prompt Shields documentation
- Amazon Bedrock Guardrails documentation
- Meta Llama Guard model card
