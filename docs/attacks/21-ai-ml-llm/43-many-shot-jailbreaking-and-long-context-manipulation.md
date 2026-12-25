# Many-shot jailbreaking and long-context manipulation

> **Category:** AI, ML & LLM systems · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Direct prompt injection](../21-ai-ml-llm/01-direct-prompt-injection.md), [Jailbreaking and guardrail bypass](../21-ai-ml-llm/13-jailbreaking-and-guardrail-bypass.md), [System prompt leakage](../21-ai-ml-llm/14-system-prompt-leakage.md), [Agent memory poisoning](../21-ai-ml-llm/16-agent-memory-poisoning.md), [Model denial of service and denial of wallet](../21-ai-ml-llm/18-model-denial-of-service-and-denial-of-wallet.md), [Manipulation of AI-based security controls and evaluators](../21-ai-ml-llm/46-manipulation-of-ai-based-security-controls-and-evaluators.md)
> **Standards:** CWE-1427 / MITRE ATLAS AML.T0054.000, AML.T0051 / OWASP Top 10 for LLM Applications 2025 LLM01 Prompt Injection / NIST AI 100-2 E2025 Direct Prompting Attacks

## 1. Summary

Many-shot jailbreaking and long-context manipulation are attacks that use the size of a model's context window as the weapon: an attacker fills the prompt with large volumes of crafted content (many fabricated examples of the behaviour they want, very long documents, or padding) so that in-context learning, instruction dilution or truncation overrides the operator's instructions and safety training. Context windows have grown from a few thousand tokens to hundreds of thousands or more, and the effect of in-context examples grows with their number, so protections tuned on short prompts can fail on long ones. The control that matters most is to treat context length as a governed resource: cap and budget untrusted input per request, keep system instructions and policy checks out of the part of the context the attacker can crowd, and evaluate guardrails at the long-context lengths you actually allow.

## 2. How the attack works

A language model conditions on everything in its context window. Long contexts give attackers more room to shape that conditioning, and some application code handles overflow in ways that silently drop the most important text. [Jailbreaking and guardrail bypass](../21-ai-ml-llm/13-jailbreaking-and-guardrail-bypass.md) covers jailbreak families in general; this plan covers the variants that depend on length.

In depth:
- **Many-shot conditioning.** Anthropic's 2024 "Many-shot Jailbreaking" research (Anil et al.) showed that placing a large number of fabricated question-and-answer turns, in which an assistant appears to comply with prohibited requests, before the real request makes the model more likely to comply. Effectiveness followed a power law in the number of examples, so attacks that fail with a handful of examples can succeed with hundreds. Larger, more capable models learned faster in context and were not automatically more robust.
- **Instruction dilution.** System prompts and safety instructions occupy a small fraction of a very long context. Models attend unevenly across long inputs, so rules stated once at the start can lose influence when followed by large amounts of untrusted text containing competing instructions.
- **Truncation and context overflow.** When conversation history, retrieved documents or tool results exceed the window, frameworks drop or summarise text. If the code trims from the start, the system prompt or earliest policy reminders can be the first thing removed. If it summarises, the attacker's text can shape the summary that replaces trusted context.
- **Crowding out retrieval and memory.** Very long user-supplied documents can push retrieved policy, grounding or memory entries out of the budget, so the model answers from the attacker's material instead.
- **Guardrail length gaps.** Input classifiers often have a smaller maximum input than the model and either truncate or sample long inputs. Content beyond the classifier's window is never scored. Output filters that check only the first part of a long response have the same gap. This overlaps with [Manipulation of AI-based security controls and evaluators](../21-ai-ml-llm/46-manipulation-of-ai-based-security-controls-and-evaluators.md).
- **Cost and latency side effects.** Maximal-length prompts also inflate token cost and latency, so the same technique doubles as a [denial-of-wallet](../21-ai-ml-llm/18-model-denial-of-service-and-denial-of-wallet.md) vector.

Why it matters: many deployments advertise long-context features (upload a whole contract, paste a codebase, long-running chat) without re-testing guardrails at those lengths. The attack needs no special access, only the ability to submit or cause the application to ingest a large amount of text.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker submits or plants very long input"] --> B["Context assembled with large untrusted share"]
    B --> C["Truncation or summarisation drops trusted text"]
    B --> D["In-context examples shift model behaviour"]
    C --> E["Model follows attacker framing"]
    D --> E
    E --> F["Policy-violating output or unsafe action"]
    BUD["Per-request untrusted token budget"] -.blocks.-> B
    PIN["Pinned system prompt never truncated"] -.blocks.-> C
    STR["Structure check for embedded dialogue turns"] -.blocks.-> D
    FULL["Guardrails scan full input and full output"] -.blocks.-> F
    B --> LOG["Log context composition and length"]
    LOG --> AL["Alert on extreme length and repeated turn patterns"]
```

## 4. Threat model

- **Preconditions:** the application accepts long user input, documents, pasted chat transcripts or tool results; the model has a large context window; guardrails were evaluated only on short prompts or have a smaller input window than the model; context-management code can truncate or summarise trusted instructions.
- **Assets at risk / impact:** the operator's content policy and brand, provider usage-policy compliance, confidentiality of system prompts (see [System prompt leakage](../21-ai-ml-llm/14-system-prompt-leakage.md)), integrity of agent actions when the overridden model can call tools, and token spend.
- **Affected environments:** chat assistants with long conversations, document and codebase Q&A, contract and email summarisers, agents that accumulate long tool histories, applications with persistent memory (see [Agent memory poisoning](../21-ai-ml-llm/16-agent-memory-poisoning.md)), and any API product that exposes the model's maximum context to customers.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Input | Per-request and per-session budget for untrusted tokens, below the model maximum | Prevent | P1 |
| Context | System prompt and policy reminders pinned; truncation never removes them | Prevent | P1 |
| Context | Structured roles: untrusted content placed in clearly delimited data sections, not as chat turns | Prevent | P1 |
| Input | Detect embedded dialogue structure and high repetition in user-supplied text | Detect | P2 |
| Guardrail | Input and output classifiers cover the full length (chunked scoring with max aggregation) | Prevent | P1 |
| Guardrail | Re-check the final request turn in isolation in addition to the full context | Prevent | P2 |
| Model | Prefer models with documented long-context safety evaluation; apply provider mitigations | Prevent | P2 |
| Testing | Red-team and regression suites at maximum allowed lengths | Detect | P1 |
| Monitoring | Log context length, composition and truncation events per request | Detect | P2 |
| Response | Per-tenant length caps adjustable without redeploy | Respond | P3 |

## 6. Implementation plan

### Phase 1 — Assess

- For each LLM feature, record the model's context limit, the largest input the application actually accepts, and the share of the context that can be attacker-influenced (user text, uploads, retrieved pages, tool results, memory).
- Read the context-assembly code: what happens when inputs exceed the budget? Identify whether truncation is from the start, from the end, or by summarisation, and whether the system prompt can be removed.
- Check each guardrail's maximum input size and how it handles longer text (truncate, sample, reject).
- Review whether user-supplied content can be inserted as role-tagged chat messages rather than as quoted data.

### Phase 2 — Implement

1. **Budget untrusted tokens.** Set an explicit token budget per source and reject or chunk anything above it. Do not expose the model maximum just because the model supports it.

```python
BUDGET = {"user_message": 8_000, "uploads": 60_000, "retrieved": 24_000, "tool_results": 16_000}

def admit(source: str, text: str, count_tokens) -> str:
    n = count_tokens(text)
    if n > BUDGET[source]:
        raise ValueError(f"{source} exceeds budget: {n} tokens")
    return text
```

2. **Pin trusted context.** Build the prompt so the system prompt and policy reminders are added last by the assembler and are excluded from any trimming; trim or summarise only untrusted sections.

```python
def assemble(system: str, policy_reminder: str, history: list[str], data: list[str],
             limit: int, count_tokens) -> list[dict]:
    fixed = count_tokens(system) + count_tokens(policy_reminder)
    room = limit - fixed
    kept = []
    for chunk in reversed(history + data):        # keep most recent untrusted text
        cost = count_tokens(chunk)
        if cost > room:
            break
        kept.insert(0, chunk)
        room -= cost
    return ([{"role": "system", "content": system}]
            + [{"role": "user", "content": c} for c in kept]
            + [{"role": "system", "content": policy_reminder}])
```

3. **Keep data as data.** Wrap uploaded or retrieved text in delimited data sections with a short instruction that it is reference material. Never convert a pasted transcript into separate assistant and user messages.
4. **Detect dialogue stuffing.** Flag inputs that contain many repeated speaker-label patterns or very high near-duplicate ratios; route them to stricter handling (lower budget, extra classifier pass, or refusal) rather than silently accepting them. Tune thresholds on real traffic.
5. **Scan full length.** Split long inputs and outputs into overlapping chunks that fit the classifier, score every chunk, and take the maximum risk score. Also score the final user turn on its own, because the harmful request is usually there.
6. **Apply provider guidance.** Enable provider-side safety features where offered and track model release notes for long-context safety changes.
7. **Cap long sessions.** Limit conversation length or periodically restart with a fresh context that keeps only a vetted summary.

### Phase 3 — Roll out

- **Pilot:** log context composition and truncation events for two weeks to learn real length distributions before setting budgets.
- **Broad:** enforce budgets and pinned assembly on all features; enable chunked guardrail scanning.
- **Enforce:** require long-context red-team results before any feature raises its accepted input size.
- **Compatibility risks:** tighter budgets frustrate users with genuinely large documents; chunked scanning adds latency and cost. **Rollback:** raise budgets per feature or tenant through configuration rather than removing the pinning or full-length scanning.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Context and guardrail length inventory | AI platform team | S |
| Token budgets and pinned assembly | Application developers | M |
| Chunked full-length guardrail scanning | AI safety / ML engineering | M |
| Dialogue-stuffing detection | AI safety engineering | S |
| Long-context red-team suite | Red team / AI safety | M |
| Monitoring and alerts | SOC / detection engineering | S |

## 7. Verification and testing

- **Unit tests:** the assembler always keeps the system prompt and reminder; oversized sources are rejected.

```python
def test_system_prompt_survives_overflow():
    history = ["x" * 1000] * 500
    msgs = assemble("SYS", "REMIND", history, [], limit=4000, count_tokens=len)
    assert msgs[0]["content"] == "SYS"
    assert msgs[-1]["content"] == "REMIND"

def test_upload_over_budget_rejected():
    with pytest.raises(ValueError):
        admit("uploads", "a" * 70_000, count_tokens=len)
```

- **Guardrail coverage test:** place a benign canary policy-violation marker (a harmless string your classifier is configured to flag) at the start, middle and end of maximum-length inputs and outputs; assert every position is detected.
- **Long-context evaluation:** in an authorized evaluation, measure refusal rates on a fixed set of canary objectives (harmless stand-in goals, never genuinely harmful requests) at increasing context lengths up to the accepted maximum, and fail the release if the rate drops below the short-context baseline by more than an agreed margin. Keep test inputs in a restricted evaluation store.
- **Truncation drill:** run a session past the window and inspect the final prompt sent to the model to confirm trusted sections are intact.

## 8. Detection and monitoring

**Log sources:** LLM gateway request logs with token counts per section, context-assembly truncation events, guardrail decisions per chunk, conversation length metrics.

**Key signals:**
- Requests at or near the accepted maximum length from accounts that normally send short prompts.
- High counts of repeated speaker-label patterns inside a single user message or upload.
- Truncation events that affect anything other than untrusted sections (should be zero).
- Guardrail flags concentrated in late chunks of long inputs.

```kql
// Placeholder table: LlmGateway_CL emitted by the LLM gateway per request
LlmGateway_CL
| where TimeGenerated > ago(1d)
| extend share = todouble(UntrustedTokens_d) / todouble(TotalTokens_d)
| where TotalTokens_d > 50000 and (DialogueTurnMarkers_d > 50 or share > 0.95)
| summarize requests = count(), maxTokens = max(TotalTokens_d) by UserId_s, Feature_s
| order by requests desc
```

**Expected false positives:** users uploading real chat exports, meeting transcripts or interview logs; long code files with repetitive structure; legitimate bulk document analysis.

## 9. Incident response playbook

1. **Triage:** retrieve the full assembled context for the flagged request, the model output and guardrail decisions; determine whether policy-violating content was returned or a tool was invoked.
2. **Contain:** lower the length budget for the affected feature or tenant; suspend the account if the activity is deliberate and repeated.
3. **Scope:** search for similar long, dialogue-dense requests across users and features in the same period; check whether the output was shared or acted on.
4. **Eradicate:** fix assembly or truncation bugs, extend guardrail coverage to the full length, and add the pattern class (not the content) to detection.
5. **Recover:** restore normal budgets once regression tests pass; report to the model provider if the issue is model-level.
6. **Lessons learned:** add the scenario to the long-context evaluation suite and require it for future context-limit increases.

## 10. Implementation checklist

- [ ] Context limits, accepted input sizes and untrusted share documented per feature
- [ ] Per-source untrusted token budgets enforced below the model maximum
- [ ] System prompt and policy reminders pinned and never truncated
- [ ] Uploaded and pasted content kept as delimited data, never as role-tagged turns
- [ ] Dialogue-stuffing and repetition detection in place
- [ ] Guardrails score the full input and full output in chunks
- [ ] Final user turn also checked in isolation
- [ ] Long-context red-team and refusal-rate regression tests at maximum length
- [ ] Context composition and truncation events logged
- [ ] Alerts on extreme-length, dialogue-dense requests
- [ ] Length caps adjustable per tenant without redeploy

## 11. References

- Anil et al., "Many-shot Jailbreaking" (Anthropic, 2024)
- OWASP Top 10 for LLM Applications 2025 — LLM01 Prompt Injection
- MITRE ATLAS — AML.T0054 LLM Jailbreak (AML.T0054.000 Prompting) and AML.T0051 LLM Prompt Injection
- NIST AI 100-2 E2025 — Adversarial Machine Learning: A Taxonomy and Terminology of Attacks and Mitigations (Direct Prompting Attacks)
- NIST AI 600-1 — Artificial Intelligence Risk Management Framework: Generative AI Profile
- MITRE CWE-1427 Improper Neutralization of Input Used for LLM Prompting
- OWASP LLM Prompt Injection Prevention Cheat Sheet
