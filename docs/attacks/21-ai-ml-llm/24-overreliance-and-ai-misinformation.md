# Overreliance and AI misinformation

> **Category:** AI, ML & LLM systems · **Part:** Part III — Specialized domains · **Severity:** Medium · **Related:** [Insecure LLM output handling](../21-ai-ml-llm/07-insecure-llm-output-handling.md), [Excessive agency in AI agents](../21-ai-ml-llm/08-excessive-agency-in-ai-agents.md), [Retrieval (RAG) data poisoning](../21-ai-ml-llm/11-retrieval-rag-data-poisoning.md), [Hallucinated package names (slopsquatting)](../21-ai-ml-llm/23-hallucinated-package-names-slopsquatting.md), [Insecure AI-generated code and coding assistant risks](../21-ai-ml-llm/27-insecure-ai-generated-code-and-coding-assistant-risks.md), [Shadow AI and data leakage to public AI tools](../21-ai-ml-llm/26-shadow-ai-and-data-leakage-to-public-ai-tools.md), [Human-agent trust exploitation and approval fatigue](../21-ai-ml-llm/37-human-agent-trust-exploitation-and-approval-fatigue.md)
> **Standards:** OWASP Top 10 for LLM Applications 2025 LLM09 Misinformation / NIST AI 600-1 Generative AI Profile (Confabulation)

## 1. Summary

Language models produce fluent, confident text whether or not it is correct. They invent facts, citations, policies, figures and code APIs ("hallucination" or "confabulation"), and they can be steered into wrong answers by poisoned context. Overreliance is the organisational failure mode: people and systems treat that output as authoritative and act on it without verification, turning a model error into a legal, financial, safety or security incident. The control that matters most is designing every high-stakes use so that model output is grounded in verifiable sources, checked before it takes effect, and owned by an accountable human, rather than relying on the model to be right.

## 2. How the attack works

This is less an attack than a systemic weakness that both accidents and adversaries exploit. A model generates the most plausible continuation of its input; plausibility is not truth. Users, especially under time pressure, extend the trust they would give an expert to a system that sounds like one.

In depth:
- **Confabulation.** Models fabricate details that fit the pattern of a correct answer: case citations, academic references, product specifications, refund policies, statistics. They are most likely to do so on niche, recent or ambiguous topics and when asked for specifics they do not have.
- **Customer-facing commitments.** In a 2024 decision, a Canadian tribunal held an airline responsible for a bereavement-fare policy that its website chatbot had invented, rejecting the argument that the chatbot was a separate entity. Organisations are generally accountable for what their AI says to customers.
- **Professional reliance.** In a widely reported 2023 US case, lawyers were sanctioned after filing a brief citing court decisions that a chatbot had fabricated; similar incidents have since recurred in multiple jurisdictions.
- **Automation bias in workflows.** Analysts, reviewers and agents accept summaries, triage decisions and generated code with less scrutiny than human work. In security operations, an incorrect AI summary can close a real incident; in software, plausible but insecure code is merged (see [Insecure AI-generated code and coding assistant risks](../21-ai-ml-llm/27-insecure-ai-generated-code-and-coding-assistant-risks.md)), and invented package names open a supply-chain path (see [slopsquatting](../21-ai-ml-llm/23-hallucinated-package-names-slopsquatting.md)).
- **Adversarial misinformation.** Attackers can plant false content where a model will read it (web pages, documents, RAG sources) so that the model repeats it with authority; see [Retrieval (RAG) data poisoning](../21-ai-ml-llm/11-retrieval-rag-data-poisoning.md).
- **Sycophancy and framing.** Models tend to agree with the premise of a question, so a leading prompt can elicit confirmation of a false claim.

Why it matters: the harm happens downstream, at the point a person or system acts. Controls must therefore sit in the workflow and the product design, not only in the model.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["User or system asks model for facts, advice or code"] --> B["Model generates plausible but unverified output"]
    B --> C["Output presented as authoritative"]
    C --> D["Human or automation acts without checking"]
    D --> E["Wrong decision, commitment, code or publication"]
    P["Poisoned or false source content"] --> B
    G["Grounding in approved sources with citations"] -.blocks.-> B
    V["Automated citation and fact verification"] -.blocks.-> C
    U["UI disclosure, confidence and abstention"] -.blocks.-> C
    H["Human review gate for high-stakes actions"] -.blocks.-> D
    S["Scope limits on what the assistant may answer"] -.blocks.-> B
    E --> F["Feedback, incident reporting and evaluation loop"]
```

## 4. Threat model

- **Preconditions:** model output feeds decisions, customer communication, publications, code or automated actions; no grounding, verification or human accountability is designed in; users are not trained on model limitations.
- **Assets at risk / impact:** customers misled by invented policies or prices; legal and regulatory liability; incorrect medical, financial or legal guidance; security incidents from wrong triage or insecure code; reputational damage from published errors.
- **Affected environments:** customer-service chatbots, internal knowledge assistants, AI-assisted SOC triage, coding assistants and agents, content generation for marketing and documentation, decision-support tools in regulated sectors.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Governance | Use-case risk classification defining where AI output may be used and with what review | Prevent | P1 |
| Governance | Named human owner accountable for each AI-assisted decision type | Prevent | P1 |
| Design | Ground answers in approved sources (RAG) and require citations | Prevent | P1 |
| Design | Restrict scope: refuse or hand off questions outside approved sources | Prevent | P1 |
| Verification | Automated checks that cited sources exist and support the claim | Detect | P2 |
| Verification | Deterministic lookup for prices, policies and account data instead of generation | Prevent | P1 |
| Workflow | Human review gate before external publication or irreversible action | Prevent | P1 |
| UX | Clear AI disclosure, visible sources and "verify before use" cues | Prevent | P2 |
| Evaluation | Factuality and hallucination-rate evaluation as a release gate | Detect | P2 |
| Monitoring | User feedback, complaint and correction tracking | Detect | P2 |
| People | Training on model limitations and automation bias | Prevent | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory AI features and internal uses; for each, record who consumes the output and what action follows.
- Classify each use by stakes: informational, customer-facing commitment, regulated advice, security decision, code or configuration change.
- Check whether answers are grounded in sources, whether citations are shown, and whether any verification exists.
- Review complaints, support tickets and incident records for AI-caused errors.
- Confirm whether acceptable-use policy and training address overreliance.

### Phase 2 — Implement

1. **Risk-classify uses.** Publish a matrix: low-stakes uses may be self-service; customer commitments, regulated advice and security decisions require grounding plus human review or deterministic systems.
2. **Ground and cite.** For knowledge assistants, answer only from retrieved approved sources and return citations with each claim; instruct the model to say it does not know when retrieval is empty.
3. **Use deterministic paths for facts that matter.** Prices, entitlements, policies and account data come from authoritative APIs via tool calls and are rendered from templates, not paraphrased by the model.
4. **Verify citations automatically.** Check that every cited source ID was actually retrieved and that the quoted span appears in it; block or flag answers that fail.

```python
def verify_citations(answer, retrieved: dict[str, str]) -> list[str]:
    """Return problems found; empty list means citations check out."""
    problems = []
    for cite in answer.citations:                 # each has source_id and quote
        source = retrieved.get(cite.source_id)
        if source is None:
            problems.append(f"cited source {cite.source_id} was not retrieved")
        elif cite.quote and cite.quote not in source:
            problems.append(f"quote not found in {cite.source_id}")
    if not answer.citations and answer.makes_factual_claims:
        problems.append("factual answer without citations")
    return problems
```

5. **Abstain and hand off.** When retrieval confidence is low, the question is out of scope, or verification fails, respond with a hand-off to a human or an authoritative page rather than a generated answer.
6. **Human review gates.** Require named-reviewer approval before AI-drafted content is published externally, before AI triage closes a security alert above low severity, and before AI-generated code merges (normal code review plus SAST).
7. **Disclose and design for scrutiny.** Label AI-generated content, show sources inline, and avoid UI patterns that imply certainty.
8. **Evaluate factuality.** Maintain a domain test set with known answers, including questions the assistant must refuse; track accuracy, citation precision and abstention rate per release.

```yaml
# release gate thresholds for a customer-facing assistant (illustrative)
evaluation:
  dataset: evals/customer-policy-qa-v7.jsonl
  gates:
    answer_accuracy_min: 0.95
    citation_precision_min: 0.98
    unanswerable_abstention_min: 0.90
    invented_policy_count_max: 0
```

9. **Train people.** Short, role-specific guidance: AI output is a draft; verify facts, citations and code; the human reviewer is accountable.

### Phase 3 — Roll out

- **Pilot:** apply grounding, citation verification and the evaluation gate to the highest-stakes customer-facing assistant.
- **Broad:** extend the risk matrix and review gates to internal assistants, SOC tooling and content workflows.
- **Enforce:** release pipeline blocks assistants that fail evaluation gates; publishing and merge workflows require a recorded human approver.
- **Compatibility risks:** stricter abstention lowers answer rate and may frustrate users; review gates add latency. **Rollback:** tune thresholds per use case rather than removing gates on high-stakes paths.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Use-case inventory and risk matrix | AI governance / risk | M |
| Grounding, deterministic tools and abstention | AI application team | M |
| Citation verification | AI application team | S |
| Factuality evaluation set and gate | QA / domain experts | M |
| Human review gates in workflows | Business process owners | M |
| Training and acceptable-use policy | Security awareness / legal | S |

## 7. Verification and testing

- **Evaluation gate test:** run the release pipeline with a model configuration known to fail the factuality set and confirm it is blocked.
- **Citation tests:** unit tests feed answers with missing, fabricated and mismatched citations and assert `verify_citations` reports each.
- **Abstention tests:** ask out-of-scope and unanswerable questions in staging and confirm hand-off responses.
- **Deterministic path tests:** confirm price and policy answers match the authoritative API exactly, including after source changes.
- **Workflow audit:** sample published AI-assisted content and closed AI-triaged alerts and confirm a named human approver is recorded.

## 8. Detection and monitoring

**Log sources:** assistant response logs with citations and verification results, user feedback (thumbs down, "incorrect" reports), support tickets and complaints, evaluation dashboards, workflow approval logs.

**Key signals:**
- Rising rate of citation-verification failures or uncited factual answers.
- User reports tagged as incorrect or fabricated information.
- Answers mentioning policy, price or legal terms that did not come from the deterministic tool path.
- AI-triaged alerts closed without human approval.

```kql
// placeholder table: AssistantResponses
AssistantResponses
| where TimeGenerated > ago(1d)
| summarize total = count(),
            verify_fail = countif(CitationCheck == "fail"),
            uncited_claims = countif(FactualClaim == true and CitationCount == 0),
            user_flagged = countif(Feedback == "incorrect")
  by Assistant, ModelVersion
| extend fail_rate = todouble(verify_fail + uncited_claims) / total
| where fail_rate > 0.02 or user_flagged > 10
```

**Expected false positives:** small-talk responses classed as factual, paraphrased quotes failing exact-match verification, users flagging correct but unwelcome answers.

## 9. Incident response playbook

1. **Triage:** confirm the incorrect output, where it was used (customer reply, publication, decision, code) and how many people or systems received it.
2. **Contain:** correct or withdraw the published content; disable the affected feature or route the topic to humans; pause automated actions relying on it.
3. **Scope:** search response logs for the same incorrect claim or the same failing source across sessions.
4. **Eradicate:** fix the root cause: missing or wrong source document, poisoned content, missing deterministic path, or absent review gate.
5. **Recover:** notify affected customers and honour commitments where legally required; re-enable after evaluation passes with new test cases.
6. **Lessons learned:** add the failure to the evaluation set; adjust the risk classification and review requirements for that use case.

## 10. Implementation checklist

- [ ] Inventory of AI uses with stakes classification and accountable owner
- [ ] Risk matrix defines required review per use class
- [ ] Knowledge assistants grounded in approved sources with citations
- [ ] Prices, policies and account facts served from deterministic tools
- [ ] Automated citation verification with block or flag on failure
- [ ] Abstention and human hand-off for out-of-scope questions
- [ ] Human approval gates for publication, security closure and code merge
- [ ] AI disclosure and visible sources in the UI
- [ ] Factuality evaluation set and release gate
- [ ] Feedback and complaint monitoring with alerts
- [ ] Staff training on overreliance and verification

## 11. References

- OWASP Top 10 for LLM Applications 2025 — LLM09 Misinformation
- NIST AI 600-1 Artificial Intelligence Risk Management Framework: Generative Artificial Intelligence Profile (Confabulation, Information Integrity)
- NIST AI Risk Management Framework (AI RMF 1.0)
- ISO/IEC 42001 Artificial intelligence management system
- EU AI Act — transparency and human oversight obligations
- Moffatt v. Air Canada, 2024 BCCRT 149 (British Columbia Civil Resolution Tribunal)
- Mata v. Avianca, Inc. (S.D.N.Y. 2023) sanctions order
- UK National Cyber Security Centre guidance on AI and cyber security
