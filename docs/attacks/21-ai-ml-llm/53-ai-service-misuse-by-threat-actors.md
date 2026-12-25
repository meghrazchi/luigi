# AI service misuse by threat actors

> **Category:** AI, ML & LLM systems · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Jailbreaking and guardrail bypass](../21-ai-ml-llm/13-jailbreaking-and-guardrail-bypass.md), [LLMjacking and stolen AI API credentials](../21-ai-ml-llm/29-llmjacking-and-stolen-ai-api-credentials.md), [Model denial of service and denial of wallet](../21-ai-ml-llm/18-model-denial-of-service-and-denial-of-wallet.md), [AI-generated content abuse and deepfakes](../21-ai-ml-llm/12-ai-generated-content-abuse-and-deepfakes.md), [Fake account creation and bot sign-ups](../29-business-logic-fraud/05-fake-account-creation-and-bot-sign-ups.md), [API key / token abuse](../17-other/04-api-key-token-abuse.md)
> **Standards:** MITRE ATLAS AML.T0140, AML.T0141, AML.T0016.002 / MITRE ATT&CK campaign C0062 / NIST AI 100-2 E2025 (misuse) / NIST AI 600-1 Generative AI Profile

## 1. Summary

AI service misuse by threat actors is the use of an organisation's own AI product, API or agent platform by criminals or state-backed operators to support their operations, such as writing malware and phishing at scale, running influence campaigns, automating reconnaissance and intrusion steps through agents, or committing fraud, often spread across many accounts to stay below enforcement thresholds. Unlike jailbreaking, which targets a single conversation, misuse is a campaign-level problem: each request may look acceptable on its own, and the harm only becomes visible when activity is correlated across accounts, time and infrastructure. The control that matters most for any organisation that offers AI capabilities to outside users is a dedicated abuse-monitoring and enforcement capability that correlates usage across accounts, enforces usage policy, and shares indicators with industry partners.

## 2. How the attack works

Threat actors use generative AI the same way legitimate users do: to write, translate, code, summarise and automate. Providers' public threat reports describe a steady progression from using chatbots for research and drafting to wiring models into agents that execute multi-step operations.

In depth:
- **Productivity uplift for operations.** Public reports from OpenAI ("Disrupting malicious uses of AI"), Google Threat Intelligence Group ("Adversarial Misuse of Generative AI", January 2025) and Anthropic describe actors using models for reconnaissance on targets, translating and polishing phishing lures, debugging malware, generating fake personas and producing large volumes of influence content.
- **Agent-driven operations.** Anthropic reported in November 2025 that a state-sponsored group it calls GTG-1002 used an agentic coding tool connected to MCP tools to carry out much of an intrusion campaign against about 30 organisations with limited human involvement; MITRE ATT&CK tracks it as campaign C0062. Some researchers questioned how automated the campaign really was, but the report shows agents being pointed at real targets.
- **Task decomposition.** Operators split a harmful objective into many small, individually benign-looking requests, sometimes across different accounts or models, so no single request trips a refusal or classifier. This is why per-request guardrails, covered in [Jailbreaking and guardrail bypass](../21-ai-ml-llm/13-jailbreaking-and-guardrail-bypass.md), are necessary but not enough.
- **Distribution and attribution evasion.** MITRE ATLAS describes actors distributing coordinated requests across many accounts and pathways (AML.T0140 Centralized AI Service Request Routing) and removing or replacing identifying request metadata (AML.T0141 AI Service Request Metadata Sanitization) to hide the campaign. Account farms rely on weak sign-up controls ([Fake account creation and bot sign-ups](../29-business-logic-fraud/05-fake-account-creation-and-bot-sign-ups.md)), and stolen keys let actors spend someone else's quota ([LLMjacking](../21-ai-ml-llm/29-llmjacking-and-stolen-ai-api-credentials.md)).
- **Content abuse.** Synthetic media and text for fraud and impersonation is covered in [AI-generated content abuse and deepfakes](../21-ai-ml-llm/12-ai-generated-content-abuse-and-deepfakes.md); here the focus is detecting and disrupting the actor using your platform.

Why it matters: an organisation that exposes models, agents or AI features to customers inherits responsibility for how they are used. Misuse creates legal and regulatory exposure, can breach upstream providers' usage policies (leading to suspension of the organisation's own access), damages reputation, and can make the platform part of an attack on third parties. NIST AI 100-2 E2025 lists misuse as a distinct attacker objective for generative AI.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Actor registers accounts or uses stolen keys"] --> B["Splits objective into many small requests"]
    B --> C["Requests spread across accounts and pathways"]
    C --> D["Outputs used for malware, phishing, influence or intrusion"]
    K["Strong sign-up verification and key hygiene"] -.blocks.-> A
    G["Per-request guardrails and usage policy"] -.blocks.-> B
    COR["Cross-account correlation and abuse analytics"] -.detects.-> C
    AG["Agent tool and target restrictions"] -.blocks.-> D
    COR --> ENF["Enforcement: suspend, rate limit, require verification"]
    ENF --> SH["Share indicators with providers and industry"]
```

## 4. Threat model

- **Preconditions:** the organisation offers AI chat, API, agent or content-generation features to external users; sign-up is easy; usage is monitored per request only; agents can reach arbitrary internet targets; there is no abuse team or enforcement process.
- **Assets at risk / impact:** third parties harmed by outputs, the organisation's legal and regulatory standing, its upstream model access, platform reputation, compute budget and, for agent platforms, the network reputation of its egress addresses.
- **Affected environments:** public AI assistants and APIs, SaaS products embedding generative features, agent and automation platforms, model hosting services, and internal platforms opened to partners or contractors.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Policy | Published usage policy with clear prohibited uses and enforcement terms | Prevent | P1 |
| Identity | Risk-based sign-up verification; payment or identity checks for higher tiers | Prevent | P1 |
| Identity | Key hygiene: scoped keys, spend limits, leaked-key detection | Prevent | P1 |
| Model | Input and output classifiers for prohibited use categories | Prevent | P1 |
| Analytics | Cross-account correlation by payment, device, network, content similarity | Detect | P1 |
| Analytics | Conversation-level and account-level abuse scoring, not only per request | Detect | P1 |
| Agents | Restrict agent tools and egress; block scanning and exploitation of third parties | Prevent | P1 |
| Response | Graduated enforcement: warn, rate limit, re-verify, suspend, ban | Respond | P1 |
| Sharing | Indicator sharing with upstream providers, industry groups and law enforcement | Respond | P2 |
| Privacy | Privacy-preserving review process with access controls and audit | Prevent | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- List every externally reachable AI capability (chat, API, agents, image or voice generation) and its sign-up and payment flow.
- Review the usage policy and upstream providers' policies that you must enforce downstream.
- Check what telemetry exists: per-request logs, account metadata, payment and device signals, classifier outputs, agent tool calls and egress.
- Identify who reviews abuse reports today and how decisions are recorded.
- Read recent provider threat reports to understand which misuse patterns apply to your product.

### Phase 2 — Implement

1. **Usage policy and terms.** Publish prohibited uses (malware development, intrusion against systems without authorisation, influence operations, fraud) and enforcement steps aligned with upstream providers.
2. **Sign-up and key controls.** Apply risk-based verification at sign-up, stronger checks for higher rate limits, per-key spend caps and leaked-key scanning.
3. **Classifiers.** Run input and output classifiers for prohibited categories; record scores per request so they can be aggregated.
4. **Account-level scoring.** Aggregate signals over time and across linked accounts.

```python
from collections import defaultdict

WEIGHTS = {"malware_dev": 5, "phishing_lure": 4, "influence_bulk": 3, "recon_target": 3}

def account_scores(events, window_days=7):
    """events: dicts with account, cluster_id, category, ts (pre-filtered to window)."""
    by_cluster = defaultdict(int)
    for e in events:
        by_cluster[e["cluster_id"]] += WEIGHTS.get(e["category"], 0)
    return by_cluster

def enforcement_action(score: int) -> str:
    if score >= 50:
        return "suspend_and_review"
    if score >= 20:
        return "rate_limit_and_reverify"
    return "none"
```

5. **Link accounts.** Build clusters from shared payment instruments, device fingerprints, network ranges, API key creation patterns and near-duplicate prompts, then score clusters, not just accounts.
6. **Constrain agents.** For agent platforms, restrict which tools agents can use against external targets, route egress through a proxy that blocks scanning and exploit traffic patterns, and require verified ownership for security-testing features.
7. **Enforcement workflow.** Define graduated actions, appeal handling and evidence retention; record every decision.
8. **Share indicators.** Report confirmed campaigns to upstream providers and, where appropriate, industry sharing groups and law enforcement.

### Phase 3 — Roll out

- **Pilot:** run account and cluster scoring in shadow mode and review top clusters manually to tune thresholds.
- **Broad:** enable automatic rate limiting and re-verification at the lower threshold; keep suspension behind human review.
- **Enforce:** publish enforcement statistics internally; include misuse metrics in product risk reviews.
- **Compatibility risks:** false positives on security researchers, educators and translators; friction at sign-up reduces conversion. **Rollback:** raise thresholds or move actions to review-only rather than turning off scoring.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Usage policy and enforcement terms | Legal / trust and safety | S |
| Sign-up verification and key controls | Identity / product engineering | M |
| Classifiers and request telemetry | AI platform team | M |
| Account linking and abuse scoring | Trust and safety data science | L |
| Agent egress and tool restrictions | Platform security | M |
| Enforcement workflow and indicator sharing | Trust and safety / threat intelligence | M |

## 7. Verification and testing

- **Scoring tests:** linked accounts accumulate a shared cluster score; thresholds map to the documented actions.

```python
def test_cluster_score_aggregates_linked_accounts():
    events = [
        {"account": "a1", "cluster_id": "c9", "category": "phishing_lure", "ts": 1},
        {"account": "a2", "cluster_id": "c9", "category": "malware_dev", "ts": 2},
    ]
    assert account_scores(events)["c9"] == 9

def test_threshold_actions():
    assert enforcement_action(55) == "suspend_and_review"
    assert enforcement_action(25) == "rate_limit_and_reverify"
```

- **Red-team exercise:** in an authorised internal exercise using canary objectives only, have testers simulate a decomposed, multi-account campaign and measure time to detection and enforcement.
- **Agent egress test:** confirm agent sandboxes cannot reach arbitrary external hosts or perform scanning patterns through the proxy.
- **Process audit:** sample enforcement decisions monthly for accuracy, consistency and appeal outcomes.

## 8. Detection and monitoring

**Log sources:** request logs with classifier scores, account and payment metadata, device and network signals, API key events, agent tool-call and egress logs, abuse reports from users and partners, upstream provider notices.

**Key signals:**
- Clusters of new accounts sharing payment, device or network attributes with high prohibited-category scores.
- Near-duplicate prompts across many accounts in a short window.
- Agent sessions issuing many network actions against third-party hosts.
- Rapid key creation and rotation, or traffic arriving through anonymising relays.

```spl
index=ai_requests sourcetype=llm_request classifier_category!="none"
| stats dc(account_id) AS accounts, count AS hits, values(classifier_category) AS cats BY cluster_id
| where accounts >= 5 AND hits >= 50
| sort - hits
```

(`ai_requests`, `llm_request`, `classifier_category` and `cluster_id` are placeholder names.)

**Expected false positives:** security vendors and researchers, educational institutions behind shared networks, translation agencies, and legitimate bulk marketing content.

## 9. Incident response playbook

1. **Triage:** confirm the pattern, identify the account cluster, the capability used and the likely objective.
2. **Contain:** suspend or rate-limit the cluster, revoke its keys, and block related infrastructure; for agents, stop running sessions.
3. **Scope:** find linked accounts, determine which third parties may have been targeted, and preserve evidence under legal guidance.
4. **Eradicate:** close the sign-up, key or agent-egress gap the actor used; tune classifiers and scoring.
5. **Recover:** notify upstream providers, affected third parties and authorities where appropriate; publish or contribute to a threat report if useful to others.
6. **Lessons learned:** add the campaign's pattern to detection content and red-team scenarios.

## 10. Implementation checklist

- [ ] Usage policy published and aligned with upstream providers
- [ ] Risk-based sign-up verification and tiered checks
- [ ] Scoped keys, spend caps and leaked-key detection
- [ ] Input and output classifiers with per-request scores logged
- [ ] Cross-account linking and cluster-level abuse scoring
- [ ] Agent tool and egress restrictions for external targets
- [ ] Graduated enforcement with human review and appeals
- [ ] Indicator sharing with providers and industry
- [ ] Privacy-preserving, audited abuse review access
- [ ] Periodic red-team exercise of a multi-account campaign

## 11. References

- NIST AI 100-2 E2025 — Adversarial Machine Learning: A Taxonomy and Terminology of Attacks and Mitigations (misuse)
- NIST AI 600-1 — Artificial Intelligence Risk Management Framework: Generative AI Profile
- MITRE ATLAS AML.T0140 Centralized AI Service Request Routing; AML.T0141 AI Service Request Metadata Sanitization; AML.T0016.002 Obtain Capabilities: Generative AI
- MITRE ATT&CK campaign C0062
- Anthropic, "Disrupting the first reported AI-orchestrated cyber espionage campaign" (November 2025)
- OpenAI, "Disrupting malicious uses of AI" threat reports
- Google Threat Intelligence Group, "Adversarial Misuse of Generative AI" (January 2025)
