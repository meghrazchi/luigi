# Model routing, substitution and downgrade attacks

> **Category:** AI, ML & LLM systems · **Part:** Part III — Specialized domains · **Severity:** Medium · **Related:** [Jailbreaking and guardrail bypass](../21-ai-ml-llm/13-jailbreaking-and-guardrail-bypass.md), [Model denial of service and denial of wallet](../21-ai-ml-llm/18-model-denial-of-service-and-denial-of-wallet.md), [LLMjacking and stolen AI API credentials](../21-ai-ml-llm/29-llmjacking-and-stolen-ai-api-credentials.md), [Quantization, model conversion and scanner-evasion attacks](../21-ai-ml-llm/48-quantization-model-conversion-and-scanner-evasion-attacks.md), [TLS downgrade](../15-cryptography-data/05-tls-downgrade.md), [Unsafe consumption of third-party APIs](../19-api-security/08-unsafe-consumption-of-third-party-apis.md)
> **Standards:** CWE-757 / CWE-345 / OWASP Machine Learning Security Top 10 ML09 Output Integrity Attack / OWASP Top 10 for LLM Applications 2025 LLM03 Supply Chain

## 1. Summary

Model routing, substitution and downgrade attacks manipulate which model actually answers a request, so that traffic meant for a strong, well-guarded model is served by a weaker, cheaper, older or unvetted one, or so that costly routes are forced on purpose. Modern AI stacks put routers, gateways, fallbacks and third-party API resellers between the application and the model, and each of them makes a selection decision that users or intermediaries can influence. The control that matters most is to make model selection a server-side, policy-governed decision that cannot be steered by request content, to apply the same safety controls on every route, and to verify and log which model produced each answer.

## 2. How the attack works

To control cost and latency, applications increasingly route each request to one of several models: a small model for simple questions and a large reasoning model for hard ones, a fallback model when the primary is rate-limited, or a regional or self-hosted model for certain data. Some of these decisions are made by a learned router that reads the prompt itself. Others are made by intermediaries such as gateways, aggregators and resellers.

In depth:
- **Prompt-steered routing.** When a classifier or small LLM decides the route by reading the user's text, the user's text can influence the decision. Shafran et al. ("Rerouting LLM Routers", 2025) showed that query-independent token sequences can push learned routers to send queries to the expensive model, inflating cost; they observed downgrades less often. Adversa's "PROMISQROUTE" write-up (August 2025, a vendor blog rather than peer-reviewed work) claimed that request phrasing could push a production assistant's router toward a weaker model with weaker safety behaviour.
- **Fallback downgrade.** Gateways often fall back to a secondary model on errors, timeouts or rate limits. An attacker who can trigger those conditions (load, oversized requests, provider throttling) can force traffic onto a fallback that lacks the primary model's guardrails, tools policy or data residency guarantees. This mirrors protocol downgrade in [TLS downgrade](../15-cryptography-data/05-tls-downgrade.md).
- **Client-selected models.** APIs that accept a `model` parameter from the client let a user pick a deprecated or unguarded model the operator still exposes, or a model not approved for the tenant's data classification.
- **Substitution by intermediaries.** Third-party API resellers, unofficial proxies and some aggregators can silently serve a cheaper, quantised or different model than the one named and billed. Stolen-key resale markets ([LLMjacking](../21-ai-ml-llm/29-llmjacking-and-stolen-ai-api-credentials.md)) sometimes front such proxies. Output may also be altered in transit by a compromised intermediary, which OWASP's ML Security Top 10 classifies as an output integrity attack.
- **Registry and alias drift.** Model aliases such as "latest" or an internal name can be repointed in a gateway or model registry, by mistake or by an insider, to an unvetted model, including one carrying problems described in [Quantization, model conversion and scanner-evasion attacks](../21-ai-ml-llm/48-quantization-model-conversion-and-scanner-evasion-attacks.md).

Why it matters: safety evaluations, red-team results and compliance approvals usually apply to a specific model. If the model that actually answers is a different one, those assurances no longer hold. Forced upgrades also waste money, linking this risk to [denial of wallet](../21-ai-ml-llm/18-model-denial-of-service-and-denial-of-wallet.md), and forced downgrades can reopen [jailbreaks](../21-ai-ml-llm/13-jailbreaking-and-guardrail-bypass.md) the primary model resists.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker shapes request or load"] --> B["Router or gateway selects a model"]
    B --> C["Weaker, unvetted or costly model serves the request"]
    C --> D["Guardrail bypass, data residency breach or cost spike"]
    I["Intermediary substitutes model or alters output"] --> C
    P["Server-side route policy by tenant and data class"] -.blocks.-> B
    G["Same guardrails on every route"] -.blocks.-> D
    F["Fallback allowlist, fail closed for sensitive data"] -.blocks.-> B
    V["Direct contracts with providers, no resellers"] -.blocks.-> I
    C --> L["Log requested route, served model and reason"]
    L --> AL["Alert on route mix shifts and unapproved models"]
```

## 4. Threat model

- **Preconditions:** the application routes requests across several models using prompt-reading classifiers, client-supplied model names or automatic fallbacks; safety controls differ by model; the organisation buys access through intermediaries or exposes deprecated models; routing decisions and served model identity are not logged.
- **Assets at risk / impact:** safety and content-policy guarantees, tool-use policies tied to a model, data residency and contractual commitments, answer quality for regulated decisions, and AI spend.
- **Affected environments:** LLM gateways and routers, multi-model assistants, products with "auto" model selection, applications consuming models through aggregators or resellers, internal model registries with aliases.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Policy | Route allowlist per tenant, data class and feature, enforced server-side | Prevent | P1 |
| Policy | Ignore or validate client-supplied model names against the allowlist | Prevent | P1 |
| Guardrails | Identical input and output guardrails and tool policy on every route | Prevent | P1 |
| Fallback | Fallback only to approved models; fail closed for sensitive data classes | Prevent | P1 |
| Router | Route classifier input limited to trusted features; adversarially evaluated | Prevent | P2 |
| Router | Cap share of traffic and spend per route per user | Prevent | P2 |
| Supply | Contract directly with model providers; no unofficial resellers | Prevent | P2 |
| Registry | Pin model versions; change control on aliases | Prevent | P2 |
| Logging | Record requested route, served model ID, version and reason per call | Detect | P1 |
| Monitoring | Alerts on route mix shifts, fallback spikes and unapproved model IDs | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Map every place a model is selected: routers, gateway rules, SDK defaults, fallbacks, client parameters and registry aliases.
- For each model reachable in production, record its approval status, safety evaluation, data residency and the guardrails applied to it.
- Check whether any guardrail or tool policy is attached to a specific model rather than to the gateway.
- Identify intermediaries (aggregators, resellers, proxies) between your code and the provider.
- Review logs: can you tell which model actually answered a given request?

### Phase 2 — Implement

1. **Central route policy.** Decide the eligible model set from authenticated tenant, feature and data class before any prompt-based routing; the router may only choose within that set.

```python
ROUTES = {
    ("restricted", "chat"): ["model-large-v3"],                 # no downgrade allowed
    ("internal", "chat"): ["model-large-v3", "model-small-v2"],
}
FALLBACK = {"model-large-v3": None, "model-small-v2": "model-large-v3"}

def eligible_models(data_class: str, feature: str) -> list[str]:
    return ROUTES.get((data_class, feature), [])

def choose(data_class, feature, router_pick: str) -> str:
    allowed = eligible_models(data_class, feature)
    if router_pick in allowed:
        return router_pick
    if not allowed:
        raise PermissionError("no approved model for this request")
    return allowed[0]                      # safest default, never the router's unlisted pick
```

2. **Reject client model choice.** Treat a client `model` field as a preference validated against the allowlist; return an error for anything else and remove deprecated models from public routes.
3. **Uniform guardrails.** Run input and output guardrails, tool authorization and logging at the gateway so they apply whatever model answers.
4. **Safe fallback.** Allow fallback only to approved models of equal or stronger safety level; for restricted data, return a clear error instead of falling back.
5. **Harden routers.** Base routing on trusted features (feature, length bucket, tenant tier) where possible; if a learned router reads prompt text, evaluate it against adversarial inputs in a test harness and cap the share of expensive routes per user.
6. **Verify the served model.** Record the model ID and version returned by the provider; buy access directly from providers or approved cloud marketplaces; prohibit unofficial resellers in procurement policy.
7. **Change control for aliases.** Pin versions in configuration; require review for registry alias changes and alert on them.

### Phase 3 — Roll out

- **Pilot:** run the route policy in log-only mode to see where current traffic would be denied or rerouted.
- **Broad:** enforce allowlists and uniform guardrails at the gateway; remove client model choice from public APIs.
- **Enforce:** fail closed for restricted data; procurement blocks unapproved intermediaries; alias changes need approval.
- **Compatibility risks:** less aggressive downgrade routing raises cost; fail-closed fallback reduces availability during provider incidents. **Rollback:** widen the allowlist for a specific feature temporarily rather than disabling the policy.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Model selection map and approval matrix | AI platform team | S |
| Route policy and fallback rules in gateway | Backend developers | M |
| Uniform guardrails at gateway | AI platform team / AppSec | M |
| Router adversarial evaluation | ML engineering | M |
| Intermediary and procurement policy | Vendor risk / procurement | S |
| Route monitoring and alerts | SOC / detection engineering | S |

## 7. Verification and testing

- **Policy tests:** restricted data never routes outside its allowlist; unlisted router picks fall back to the safest approved model; client-supplied unknown models are rejected.

```python
import pytest

def test_router_pick_outside_allowlist_is_ignored():
    assert choose("restricted", "chat", "model-small-v2") == "model-large-v3"

def test_no_route_raises():
    with pytest.raises(PermissionError):
        choose("restricted", "unknown-feature", "model-large-v3")
```

- **Fallback drill:** in staging, simulate primary-model errors and confirm restricted traffic fails closed and other traffic falls back only to approved models.
- **Guardrail parity:** run the same benign canary policy tests against every approved route and confirm identical guardrail decisions.
- **Router evaluation:** measure route distribution on a held-out set of ordinary prompts and on an internal set of route-steering test cases kept by the red team; track the downgrade and forced-upgrade rate as a metric.
- **Served-model check:** compare logged model IDs against the approval matrix daily.

## 8. Detection and monitoring

**Log sources:** gateway request logs with requested and served model, route reason and fallback flag; provider usage reports; registry change logs; billing per model.

**Key signals:**
- Shift in a user's or tenant's route mix toward a weaker or more expensive model.
- Fallback rate spikes, especially for sensitive data classes.
- Served model IDs not in the approval matrix, or differing from the requested ID.
- Registry alias changes outside change windows.

```spl
index=ai_gateway sourcetype=llm_route
| eval downgraded=if(served_tier < requested_tier, 1, 0)
| stats count AS calls, sum(downgraded) AS downgrades, sum(fallback) AS fallbacks BY user, tenant
| where downgrades > 20 OR fallbacks > 50
| sort - downgrades
```

(`ai_gateway`, `llm_route`, `served_tier` and `requested_tier` are placeholder names.)

**Expected false positives:** provider incidents causing legitimate fallback, planned model migrations, and load tests.

## 9. Incident response playbook

1. **Triage:** identify requests served by an unexpected model, the route reason, and the time window.
2. **Contain:** pin affected features to the approved primary model; disable the faulty router rule, fallback or alias; block the intermediary if substitution is suspected.
3. **Scope:** list responses produced by the wrong model, especially for restricted data and safety-relevant features; estimate cost impact.
4. **Eradicate:** fix the policy gap, retrain or constrain the router, and correct registry aliases with change control.
5. **Recover:** re-run safety checks on affected outputs where they drove decisions; notify customers if contractual model or residency commitments were breached.
6. **Lessons learned:** add the scenario to router evaluation and gateway policy tests.

## 10. Implementation checklist

- [ ] All model selection points mapped
- [ ] Approval matrix of models by tenant, feature and data class
- [ ] Server-side route allowlist enforced before prompt-based routing
- [ ] Client-supplied model names validated or ignored
- [ ] Same guardrails and tool policy on every route
- [ ] Fallback restricted to approved models; fail closed for restricted data
- [ ] Learned router evaluated against steering inputs; per-user route caps
- [ ] Direct provider contracts; unofficial resellers prohibited
- [ ] Model versions pinned; alias changes reviewed
- [ ] Requested and served model logged per request
- [ ] Alerts on route mix shifts, fallback spikes and unapproved models

## 11. References

- OWASP Machine Learning Security Top 10 — ML09 Output Integrity Attack
- OWASP Top 10 for LLM Applications 2025 — LLM03 Supply Chain
- MITRE CWE-757 Selection of Less-Secure Algorithm During Negotiation; CWE-345 Insufficient Verification of Data Authenticity
- Shafran et al., "Rerouting LLM Routers" (2025)
- Adversa AI, "PROMISQROUTE" (August 2025)
- NIST AI 600-1 — Artificial Intelligence Risk Management Framework: Generative AI Profile
