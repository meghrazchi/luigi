# Model denial of service and denial of wallet

> **Category:** AI, ML & LLM systems · **Part:** Part III — Specialized domains · **Severity:** Medium · **Related:** [Unrestricted resource consumption](../19-api-security/05-unrestricted-resource-consumption.md), [Resource exhaustion](../16-denial-of-service/03-resource-exhaustion.md), [LLMjacking and stolen AI API credentials](../21-ai-ml-llm/29-llmjacking-and-stolen-ai-api-credentials.md), [Cloud resource hijacking](../14-cloud-container/15-cloud-resource-hijacking.md), [Multi-agent and agent-to-agent trust attacks](../21-ai-ml-llm/17-multi-agent-and-agent-to-agent-trust-attacks.md), [Enumeration and rate limit abuse](../16-denial-of-service/04-enumeration-rate-limit-abuse.md)
> **Standards:** CWE-400 / CWE-770 / MITRE ATLAS AML.T0029, AML.T0034 / OWASP Top 10 for LLM Applications 2025 LLM10 Unbounded Consumption

## 1. Summary

Model denial of service degrades or stops an AI service by consuming its scarce inference capacity (GPU time, context memory, provider rate limits), while denial of wallet attacks the bill instead: the service stays up but pay-per-token pricing, agent loops and autoscaling turn abusive traffic into large, unexpected costs. LLM requests vary in cost by orders of magnitude depending on input length, output length, reasoning effort and tool use, so request-count rate limits designed for web APIs do not protect them. The control that matters most is token- and cost-aware budgeting at a gateway in front of every model call, per user, per tenant and per feature, with hard spending caps and automatic cut-offs.

## 2. How the attack works

An inference request's cost is roughly proportional to input tokens plus output tokens, weighted by model size, plus any hidden reasoning tokens, retrieval and tool calls. Providers enforce their own quotas (requests and tokens per minute) per account, so one abusive user can exhaust the quota for every customer of an application. Self-hosted models have fixed GPU capacity and memory for the key-value cache, so long contexts and many concurrent long generations starve other requests.

Variants:
- **Volume flooding.** Many requests, often from automated or freshly created accounts, consume provider quota or GPU capacity. Classic application-layer flooding, but each request is far more expensive than a typical HTTP request.
- **Expensive-request crafting.** Inputs near the maximum context length, requests designed to produce maximum-length output, or prompts that drive reasoning models to spend very large numbers of hidden reasoning tokens. Academic work on "sponge examples" (Shumailov et al., 2021) showed inputs that maximise energy and latency; later research on reasoning models showed similar inflation of reasoning effort.
- **Agent and tool loops.** An agent manipulated, or simply confused, into repeating tool calls, recursive sub-agent calls or retries without end. Each step re-sends the growing context, so cost grows faster than linearly.
- **Amplification through retrieval and tools.** A single cheap request triggers large document retrieval, web fetches, or many parallel sub-tasks.
- **Free-tier and trial abuse.** Mass sign-ups to consume free model access, sometimes reselling it as a proxy.
- **Stolen credentials.** Attackers using leaked API keys to run their own workloads on the victim's account, covered in [LLMjacking](../21-ai-ml-llm/29-llmjacking-and-stolen-ai-api-credentials.md); the cost controls here limit the damage.

Why it matters: OWASP broadened its 2025 entry from "Model Denial of Service" to "Unbounded Consumption" because the financial impact is often larger than the availability impact. Teams have reported unexpected bills of tens of thousands of dollars from runaway agents, scraping of free AI features and abused keys, and provider rate-limit exhaustion causes outages for all users of an app.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker or runaway agent sends requests"] --> B["Requests reach application"]
    B --> C["Large inputs or unbounded outputs requested"]
    C --> D["Model and tools consume tokens and GPU time"]
    D --> E["Agent loop repeats calls"]
    E --> F["Quota exhausted or bill spikes"]
    AUTH["Authentication and sign-up friction"] -.blocks.-> B
    RL["Per-user token and cost rate limits at gateway"] -.blocks.-> B
    CAP["Input size cap and max output tokens"] -.blocks.-> C
    QOS["Priority queues and concurrency limits"] -.blocks.-> D
    STEP["Step, depth and time budgets per task"] -.blocks.-> E
    BUD["Hard spend caps and automatic cut-off"] -.blocks.-> F
    D --> DET1["Token usage anomaly alert"]
    F --> DET2["Budget threshold alert"]
```

## 4. Threat model

- **Preconditions:** model calls are reachable by unauthenticated or cheaply created accounts; limits count requests rather than tokens or cost; maximum input and output sizes are not set; agents have no step or time budget; there is no spending cap at the provider or application level.
- **Assets at risk / impact:** availability of AI features for all users, provider quota shared across tenants, cloud and AI spend, GPU capacity for self-hosted models, downstream services hit by amplified tool calls.
- **Affected environments:** applications on hosted model APIs (OpenAI, Anthropic, Google, Azure OpenAI, Amazon Bedrock), self-hosted inference servers (vLLM, Hugging Face TGI, NVIDIA Triton), agent platforms, free-tier AI features in consumer products, serverless functions that call models.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Gateway | Per-user, per-tenant and per-feature token and cost rate limits | Prevent | P1 |
| Request | Maximum input size and explicit maximum output tokens on every call | Prevent | P1 |
| Request | Cap reasoning effort or thinking budget where the API supports it | Prevent | P2 |
| Agent | Step, recursion depth, wall-clock and cost budgets per task | Prevent | P1 |
| Identity | Authentication for model features; sign-up friction and abuse scoring for free tiers | Prevent | P1 |
| Capacity | Concurrency limits, priority queues and timeouts for self-hosted inference | Prevent | P2 |
| Efficiency | Response caching, smaller models for simple tasks | Prevent | P3 |
| Billing | Provider and cloud budgets with alerts and automated cut-off | Respond | P1 |
| Resilience | Graceful degradation and fallback model when quotas are hit | Respond | P2 |
| Monitoring | Token and cost telemetry per user, feature and model | Detect | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- List every code path that calls a model, including background jobs and agents; record the model, whether `max_tokens` (or equivalent) is set, and maximum accepted input size.
- Record provider quotas per account and project, and whether multiple products share them.
- Determine whether usage is attributed per end user and tenant, or only per API key.
- Check agents for step limits, recursion limits, retry policies and timeouts.
- Review billing: are budgets, alerts and hard caps configured at the provider and cloud account? Who gets the alert, and how quickly?
- For self-hosted inference, note GPU count, maximum model length, batching and concurrency settings.

### Phase 2 — Implement

1. **Set bounds on every call.** Always pass an explicit output limit (`max_tokens` for Anthropic, `max_completion_tokens` for OpenAI chat completions, equivalent fields elsewhere) and reject inputs above a product-specific token count before calling the model.
2. **Budget by tokens and cost, not requests.** Implement a token bucket keyed by user and tenant that charges the estimated cost before the call and reconciles with actual usage after.

```python
def charge_and_call(user, tenant, request, model):
    est_in = count_tokens(request.messages, model)
    if est_in > MAX_INPUT_TOKENS[model]:
        raise RequestTooLarge()
    est_cost = price(model, est_in, request.max_tokens)
    for key, limit in ((f"u:{user.id}", USER_COST_PER_HOUR),
                       (f"t:{tenant.id}", TENANT_COST_PER_HOUR)):
        if not budget.try_reserve(key, est_cost, limit, window_s=3600):
            raise BudgetExceeded(key)
    resp = client.call(model, request)
    actual = price(model, resp.usage.input_tokens, resp.usage.output_tokens)
    budget.reconcile([f"u:{user.id}", f"t:{tenant.id}"], est_cost, actual)
    metrics.emit("llm_cost", actual, user=user.id, tenant=tenant.id, model=model)
    return resp
```

3. **Use gateway token policies where available.** For example, Azure API Management offers an LLM token limit policy that limits tokens per minute per key:

```xml
<inbound>
  <base />
  <llm-token-limit counter-key="@(context.Subscription.Id)"
                   tokens-per-minute="20000"
                   estimate-prompt-tokens="true" />
</inbound>
```

   Open-source and commercial AI gateways (for example LiteLLM proxy budgets or Kong AI plugins) provide similar per-key token and spend limits.
4. **Budget agents.** Enforce maximum steps, recursion depth, wall-clock time and cost per task in the agent runtime, and stop with a clear error when any is exceeded.

```python
@dataclass
class TaskBudget:
    max_steps: int = 25
    max_depth: int = 3
    max_seconds: int = 300
    max_cost_usd: float = 2.00

def check_budget(state, b: TaskBudget):
    if state.steps >= b.max_steps or state.depth > b.max_depth:
        raise BudgetExceeded("step or depth limit")
    if time.monotonic() - state.started > b.max_seconds:
        raise BudgetExceeded("time limit")
    if state.cost_usd >= b.max_cost_usd:
        raise BudgetExceeded("cost limit")
```

5. **Protect self-hosted capacity.** Set server limits, for example vLLM `--max-model-len`, `--max-num-seqs` and `--max-num-batched-tokens`, put request timeouts in the gateway, and use separate queues so paid or internal traffic is not starved by free-tier traffic.
6. **Add billing guardrails.** Configure provider spend limits where offered, and cloud budgets (AWS Budgets with budget actions, Azure Cost Management budgets with action groups, Google Cloud budgets with Pub/Sub notifications) that alert at thresholds and trigger an automated feature flag to disable or downgrade non-critical AI features.
7. **Raise the cost of abuse.** Require authentication for AI features, apply bot detection and sign-up friction for free tiers, and separate API keys per product so one product cannot exhaust another's quota.
8. **Degrade gracefully.** Cache repeated answers, route simple tasks to cheaper models, and fall back to a smaller model or a clear "busy" message when quotas are reached.

### Phase 3 — Roll out

- **Pilot:** emit token and cost metrics per user and feature; run budgets in log-only mode to learn normal distributions and set limits at a multiple of the 99th percentile.
- **Broad:** enforce output caps, input caps and agent budgets everywhere; enable billing alerts and automated cut-offs for non-critical features.
- **Enforce:** turn on per-user and per-tenant cost limits; require any new model call path to go through the gateway.
- **Compatibility risks:** caps may truncate legitimate long answers or large-document workflows; tight agent budgets stop complex tasks. **Rollback:** per-plan or per-feature limits adjustable through configuration; provide higher limits for verified enterprise tenants rather than removing them.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Inventory of model call paths and limits | AI platform team | S |
| Token and cost budgeting gateway | AI platform team | M |
| Agent step, depth and cost budgets | Application developers | S |
| Self-hosted inference limits and queues | ML infrastructure / SRE | M |
| Billing budgets and automated cut-off | FinOps with cloud platform team | S |
| Abuse controls for free tiers | Trust and safety engineering | M |
| Cost and usage detection rules | SOC / SRE | S |

## 7. Verification and testing

- **Static check:** a CI lint rule fails if any model client call lacks an explicit output token limit.
- **Unit tests:** budget functions raise `BudgetExceeded` at each limit (steps, depth, time, cost) and reject inputs over `MAX_INPUT_TOKENS`.
- **Load test:** in an authorized, in-scope test against staging, generate traffic from many test users with maximal inputs and outputs; confirm per-user limits trigger, other users' latency stays within SLO, and provider quota is not exhausted.
- **Agent loop test:** run an agent against a stub tool that always asks to be called again; confirm the run stops at the step budget.
- **Billing drill:** lower a staging budget threshold and confirm the alert fires and the automated cut-off disables the target feature.
- **Self-hosted check:** confirm inference server flags are set as intended from the running process configuration.

## 8. Detection and monitoring

**Log sources:** AI gateway usage logs (user, tenant, feature, model, input, output and reasoning tokens, cost, latency), provider usage dashboards and APIs, cloud billing exports, inference server metrics (queue depth, GPU utilisation), agent runtime logs.

**Key signals:**
- A user or tenant whose hourly cost far exceeds its baseline.
- Requests consistently at maximum input or output length.
- Agent tasks hitting step or cost budgets repeatedly.
- Provider rate-limit errors (HTTP 429) rising for all users.
- Sudden spend on a model or region the application does not normally use (possible stolen key).

```kql
// placeholder table: LLMUsage
let baseline = LLMUsage
    | where TimeGenerated between (ago(8d) .. ago(1d))
    | summarize p95 = percentile(CostUsd, 95) by UserId, bin(TimeGenerated, 1h)
    | summarize BaselineHourly = max(p95) by UserId;
LLMUsage
| where TimeGenerated > ago(1h)
| summarize HourCost = sum(CostUsd), Requests = count(),
            MaxOut = max(OutputTokens) by UserId
| join kind=leftouter baseline on UserId
| where HourCost > 10 * coalesce(BaselineHourly, 0.5)
```

**Expected false positives:** legitimate batch jobs, onboarding of a large tenant, product launches and marketing campaigns, and long-document features used as intended.

## 9. Incident response playbook

1. **Triage:** determine whether the issue is availability (quota, GPU saturation) or cost; identify the users, tenants, keys, features and agents responsible.
2. **Contain:** throttle or suspend the offending accounts or keys; lower limits on the affected feature; stop runaway agent tasks; if a key may be stolen, revoke it immediately.
3. **Scope:** quantify spend and affected time window from billing exports; check whether other products sharing the quota were impacted.
4. **Eradicate:** close the gap that allowed it (missing cap, missing agent budget, unauthenticated endpoint, weak sign-up controls) and add a regression test.
5. **Recover:** restore normal limits gradually; contact the provider about quota restoration and, where relevant, billing review; communicate impact to affected customers.
6. **Lessons learned:** revisit limit values against observed usage; confirm alerts fired early enough and that the automated cut-off worked.

## 10. Implementation checklist

- [ ] Inventory of every model call path with input and output limits
- [ ] Explicit output token limit on every model call
- [ ] Input size checked in tokens before calling the model
- [ ] Per-user, per-tenant and per-feature token and cost budgets at a gateway
- [ ] Agent step, depth, time and cost budgets enforced
- [ ] Reasoning effort or thinking budget capped where supported
- [ ] Self-hosted inference limits, timeouts and priority queues configured
- [ ] Separate provider keys and quotas per product
- [ ] Authentication and abuse controls on free AI features
- [ ] Provider and cloud budgets with alerts and automated cut-off
- [ ] Graceful degradation and fallback when quotas are hit
- [ ] Token and cost telemetry with anomaly alerts
- [ ] IR playbook covers key revocation and provider billing review

## 11. References

- OWASP Top 10 for LLM Applications 2025 — LLM10 Unbounded Consumption
- OWASP API Security Top 10 2023 — API4 Unrestricted Resource Consumption
- MITRE ATLAS — AML.T0029 Denial of ML Service, AML.T0034 Cost Harvesting
- MITRE CWE-400 Uncontrolled Resource Consumption and CWE-770 Allocation of Resources Without Limits or Throttling
- Shumailov et al., "Sponge Examples: Energy-Latency Attacks on Neural Networks" (2021)
- Azure API Management documentation — LLM and Azure OpenAI token limit policies
- vLLM engine arguments documentation
- AWS Budgets, Azure Cost Management and Google Cloud Billing budgets documentation
- FinOps Foundation guidance on AI cost management
