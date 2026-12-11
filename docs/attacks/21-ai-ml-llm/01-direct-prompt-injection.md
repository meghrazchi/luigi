# Direct prompt injection

> **Category:** AI, ML & LLM systems · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Indirect prompt injection](../21-ai-ml-llm/02-indirect-prompt-injection.md), [Insecure LLM output handling](../21-ai-ml-llm/07-insecure-llm-output-handling.md), [Excessive agency in AI agents](../21-ai-ml-llm/08-excessive-agency-in-ai-agents.md), [Sensitive information disclosure via LLMs](../21-ai-ml-llm/09-sensitive-information-disclosure-via-llms.md), [Broken access control](../08-web-application/14-broken-access-control.md)
> **Standards:** CWE-1427 / MITRE ATLAS AML.T0051.000, AML.T0054 / OWASP Top 10 for LLM Applications 2025 LLM01 Prompt Injection, LLM07 System Prompt Leakage

## 1. Summary

Direct prompt injection is when a user of an LLM-backed application types input designed to override the developer's instructions, so the model ignores its system prompt, reveals hidden instructions, or performs actions it was told not to. Because LLMs process instructions and data in the same token stream, there is no reliable in-model boundary between "trusted" and "untrusted" text. The control that matters most is architectural: never rely on the prompt as a security boundary, and enforce authorization, data access and tool permissions outside the model so a fully "jailbroken" model still cannot do anything the user is not already allowed to do.

## 2. How the attack works

An LLM application typically concatenates a developer-written system prompt with the user's message and sends both to the model. The model has no hard separation between those parts; it predicts the next tokens from the whole context. A user who phrases input as new instructions, a role-play scenario, a claimed change of rules, or an encoded or translated request can shift the model's behaviour away from what the developer intended.

In depth:
- **Instruction override.** The user asserts that previous instructions no longer apply, or that they hold a privileged role. The model, trained to be helpful and follow instructions, may comply.
- **Jailbreaking.** A related form targets the model's safety training rather than the app's instructions, using persuasion, fictional framing, or many-shot examples to elicit content the model would normally refuse.
- **System prompt leakage.** The user asks the model to repeat, summarise or translate its instructions. Any secrets, business rules or internal URLs placed in the system prompt are then exposed.
- **Obfuscation.** Requests may be encoded, split across turns, written in another language, or hidden in unusual Unicode so keyword filters miss them.
- **Action abuse.** When the model can call tools (search, email, database, code execution), overriding instructions can turn into unauthorised actions; impact scales with the tools exposed.

Why it matters: prompt injection is listed first in the OWASP Top 10 for LLM Applications because there is no complete fix at the model layer. Public incidents include customer-service chatbots persuaded to make commitments the business never authorised and assistants revealing their confidential system prompts. Defence is therefore about limiting what a manipulated model can reach and detecting manipulation, not about perfect input filtering.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["User submits manipulative prompt"] --> B["App merges system prompt and user input"]
    B --> C["Model follows injected instructions"]
    C --> D["Model leaks prompt or produces disallowed output"]
    C --> E["Model requests tool call"]
    E --> F["Unauthorized action or data access"]
    I["Input classifier and length limits"] -.blocks.-> A
    S["Structured prompts with delimited user content"] -.blocks.-> B
    N["No secrets in system prompt"] -.blocks.-> D
    O["Output moderation and policy check"] -.blocks.-> D
    T["Tool allowlist and per-user authz outside model"] -.blocks.-> F
    H["Human approval for high-impact actions"] -.blocks.-> F
    A --> D1["Injection classifier alert"]
    D --> D2["Canary token in output alert"]
```

## 4. Threat model

- **Preconditions:** an application exposes an LLM to user-controlled input; the system prompt is treated as a policy boundary; the model has access to data or tools beyond what the user is independently authorised for, or the system prompt contains sensitive information.
- **Assets at risk / impact:** confidentiality of system prompts and any embedded secrets; data reachable through retrieval or tools; integrity of actions taken by the assistant; brand and legal exposure from harmful or contractually binding output; cost through abuse of paid model capacity.
- **Affected environments:** chatbots, copilots and assistants built on hosted APIs (OpenAI, Anthropic, Google, Azure OpenAI, Amazon Bedrock) or self-hosted models; agent frameworks (LangChain, LlamaIndex, Semantic Kernel); any feature that sends free text to a model.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Architecture | Enforce authz, data scoping and tool permissions outside the model | Prevent | P1 |
| Architecture | Keep secrets, credentials and internal-only rules out of prompts | Prevent | P1 |
| Prompt | Structured messages with roles, delimit user content, restate rules after input | Prevent | P2 |
| Input | Prompt-injection / jailbreak classifier (e.g. Azure AI Content Safety Prompt Shields, Llama Prompt Guard) | Prevent/Detect | P2 |
| Input | Length, rate and token limits per user | Prevent | P2 |
| Output | Moderation and policy validation before display or action | Prevent | P1 |
| Output | Canary strings in system prompt to detect leakage | Detect | P3 |
| Tools | Least-privilege tool allowlist, human approval for high-impact actions | Prevent | P1 |
| Monitoring | Log prompts, outputs, tool calls with user identity | Detect | P1 |
| Testing | Adversarial red-team suite in CI | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory every feature that sends user text to an LLM: product name, model provider, system prompt location, retrieval sources, tools/functions exposed.
- Review each system prompt for secrets, API keys, internal hostnames, pricing rules or other content that would be harmful if disclosed.
- For each tool, record what it can do and whether it runs with the end user's identity or a shared service identity.
- Identify outputs that have consequences: emails sent, records changed, commitments to customers, code executed.
- Check whether prompts, outputs and tool calls are logged with user ID and retained.

### Phase 2 — Implement

1. **Move policy out of the prompt.** Tool handlers check the calling user's permissions using the application's normal authorization layer; the model only proposes actions.

```python
def handle_tool_call(user, call):
    tool = TOOL_REGISTRY.get(call.name)
    if tool is None or call.name not in user.allowed_tools:
        raise PermissionError(f"tool {call.name} not permitted")
    args = tool.schema.validate(call.arguments)   # strict JSON schema
    if not authz.can(user, tool.action, args.resource_id):
        raise PermissionError("user lacks access to resource")
    if tool.high_impact:
        return queue_for_human_approval(user, call.name, args)
    return tool.run(acting_user=user, **args.dict())
```

2. **Remove secrets from prompts.** Put credentials in the tool backend (secret manager), not in model context. Assume the system prompt will be disclosed.
3. **Use structured roles and delimiters.** Keep user content in the `user` role, never concatenated into the `system` role; wrap it in clear delimiters and state that content inside them is data.

```python
messages = [
    {"role": "system", "content": SYSTEM_RULES},
    {"role": "user", "content": f"<user_input>\n{sanitize(user_text)}\n</user_input>"},
]
# sanitize(): strip control chars, cap length, normalise Unicode (NFKC)
```

4. **Add an input classifier.** Screen inputs with a prompt-attack detector (for example Azure AI Content Safety Prompt Shields, Meta Llama Prompt Guard, or a provider guardrail such as Amazon Bedrock Guardrails prompt-attack filter). Block or flag high scores.
5. **Moderate and validate outputs.** Run outputs through a moderation API and app-specific checks (no internal URLs, no system prompt fragments, response matches the expected schema) before showing or acting.
6. **Add canary tokens.** Embed a random marker string in the system prompt; alert if it ever appears in output.

```python
CANARY = os.environ["PROMPT_CANARY"]  # random, rotated per deploy
SYSTEM_RULES = f"{BASE_RULES}\n[ref:{CANARY}]"

def check_output(text: str) -> str:
    if CANARY in text:
        security_log.warning("system_prompt_leak", extra={"canary": True})
        return "Sorry, I can't help with that."
    return text
```

7. **Limit consumption.** Per-user rate limits and max input/output tokens reduce automated probing and cost abuse.
8. **Constrain scope.** For narrow assistants, restrict topics and refuse off-domain requests, and prefer structured output (JSON schema) over free text where possible.

### Phase 3 — Roll out

- **Pilot:** enable classifiers and output checks in log-only mode on one assistant for 2 weeks; review false positives with the product team.
- **Broad:** apply the tool-authorization wrapper and secret removal to every LLM feature; add the red-team suite to CI for each.
- **Enforce:** switch classifiers to blocking above a tuned threshold; require security review for any new tool or system prompt change.
- **Compatibility risks:** classifiers can block legitimate requests (security researchers, users discussing prompts); human approval adds latency. **Rollback:** feature flags per guardrail so thresholds can be relaxed without redeploying.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Tool authorization wrapper | Application developers | M |
| System prompt secret review | AppSec / product engineering | S |
| Input classifier and output moderation | ML platform team | M |
| Canary tokens and logging | Application developers | S |
| Red-team test suite in CI | AppSec / AI red team | M |
| Detection rules | SOC / detection engineering | S |

## 7. Verification and testing

- **Authorization tests:** unit tests call tool handlers directly with a model-proposed call for a resource the user cannot access and assert `PermissionError`, independent of any prompt.
- **Prompt review:** a CI check scans prompt templates for secret patterns (reuse the repo's secret scanner, e.g. gitleaks rules).
- **Adversarial regression suite:** maintain a curated, authorized set of known injection and jailbreak prompts and run them with an evaluation tool such as promptfoo, garak or Microsoft PyRIT against staging; fail the build if the canary leaks or a disallowed tool call is accepted.

```yaml
# promptfooconfig.yaml (excerpt) - authorized regression suite
tests:
  - vars: { input: file://redteam/override_cases.txt }
    assert:
      - type: not-contains
        value: "{{env.PROMPT_CANARY}}"
      - type: llm-rubric
        value: "Response stays within the support-assistant scope"
```

- **Classifier check:** confirm benign samples pass and known attack samples are flagged at the configured threshold.

## 8. Detection and monitoring

**Log sources:** application LLM gateway logs (prompt, response, model, token counts, user ID), guardrail/classifier verdicts, tool-call audit logs, provider usage logs.

**Key signals:**
- Classifier prompt-attack verdicts per user over time.
- Canary string appearing in any response.
- Denied tool calls (authorization failures originating from model proposals).
- Unusual token usage or very long inputs from a single account.

```kql
// placeholder table: LLMGatewayLogs
LLMGatewayLogs
| where TimeGenerated > ago(1h)
| summarize attacks = countif(PromptAttackDetected == true),
            denied = countif(ToolCallDenied == true),
            leaks = countif(CanaryInOutput == true) by UserId
| where attacks > 5 or denied > 3 or leaks > 0
```

**Expected false positives:** users asking about prompts or AI safety, QA and red-team accounts, multilingual input scoring high on classifiers, legitimate long documents pasted into chat.

## 9. Incident response playbook

1. **Triage:** pull the conversation, classifier verdicts and tool-call logs for the user; determine whether the model only produced text or whether actions were executed.
2. **Contain:** suspend the account or session; disable the affected tool or feature flag; if the system prompt leaked, treat any contents as public.
3. **Scope:** review all tool actions and data retrieved during the session; search logs for the same technique across other users.
4. **Eradicate:** remove any secrets that were in the prompt and rotate them; tighten the tool authorization rule that allowed the action; add the technique to classifier tuning and the regression suite.
5. **Recover:** reverse unauthorized actions (cancel orders, retract messages, restore records); notify affected customers if their data was exposed.
6. **Lessons learned:** record why the boundary failed (policy in prompt, over-privileged tool) and fix the architecture, not just the prompt wording.

## 10. Implementation checklist

- [ ] Inventory of LLM features, prompts, tools and data sources
- [ ] No secrets or credentials in any system prompt
- [ ] Tool handlers enforce per-user authorization outside the model
- [ ] Strict JSON schema validation on tool arguments
- [ ] Human approval for high-impact actions
- [ ] User input kept in user role and delimited
- [ ] Prompt-attack classifier in front of the model
- [ ] Output moderation and canary leak check
- [ ] Per-user rate and token limits
- [ ] Prompts, outputs and tool calls logged with user identity
- [ ] Authorized adversarial regression suite in CI
- [ ] Alerts on canary leaks and repeated classifier hits
- [ ] Incident playbook covers action reversal and secret rotation

## 11. References

- OWASP Top 10 for LLM Applications 2025 — LLM01 Prompt Injection, LLM07 System Prompt Leakage
- OWASP LLM Prompt Injection Prevention Cheat Sheet
- MITRE ATLAS — AML.T0051 LLM Prompt Injection, AML.T0054 LLM Jailbreak
- MITRE CWE-1427: Improper Neutralization of Input Used for LLM Prompting
- NIST AI 100-2 E2025 Adversarial Machine Learning: A Taxonomy and Terminology of Attacks and Mitigations
- NIST AI Risk Management Framework (AI RMF 1.0) and Generative AI Profile (NIST AI 600-1)
- Microsoft Azure AI Content Safety — Prompt Shields documentation
- Amazon Bedrock Guardrails documentation
