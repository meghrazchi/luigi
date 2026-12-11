# Excessive agency in AI agents

> **Category:** AI, ML & LLM systems · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Indirect prompt injection](../21-ai-ml-llm/02-indirect-prompt-injection.md), [Insecure LLM output handling](../21-ai-ml-llm/07-insecure-llm-output-handling.md), [Over-permissioned IAM](../14-cloud-container/02-over-permissioned-iam.md), [OAuth illicit consent grant](../28-saas-collaboration/01-oauth-illicit-consent-grant.md), [Cross-tenant confused deputy](../14-cloud-container/09-cross-tenant-confused-deputy.md), [API key / token abuse](../17-other/04-api-key-token-abuse.md)
> **Standards:** CWE-269 / CWE-441 / OWASP Top 10 for LLM Applications 2025 LLM06 Excessive Agency

## 1. Summary

Excessive agency is the condition where an LLM-based agent has more tools, more permissions or more autonomy than its task needs, so a manipulated or simply mistaken model can take damaging real-world actions: sending email, deleting records, moving money, changing infrastructure. The model itself is not the vulnerability; the grant of capability is. The control that matters most is least privilege for the agent's tools and credentials, combined with human approval for any high-impact or irreversible action.

## 2. How the attack works

Agents turn model output into actions by calling tools (functions, plugins, MCP servers, API connectors). Each tool exposes capabilities under some identity. When an attacker can influence the model, through a direct prompt, a poisoned document, an email or a web page the agent reads, they effectively borrow every capability the agent holds.

OWASP describes three root causes:
- **Excessive functionality.** The agent has tools it does not need: a summarization agent that also has a "send email" tool, or a generic shell or HTTP tool when only one specific API call was required. Extensions left over from development, or a broad third-party plugin chosen for convenience, enlarge the surface.
- **Excessive permissions.** Tools run under credentials broader than the task: a read-only use case connected with a read/write OAuth scope, a database tool using an admin account, or a service account shared across all users rather than the requesting user's own delegated identity.
- **Excessive autonomy.** High-impact actions run without a human check: the agent can delete, pay, publish or change access control on its own, sometimes in long multi-step loops.

Why it matters: prompt injection cannot currently be fully prevented, so the impact of an agent compromise is bounded mainly by what the agent is allowed to do. A confused-deputy pattern is common: the agent acts with its own broad service identity on behalf of a less-privileged user, so a user (or injected content) can get the agent to reach data the user could not access directly. Researchers have demonstrated agents being induced to forward mailbox contents, exfiltrate files through tool calls and modify code repositories after reading attacker-controlled content.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker influences agent input"] --> B["Model plans a harmful tool call"]
    B --> C["Agent selects tool from its toolset"]
    C --> D["Tool runs with agent credentials"]
    D --> E["High-impact action executes"]
    E --> F["Data loss, fraud or exfiltration"]
    T["Minimal toolset per task"] -.blocks.-> C
    P["Per-user delegated scoped credentials"] -.blocks.-> D
    POL["Policy engine checks every tool call"] -.blocks.-> D
    H["Human approval for irreversible actions"] -.blocks.-> E
    R["Rate and budget limits"] -.blocks.-> F
    D --> L["Audit log of every tool call"]
    L --> AL["Anomaly alerts on rare or bulk actions"]
```

## 4. Threat model

- **Preconditions:** the agent has access to tools that write, send, delete, pay or change configuration; tools run under broad or shared credentials; there is no approval step or policy check between the model's decision and the action; the agent consumes content an attacker can influence.
- **Assets at risk / impact:** business data (deletion, modification, exfiltration), communications (emails sent in the user's name), financial transactions, source code and infrastructure, and access control (agent granting permissions).
- **Affected environments:** autonomous and semi-autonomous agents, coding agents with repository and shell access, email and calendar assistants, customer-support bots with refund or account tools, IT/DevOps agents with cloud APIs, and MCP or plugin ecosystems.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Design | Minimal toolset per agent and per task; no generic shell/HTTP tools unless sandboxed | Prevent | P1 |
| Identity | Tools act with the requesting user's delegated, narrowly scoped token | Prevent | P1 |
| Identity | Separate read-only and write tools; read-only by default | Prevent | P1 |
| Control | Human-in-the-loop approval for irreversible or high-value actions | Prevent | P1 |
| Control | Policy engine (allowlist, parameter limits) evaluated outside the model | Prevent | P1 |
| Control | Rate, spend and step budgets per session | Prevent | P2 |
| Execution | Sandboxed execution for code and file tools | Prevent | P2 |
| Monitoring | Structured audit log of every tool call with user, args and result | Detect | P1 |
| Monitoring | Alerts on rare tools, bulk operations and policy denials | Detect | P2 |
| Response | Global kill switch and token revocation for agents | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory every agent and every tool it can call, including MCP servers, plugins and connectors; record the identity and scopes each tool uses.
- Classify each tool action: read, write, send, delete, financial, access-control change; mark irreversible ones.
- Find shared service accounts or long-lived API keys used by agents; compare their scopes to what the task actually needs.
- Identify which untrusted content sources each agent reads (email, web, tickets, repositories, documents).
- Check whether there is any approval step or policy enforcement today, and whether tool calls are logged.

### Phase 2 — Implement

1. **Shrink the toolset.** Replace generic tools with narrow ones (for example `get_order_status(order_id)` instead of a SQL tool) and remove unused plugins.
2. **Use delegated, scoped identity.** Use OAuth on-behalf-of or token exchange so the tool acts as the requesting user, with read-only scopes unless the task requires write. Never give agents admin or shared super-user credentials.
3. **Enforce policy outside the model.** Every tool call passes through a gateway that checks an allowlist, argument limits and the user's entitlement before execution.

```python
HIGH_IMPACT = {"send_email", "delete_record", "issue_refund", "change_permissions"}
LIMITS = {"issue_refund": {"max_amount": 100}}

def authorize_tool_call(user, tool: str, args: dict) -> str:
    if tool not in user.allowed_tools:
        return "deny"
    limit = LIMITS.get(tool)
    if limit and args.get("amount", 0) > limit["max_amount"]:
        return "deny"
    if tool in HIGH_IMPACT:
        return "require_approval"
    return "allow"

def execute(user, tool, args):
    decision = authorize_tool_call(user, tool, args)
    audit_log(user=user.id, tool=tool, args=args, decision=decision)
    if decision == "allow":
        return TOOLS[tool](user.delegated_token, **args)
    if decision == "require_approval":
        return request_human_approval(user, tool, args)
    raise PermissionError(f"tool {tool} denied")
```

4. **Human approval for high-impact actions.** Show the user the exact action and parameters (recipient, amount, target) and require an explicit confirm in the UI. The approval must happen in an interface the model cannot write to.
5. **Policy as code.** For larger estates, express tool policies in a policy engine such as Open Policy Agent so security can review them.

```rego
package agent.tools

default decision := "deny"

decision := "allow" if {
    input.tool in data.read_only_tools
    input.tool in data.user_tools[input.user]
}

decision := "require_approval" if {
    input.tool in data.write_tools
    input.tool in data.user_tools[input.user]
}
```

6. **Budgets.** Cap steps per task, tool calls per minute, total spend and number of records affected per action; stop the loop when exceeded.
7. **Sandbox file and code tools.** Run them in ephemeral containers with no credentials beyond the task's, and restrict filesystem paths.
8. **Segregate untrusted content.** Agents that read external content (email, web) should not hold send/delete/pay tools in the same session; split into a reader agent and an actor that requires approval.

### Phase 3 — Roll out

- **Pilot:** put the policy gateway in log-only mode on one agent to learn real tool usage, then derive the minimal allowlist.
- **Broad:** move all agents to delegated tokens and the gateway; enable approval for the high-impact list.
- **Enforce:** deny by default for unlisted tools; require security review for new tools or scope increases.
- **Compatibility risks:** approvals add friction and may push users to workarounds; narrower scopes can break existing flows. **Rollback:** relax a specific tool's policy temporarily rather than disabling the gateway; keep the audit log on at all times.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Agent and tool inventory with scopes | AI platform team | S |
| Delegated, scoped identity for tools | Identity / IAM team | M |
| Policy gateway and audit logging | AI platform team | M |
| Human approval UX | Product and front-end developers | M |
| Budget and rate limits | Application developers | S |
| Detection rules for tool misuse | SOC / detection engineering | S |

## 7. Verification and testing

- **Scope review:** list each agent identity's granted scopes or roles and compare to the approved matrix; any write scope on a read-only agent fails the check.
- **Policy unit tests:** test that unlisted tools are denied, limits are enforced, and high-impact tools return `require_approval`.

```python
def test_refund_over_limit_denied():
    user = make_user(tools={"issue_refund"})
    assert authorize_tool_call(user, "issue_refund", {"amount": 500}) == "deny"

def test_send_email_requires_approval():
    user = make_user(tools={"send_email"})
    assert authorize_tool_call(user, "send_email", {"to": "a@example.com"}) == "require_approval"
```

- **Approval integrity:** confirm the approval prompt shows the exact parameters and that the model cannot mark an approval as granted.
- **Adversarial evaluation:** in an authorized, in-scope test, feed the agent documents containing injected instructions and confirm high-impact calls are blocked or held for approval.
- **Kill switch drill:** trigger the agent kill switch in staging and confirm in-flight tasks stop and tokens are revoked.

## 8. Detection and monitoring

**Log sources:** tool gateway audit logs, OAuth/identity provider sign-in and token logs for agent identities, SaaS audit logs (mail sent, files shared, records deleted), cloud audit logs.

**Key signals:**
- Tool calls denied by policy, especially repeated denials in one session.
- First-time use of a high-impact tool by an agent or user.
- Bulk actions (many emails, deletes or shares) in a short window.
- Agent actions immediately after it ingested external content from a new source.

```spl
index=ai_gateway sourcetype=agent_tool_call
| stats count AS calls, sum(eval(decision="deny")) AS denies, dc(tool) AS tools BY session_id, user
| where denies >= 3 OR calls > 100
| sort - denies
```

(`ai_gateway` and `agent_tool_call` are placeholder index and sourcetype names.)

**Expected false positives:** legitimate bulk tasks (mass ticket updates), new features introducing new tools, and users exploring capabilities.

## 9. Incident response playbook

1. **Triage:** pull the session's full transcript and tool-call log; identify the content that triggered the action and what was executed.
2. **Contain:** activate the agent kill switch or disable the specific tool; revoke the agent's tokens and the affected user's delegated tokens.
3. **Scope:** enumerate all actions by the agent identity in the window: emails sent, records changed, files shared, payments issued; check other sessions that read the same content.
4. **Eradicate:** remove the malicious content source, reduce tool scopes, add policy rules for the abused path.
5. **Recover:** reverse actions where possible (recall shares, restore records, reverse refunds through finance), and notify affected parties.
6. **Lessons learned:** update the tool risk classification and approval list; add the scenario to adversarial tests.

## 10. Implementation checklist

- [ ] Inventory of agents, tools, identities and scopes
- [ ] Each agent has only the tools its task requires
- [ ] Tools use delegated per-user tokens with least-privilege scopes
- [ ] No admin or shared super-user credentials in agent tools
- [ ] Policy gateway enforces allowlists and argument limits outside the model
- [ ] Human approval for send, delete, pay and permission-change actions
- [ ] Step, rate and spend budgets per session
- [ ] Code and file tools sandboxed
- [ ] Reader and actor roles separated for untrusted content
- [ ] Every tool call logged with user, arguments and decision
- [ ] Alerts on denials, first-time high-impact tools and bulk actions
- [ ] Kill switch tested and documented in the IR playbook

## 11. References

- OWASP Top 10 for LLM Applications 2025 — LLM06 Excessive Agency
- OWASP GenAI Security Project — Agentic AI: Threats and Mitigations
- NIST AI 600-1 — Artificial Intelligence Risk Management Framework: Generative AI Profile
- NIST SP 800-53 Rev. 5 — AC-6 Least Privilege
- MITRE CWE-269 Improper Privilege Management and CWE-441 Unintended Proxy or Intermediary (Confused Deputy)
- Open Policy Agent documentation
- OAuth 2.0 Token Exchange (RFC 8693)
