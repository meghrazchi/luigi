# AI agent identity and privilege abuse

> **Category:** AI, ML & LLM systems · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Excessive agency in AI agents](../21-ai-ml-llm/08-excessive-agency-in-ai-agents.md), [Multi-agent and agent-to-agent trust attacks](../21-ai-ml-llm/17-multi-agent-and-agent-to-agent-trust-attacks.md), [LLMjacking and stolen AI API credentials](../21-ai-ml-llm/29-llmjacking-and-stolen-ai-api-credentials.md), [Managed identity and service account token theft](../14-cloud-container/22-managed-identity-and-service-account-token-theft.md), [Cross-tenant confused deputy](../14-cloud-container/09-cross-tenant-confused-deputy.md), [API key / token abuse](../17-other/04-api-key-token-abuse.md)
> **Standards:** CWE-269 / CWE-250 / CWE-522 / MITRE ATLAS AML.T0083, AML.T0098, AML.T0091.000 / OWASP Top 10 for Agentic Applications 2026 ASI03 Identity and Privilege Abuse / OWASP Non-Human Identities Top 10 2025 NHI5 Overprivileged NHI, NHI7 Long-Lived Secrets

## 1. Summary

AI agent identity and privilege abuse is the exploitation of the credentials, tokens and delegated permissions that AI agents hold, so that an attacker, a user or another agent gains access the agent was never meant to pass on: by stealing the agent's secrets, by riding its broad service identity, or by abusing delegation chains between users and agents. Agents are a fast-growing class of non-human identity that often holds long-lived keys, inherits a developer's full session, and acts across many systems with little attribution. The control that matters most is to give each agent its own managed identity with short-lived, audience-restricted, per-task credentials obtained on behalf of the requesting user, so that a compromised or confused agent can only do what that user could do, for a few minutes.

## 2. How the attack works

An agent needs credentials to call models, tools and business APIs. How those credentials are issued, stored and scoped decides what an attacker gets when the agent is manipulated or its host is compromised. [Excessive agency](../21-ai-ml-llm/08-excessive-agency-in-ai-agents.md) covers granting too many tools; this plan covers the identity layer underneath.

In depth:
- **Credential harvesting from agent configuration.** API keys, OAuth refresh tokens and database passwords stored in agent and MCP configuration files, environment variables or framework caches are read by malware, by another tool, or by the agent itself when injected (MITRE ATLAS AML.T0083 Credentials from AI Agent Configuration).
- **Credential harvesting through tools.** An agent with search over documents, repositories or chat can be steered to find and return secrets stored there (AML.T0098 AI Agent Tool Credential Harvesting).
- **Token replay.** Access tokens and session cookies held by an agent host are reused elsewhere (AML.T0091.000 Use Alternate Authentication Material: Application Access Token). Desktop and IDE agents often hold the developer's cloud and source-control sessions.
- **Inherited human identity.** Agents that run "as the developer" or "as the admin" receive every permission of that person, far beyond the task, and their actions are indistinguishable from the human's in audit logs.
- **Shared service identity (confused deputy).** One agent service account serves all users, so any user, or injected content, can reach data that only the service account can reach ([Cross-tenant confused deputy](../14-cloud-container/09-cross-tenant-confused-deputy.md)).
- **Delegation chain abuse.** In multi-agent systems, an orchestrator passes its token to sub-agents, or a low-privilege agent asks a higher-privilege one to act. Without on-behalf-of tokens that carry the original user, privilege silently escalates along the chain ([Multi-agent and agent-to-agent trust attacks](../21-ai-ml-llm/17-multi-agent-and-agent-to-agent-trust-attacks.md)).
- **Identity spoofing.** Agents that authenticate peers or callers by name, header or self-declared metadata can be impersonated.
- **Orphaned and long-lived agent identities.** Pilot agents, retired workflows and departed developers' personal keys keep working for months (OWASP NHI1 Improper Offboarding, NHI7 Long-Lived Secrets).

Why it matters: OWASP lists Identity and Privilege Abuse third in its agentic Top 10, and stolen AI-related credentials already fuel [LLMjacking](../21-ai-ml-llm/29-llmjacking-and-stolen-ai-api-credentials.md). An agent identity is often the shortest path from a prompt to production data.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker manipulates agent or compromises host"] --> B["Reads stored keys or tokens"]
    A --> C["Rides agent's broad service identity"]
    B --> D["Replays credentials from elsewhere"]
    C --> E["Accesses data beyond requesting user"]
    D --> F["Persistent access to business systems"]
    E --> F
    V["Secrets in vault, no keys in config files"] -.blocks.-> B
    S["Short-lived audience-bound tokens with sender binding"] -.blocks.-> D
    O["On-behalf-of tokens carrying the user"] -.blocks.-> E
    W["Workload identity per agent"] -.blocks.-> C
    F --> L["Identity provider and API audit logs"]
    L --> AL["Alerts on token use from new locations"]
```

## 4. Threat model

- **Preconditions:** agents hold static keys or refresh tokens in files or environment variables; agents use shared service accounts or a human's full session; tokens are not audience- or sender-bound; delegation between agents passes raw tokens; agent identities are not inventoried or reviewed.
- **Assets at risk / impact:** every system the agent's credentials reach: SaaS tenants, source code, cloud accounts, databases, model provider accounts and billing. Impact includes data theft, persistent access, cost abuse and loss of attribution.
- **Affected environments:** developer desktop and IDE agents, MCP servers, hosted agent platforms, workflow automation tools with AI steps, multi-agent orchestrators, and CI pipelines that run coding agents.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Identity | One workload identity per agent (and per environment), never a human's account | Prevent | P1 |
| Identity | On-behalf-of token exchange so downstream calls carry the requesting user | Prevent | P1 |
| Tokens | Short-lived, audience-restricted tokens; sender-constrained where supported (mTLS or DPoP) | Prevent | P1 |
| Secrets | No static secrets in agent or MCP config files; fetch from a vault at run time | Prevent | P1 |
| Delegation | Sub-agents receive downscoped tokens, never the parent's token | Prevent | P1 |
| Authentication | Mutual authentication between agents using workload identity, not names or headers | Prevent | P2 |
| Lifecycle | Inventory, owner, expiry and quarterly review for every agent identity | Prevent | P2 |
| Hosts | Credential isolation on developer machines running agents; scan configs for secrets | Prevent | P2 |
| Monitoring | Agent identities tagged in identity provider and audit logs; anomaly alerts | Detect | P1 |
| Response | Fast revocation runbook per agent identity | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory agent identities: service principals, API keys, OAuth clients, personal access tokens and human sessions used by agents. Record owner, scopes, lifetime and where each is stored.
- Scan agent, MCP and framework configuration files, environment files and repositories for embedded secrets.
- Identify agents that act under a human's identity or a shared service account serving many users.
- Map delegation chains: which agents call which, and what credential each hop presents.
- Find orphaned identities: no owner, no recent legitimate use, or tied to departed staff.

### Phase 2 — Implement

1. **Give each agent a workload identity.** Use the platform's managed identity (cloud workload identity, Kubernetes service account federation, SPIFFE-style identities) so there is no secret to steal from disk.
2. **Exchange tokens on behalf of the user.** At each tool or API boundary, exchange the user's token for a downscoped token for that audience (OAuth 2.0 Token Exchange, RFC 8693), so the downstream service authorizes the user and records the agent as actor.

```python
def downstream_token(sts, user_token: str, agent_assertion: str, audience: str, scopes: list[str]) -> str:
    resp = sts.exchange(
        grant_type="urn:ietf:params:oauth:grant-type:token-exchange",
        subject_token=user_token,
        subject_token_type="urn:ietf:params:oauth:token-type:access_token",
        actor_token=agent_assertion,            # identifies the agent as actor
        actor_token_type="urn:ietf:params:oauth:token-type:jwt",
        audience=audience,
        scope=" ".join(scopes),
    )
    if resp.expires_in > 900:
        raise ValueError("token lifetime exceeds 15 minutes")
    return resp.access_token
```

3. **Remove static secrets.** Replace keys in agent and MCP configuration with references to a secrets manager resolved at run time; add a pre-commit and CI secret scan covering those files.
4. **Downscope delegation.** Orchestrators request a new token per sub-agent with only that sub-agent's scopes; reject any request where a sub-agent presents its parent's token.
5. **Bind tokens.** Use sender-constrained tokens (mTLS-bound or DPoP) where the identity provider and API support them, so a stolen token is useless from another host.
6. **Authenticate agents to each other.** Use mutual TLS or signed workload identity tokens between agents; never trust self-declared names, Agent Card fields or headers for authorization.
7. **Manage lifecycle.** Every agent identity has an owner and an expiry; review quarterly and remove unused ones.
8. **Isolate developer agents.** Run IDE and desktop agents with a separate, limited cloud and source-control profile rather than the developer's admin session.

### Phase 3 — Roll out

- **Pilot:** migrate one high-value agent to workload identity and token exchange; verify downstream logs show user and agent.
- **Broad:** remove static secrets from all agent configs; enforce downscoped delegation in orchestrators.
- **Enforce:** block registration of agents that use human accounts or static long-lived secrets; alert on any new agent identity without an owner.
- **Compatibility risks:** some SaaS APIs lack token exchange or sender binding; legacy tools expect static keys. **Rollback:** issue short-lived static keys from the vault with automatic rotation as a documented exception.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Agent identity inventory | Identity / IAM team | S |
| Workload identity migration | Platform engineering | M |
| Token exchange integration | AI platform and identity teams | M |
| Secret removal and scanning | AppSec / DevSecOps | S |
| Delegation downscoping in orchestrators | AI platform team | M |
| Identity anomaly detections | SOC / detection engineering | S |

## 7. Verification and testing

- **Config scan:** CI fails if agent or MCP configuration files contain secrets; verify with a seeded test secret in a test branch.
- **Token tests:** decode issued tokens in tests and assert audience, lifetime and the presence of the user subject and agent actor claims.

```python
def test_exchanged_token_is_short_and_scoped(issue_for_test):
    claims = issue_for_test(audience="crm-api", scopes=["tickets.read"])
    assert claims["aud"] == "crm-api"
    assert claims["exp"] - claims["iat"] <= 900
    assert claims["sub"] == "user-123" and claims["act"]["sub"] == "agent-support"
```

- **Confused-deputy test:** as a low-privilege user, ask the agent for a resource only the agent's former service account could read; expect denial.
- **Replay test:** in an authorized test, present a captured sender-bound token from a different client and expect rejection.
- **Lifecycle review:** confirm every agent identity in the identity provider has an owner and expiry.

## 8. Detection and monitoring

**Log sources:** identity provider sign-in and token issuance logs, cloud audit logs, SaaS audit logs, secrets manager access logs, EDR on hosts running agents.

**Key signals:**
- Agent identity tokens used from IP ranges, hosts or regions outside the agent's runtime.
- Agent identities calling APIs or scopes they have never used.
- Reads of agent configuration or credential files by unexpected processes.
- Sub-agents presenting tokens issued to a different agent.
- Human accounts performing high-volume automated patterns typical of agents.

```kql
// Agent service principals signing in from outside their expected runtime networks
AADServicePrincipalSignInLogs
| where ServicePrincipalName startswith "agent-"
| where IPAddress !in (dynamic(["203.0.113.10", "203.0.113.11"]))  // placeholder egress IPs
| summarize count(), make_set(ResourceDisplayName) by ServicePrincipalName, IPAddress, bin(TimeGenerated, 1h)
```

**Expected false positives:** new deployment regions, egress IP changes, agents onboarded to new APIs, and developers testing agents locally.

## 9. Incident response playbook

1. **Triage:** identify the agent identity involved, how the credential was exposed (config file, tool output, host compromise, delegation) and where it was used.
2. **Contain:** revoke the agent's tokens and secrets, disable the service principal or OAuth client, and invalidate refresh tokens issued to it.
3. **Scope:** review all API activity for that identity and any identities it could delegate to during the exposure window.
4. **Eradicate:** remove static secrets, move the agent to workload identity and token exchange, and fix the delegation path.
5. **Recover:** reissue credentials with reduced scope, restore affected data, and notify data owners where access was confirmed.
6. **Lessons learned:** add the exposure path to configuration scanning and identity review procedures.

## 10. Implementation checklist

- [ ] Inventory of agent identities with owner, scopes, lifetime and storage
- [ ] Each agent has its own workload identity; none use human accounts
- [ ] On-behalf-of token exchange at tool and API boundaries
- [ ] Tokens are short-lived and audience-restricted; sender-bound where supported
- [ ] No static secrets in agent or MCP configuration; secret scanning covers them
- [ ] Sub-agents receive downscoped tokens only
- [ ] Agents authenticate each other with workload identity
- [ ] Quarterly review and expiry for agent identities
- [ ] Developer agents run with limited, separate profiles
- [ ] Agent identities tagged in logs with anomaly detections
- [ ] Revocation runbook tested per agent

## 11. References

- OWASP Top 10 for Agentic Applications 2026 — ASI03 Identity and Privilege Abuse
- OWASP Non-Human Identities Top 10 2025 — NHI1 Improper Offboarding, NHI5 Overprivileged NHI, NHI7 Long-Lived Secrets
- OWASP Agentic AI Threats and Mitigations — T3 Privilege Compromise, T9 Identity Spoofing & Impersonation
- MITRE ATLAS — AML.T0083 Credentials from AI Agent Configuration, AML.T0098 AI Agent Tool Credential Harvesting, AML.T0091.000 Application Access Token
- MITRE CWE-269 Improper Privilege Management; CWE-250 Execution with Unnecessary Privileges; CWE-522 Insufficiently Protected Credentials
- OAuth 2.0 Token Exchange (RFC 8693); OAuth 2.0 Demonstrating Proof of Possession (DPoP, RFC 9449); OAuth 2.0 Mutual-TLS Client Authentication and Certificate-Bound Access Tokens (RFC 8705)
- MCP specification — Authorization and Security Best Practices
- NIST SP 800-207 Zero Trust Architecture; NIST SP 800-53 Rev. 5 AC-6 Least Privilege, IA-9 Service Identification and Authentication
