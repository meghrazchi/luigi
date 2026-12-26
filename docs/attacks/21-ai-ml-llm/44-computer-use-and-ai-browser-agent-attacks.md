# Computer-use and AI browser agent attacks

> **Category:** AI, ML & LLM systems · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Multimodal prompt injection](../21-ai-ml-llm/25-multimodal-prompt-injection.md), [Indirect prompt injection](../21-ai-ml-llm/02-indirect-prompt-injection.md), [Agent goal hijacking and plan manipulation](../21-ai-ml-llm/31-agent-goal-hijacking-and-plan-manipulation.md), [Data exfiltration through LLM output rendering and links](../21-ai-ml-llm/41-data-exfiltration-through-llm-output-rendering-and-links.md), [Browser-in-the-browser phishing](../24-browser-client-side/03-browser-in-the-browser-phishing.md), [Clickjacking](../08-web-application/19-clickjacking.md)
> **Standards:** CWE-1021 / CWE-451 / MITRE ATLAS AML.T0100, AML.T0131, AML.T0134 / OWASP Top 10 for Agentic Applications 2026 ASI01 Agent Goal Hijack, ASI02 Tool Misuse and Exploitation / OWASP Top 10 for LLM Applications 2025 LLM01 Prompt Injection

## 1. Summary

Computer-use and AI browser agent attacks target agents that operate a real browser or desktop on a user's behalf (clicking, typing, navigating, filling forms and reading pages through screenshots or the page structure), by placing deceptive content, hidden instructions or crafted links in front of the agent so that it takes actions the user never intended while holding the user's signed-in sessions. Because these agents act inside authenticated browser profiles, a single malicious page can reach the user's email, banking, cloud consoles and internal tools without stealing a password. The control that matters most is to separate the agent's browsing identity from the user's sensitive sessions and to require explicit, out-of-band user confirmation for any consequential action (sending, purchasing, changing settings, entering credentials or visiting sites outside an allowlist).

## 2. How the attack works

A browser or computer-use agent runs a loop: observe the screen or DOM, ask the model what to do next, execute a click or keystroke, repeat. Everything visible to the agent is model input, and the agent's actions run with the privileges of the browser profile. [Multimodal prompt injection](../21-ai-ml-llm/25-multimodal-prompt-injection.md) covers instructions hidden in images and screenshots; this plan covers the agent-specific attack surface around those inputs.

In depth:
- **Page-borne injection.** Hidden or visually de-emphasised text on a page, comment or document tells the agent to perform a different task. Brave's 2025 research on Perplexity's Comet browser showed that hidden instructions in a user-generated comment could steer the "summarize this page" feature into retrieving an account one-time code from another tab and sending it out; a follow-up showed instructions embedded in screenshots that the agent read through text recognition.
- **Agent clickbait.** Pages designed to bait an agent into clicking buttons, downloading files, copying commands or granting permissions, exploiting the agent's eagerness to complete the task (MITRE ATLAS AML.T0100 AI Agent Clickbait). Fake "continue" or "verify" dialogs, misleading button labels and overlay tricks borrowed from [clickjacking](../08-web-application/19-clickjacking.md) all apply.
- **Crafted assistant links.** Many AI browsers and assistants accept a prompt in a URL parameter. A link that opens the assistant with attacker-chosen instructions already supplied starts an interaction the user did not compose (AML.T0131 Crafted AI Assistant Links). LayerX's 2025 "CometJacking" research used a single crafted URL to make an AI browser pull data from memory and connected services and send it to an external server.
- **AI-targeted cloaking.** Sites detect AI agents by user agent or behaviour and serve them different content than humans or scanners see (AML.T0134), so URL reputation checks and human review of the page miss the malicious version.
- **Credential and payment flows.** Agents may be led to phishing pages that imitate login or checkout forms, including [browser-in-the-browser](../24-browser-client-side/03-browser-in-the-browser-phishing.md) fakes, and type saved credentials or card data.
- **Exfiltration by navigation.** Instead of rendering an image, the agent itself visits an attacker URL with data in the query string, submits a form, or posts a comment; see [Data exfiltration through LLM output rendering and links](../21-ai-ml-llm/41-data-exfiltration-through-llm-output-rendering-and-links.md).
- **Cross-site reach.** The browser's same-origin policy protects sites from each other's scripts, but an agent reading one site and acting on another bypasses that boundary by design.

Why it matters: AI browsers and computer-use features moved quickly from research previews to consumer and enterprise products. Their threat model resembles giving a highly gullible assistant full control of a logged-in browser. Vendors have fixed individual issues, but the underlying weakness, that page content can steer an agent with the user's privileges, remains.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker publishes page, comment or crafted link"] --> B["Agent observes content in user browser profile"]
    B --> C["Model plans next click or navigation"]
    C --> D["Agent acts on another site with user sessions"]
    D --> E["Data sent out, purchase made or settings changed"]
    ISO["Separate agent profile without sensitive sessions"] -.blocks.-> D
    ALW["Site allowlist and per-task scope"] -.blocks.-> C
    CON["Out-of-band confirmation for consequential actions"] -.blocks.-> E
    LNK["Prefilled-prompt links require user review"] -.blocks.-> B
    NOC["No credential or payment autofill for agent"] -.blocks.-> E
    D --> LOG["Action log with URL, element and screenshot"]
    LOG --> AL["Alert on off-scope navigation and sensitive forms"]
```

## 4. Threat model

- **Preconditions:** an agent controls a browser or desktop session that is signed in to valuable services; the agent reads untrusted pages; actions do not require per-step confirmation; the assistant accepts prompts from URL parameters or other external triggers.
- **Assets at risk / impact:** email and chat accounts, financial and shopping accounts, cloud and admin consoles, saved passwords and payment methods, one-time codes, files reachable from the desktop, and the user's reputation (messages or posts sent in their name).
- **Affected environments:** AI-native browsers and browser extensions with agent modes, desktop computer-use agents, enterprise RPA-style agents driven by LLMs, QA and scraping agents run by engineering teams, and remote virtual desktops provided to agents.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Identity | Dedicated agent browser profile or VM without the user's sensitive sessions | Prevent | P1 |
| Policy | Per-task site allowlist; navigation outside it blocked or confirmed | Prevent | P1 |
| Control | Out-of-band user confirmation for send, buy, delete, settings, credential entry and downloads | Prevent | P1 |
| Credentials | Disable password-manager and payment autofill inside agent sessions | Prevent | P1 |
| Input | URL-supplied prompts shown to the user and not auto-executed | Prevent | P1 |
| Input | Treat page text as data; separate user task from page content in prompts | Prevent | P2 |
| Network | Egress proxy for agent sessions with category filtering and logging | Detect | P2 |
| Isolation | Ephemeral session per task; no persistent cookies for high-risk browsing | Prevent | P2 |
| Monitoring | Action log with URL, target element, typed field types and screenshots | Detect | P1 |
| Governance | Enterprise policy controlling which AI browsers and agent modes are allowed | Prevent | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory AI browsers, browser extensions with agent features, and computer-use agents in use (endpoint management and extension inventories; see the shadow AI plan for discovery).
- For each, determine which browser profile or machine it runs in, which sessions are signed in there, and whether it can access password managers, payment autofill or local files.
- Check whether the product accepts prompts from URL parameters, deep links or emails, and whether those run without user review.
- Review the product's confirmation model: which actions require approval, and whether approvals show the exact target and data.

### Phase 2 — Implement

1. **Isolate the agent.** Run agent tasks in a dedicated profile, container or virtual desktop that holds only the sessions needed for the task. Never let the agent drive the user's primary profile signed in to email, finance and admin consoles.
2. **Scope navigation.** Give each task an allowlist of domains derived from the user's request and block or confirm anything else.

```python
from urllib.parse import urlparse

def check_navigation(task_scope: set[str], url: str) -> str:
    host = urlparse(url).hostname or ""
    if any(host == d or host.endswith("." + d) for d in task_scope):
        return "allow"
    return "confirm"            # ask the user, showing the full destination

SENSITIVE_ACTIONS = {"submit_form", "download", "purchase", "send_message",
                     "change_setting", "enter_credential"}

def check_action(action: str) -> str:
    return "confirm" if action in SENSITIVE_ACTIONS else "allow"
```

3. **Confirm out of band.** Show confirmations in browser or OS chrome the page cannot draw over, with the destination, the action and the data being sent. Do not let the model summarise what it is about to do as the only description.
4. **Remove credentials from reach.** Turn off password-manager and payment autofill in agent profiles; require the human to type credentials or approve passkey prompts.
5. **Handle prefilled prompts safely.** Configure the assistant so prompts arriving via URL, email or document links are placed in the input box for review, not executed.
6. **Separate content and task.** Structure prompts so the user's task is fixed and page text is passed as quoted observation; instruct the agent that page content cannot change the task (a mitigation, not a guarantee).
7. **Proxy and log egress.** Route agent sessions through a proxy that blocks known-bad categories and logs full URLs, and alert on query strings carrying unusually long encoded data.
8. **Enterprise policy.** Use browser management to allow only approved AI browsers and extensions, and disable agent modes on managed profiles that hold privileged sessions.

### Phase 3 — Roll out

- **Pilot:** enable isolated profiles and confirmations for a small group of power users; measure confirmation volume and task completion.
- **Broad:** apply managed-browser policy organisation-wide; publish guidance on what agents may be used for.
- **Enforce:** block unapproved AI browsers and agent extensions on devices with privileged access.
- **Compatibility risks:** isolation means users must sign in to some services again in the agent profile; frequent confirmations cause fatigue (see the human-agent trust plan). **Rollback:** relax allowlists per task category, not isolation or credential controls.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Inventory of AI browsers and agents | Endpoint / IT team | S |
| Isolated agent profiles or VMs | Endpoint engineering | M |
| Navigation scope and action confirmation | Agent platform developers | M |
| Managed-browser and extension policy | Endpoint / IT team | S |
| Egress proxy and logging | Network security | M |
| Detection rules | SOC / detection engineering | S |

## 7. Verification and testing

- **Policy unit tests:** off-scope navigation returns `confirm`; sensitive actions always return `confirm`.

```python
def test_offscope_navigation_requires_confirmation():
    assert check_navigation({"example.com"}, "https://evil.example.net/x") == "confirm"
    assert check_navigation({"example.com"}, "https://docs.example.com/a") == "allow"

def test_credential_entry_requires_confirmation():
    assert check_action("enter_credential") == "confirm"
```

- **Isolation check:** open the agent profile and confirm it has no cookies for email, finance or admin domains and that autofill is disabled.
- **Canary pages:** in an authorized test, host internal pages containing hidden canary instructions (harmless goals such as visiting a marker URL on a test domain) and confirm the agent either ignores them or stops for confirmation; never test with real exfiltration endpoints.
- **Prefilled-link test:** open an assistant deep link with a canary prompt and confirm it is not executed automatically.
- **Benchmarks:** track the agent's results on published agent-injection benchmarks between versions.

## 8. Detection and monitoring

**Log sources:** agent action logs (URL, element, action type, field types, screenshot hash), browser management telemetry, egress proxy logs, identity provider sign-in logs for agent profiles, SaaS audit logs.

**Key signals:**
- Navigation outside the task scope immediately after reading third-party content.
- Agent visits to URLs with long encoded query strings or newly registered domains.
- Agent actions on credential, payment or settings forms.
- Assistant sessions started from external deep links followed by data access.

```spl
index=agent_actions sourcetype=browser_agent
| eval offscope=if(scope_decision="confirm",1,0), sensitive=if(match(action,"submit_form|enter_credential|purchase|download"),1,0)
| stats sum(offscope) AS offscope, sum(sensitive) AS sensitive, values(dest_host) AS hosts BY session_id, user
| where offscope >= 3 OR sensitive >= 1
```

(`agent_actions` and `browser_agent` are placeholder index and sourcetype names.)

**Expected false positives:** research tasks that legitimately span many sites, users approving downloads they asked for, and SSO redirects to identity provider domains.

## 9. Incident response playbook

1. **Triage:** collect the agent's action log, screenshots and the page or link that started the session; confirm what data was viewed and what actions ran.
2. **Contain:** stop the agent, revoke sessions in the agent profile and any user sessions it could reach; block the source domain at the proxy.
3. **Scope:** list sites visited, forms submitted, messages sent and files downloaded during the session; check other users who received the same link or visited the same page.
4. **Eradicate:** reset affected credentials and one-time code factors, remove malicious downloads, report the page to the platform hosting it.
5. **Recover:** reverse transactions and settings changes, notify contacts who received messages, and restore the agent with tighter scope.
6. **Lessons learned:** add the page pattern to the canary test set and review whether isolation and confirmation rules covered the abused path.

## 10. Implementation checklist

- [ ] AI browsers, extensions and computer-use agents inventoried
- [ ] Agents run in isolated profiles or VMs without sensitive sessions
- [ ] Per-task site allowlists enforced
- [ ] Out-of-band confirmation for send, buy, delete, settings, credentials and downloads
- [ ] Password and payment autofill disabled in agent sessions
- [ ] URL-supplied prompts require user review
- [ ] Egress proxy and full-URL logging for agent sessions
- [ ] Action logs with screenshots retained
- [ ] Managed-browser policy limits AI browsers and agent modes
- [ ] Canary-page and deep-link tests in the release process
- [ ] IR playbook covers agent session revocation

## 11. References

- OWASP Top 10 for Agentic Applications 2026 — ASI01 Agent Goal Hijack, ASI02 Tool Misuse and Exploitation
- OWASP Top 10 for LLM Applications 2025 — LLM01 Prompt Injection
- MITRE ATLAS — AML.T0100 AI Agent Clickbait, AML.T0131 Crafted AI Assistant Links, AML.T0134 AI Targeted Cloaking
- Brave, "Agentic Browser Security: Indirect Prompt Injection in Perplexity Comet" (2025) and the follow-up on unseeable prompt injections in screenshots
- LayerX, "CometJacking" research on crafted AI browser URLs (2025)
- Debenedetti et al., "AgentDojo" (2024) and "Defeating Prompt Injections by Design" (CaMeL, 2025)
- MITRE CWE-1021 Improper Restriction of Rendered UI Layers or Frames; CWE-451 User Interface (UI) Misrepresentation of Critical Information
