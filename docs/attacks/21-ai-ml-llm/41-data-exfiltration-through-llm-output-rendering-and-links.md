# Data exfiltration through LLM output rendering and links

> **Category:** AI, ML & LLM systems · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Indirect prompt injection](../21-ai-ml-llm/02-indirect-prompt-injection.md), [Insecure LLM output handling](../21-ai-ml-llm/07-insecure-llm-output-handling.md), [Sensitive information disclosure via LLMs](../21-ai-ml-llm/09-sensitive-information-disclosure-via-llms.md), [Invisible-character and steganographic prompt injection](../21-ai-ml-llm/42-invisible-character-and-steganographic-prompt-injection.md), [Data exfiltration](../15-cryptography-data/07-data-exfiltration.md), [Open redirect](../08-web-application/17-open-redirect.md)
> **Standards:** CWE-201 / CWE-1426 / MITRE ATLAS AML.T0077, AML.T0086, AML.T0136 / OWASP Top 10 for LLM Applications 2025 LLM05 Improper Output Handling, LLM02 Sensitive Information Disclosure

## 1. Summary

Data exfiltration through LLM output rendering and links is the leakage of private data from an AI assistant's context to an outside party by having the model place that data inside something the client or a tool sends over the network: an auto-loaded image or embed reference, a link the user is induced to click, a link preview, a generated document, or the arguments of a tool that writes externally. The model is usually manipulated through [indirect prompt injection](../21-ai-ml-llm/02-indirect-prompt-injection.md), and the leak needs no malware and often no user action. EchoLeak (CVE-2025-32711, Microsoft 365 Copilot, rated Critical by Microsoft) showed the pattern as a zero-click exploit from a single email. The control that matters most is to break the outbound channel: do not auto-load remote content from model output, restrict links and images to an allowlist of trusted domains, and treat write-capable tool calls as egress that needs policy.

## 2. How the attack works

An assistant's context holds valuable data: the conversation, retrieved documents, emails, memory and tool results. Prompt injection alone only changes text; to steal data the attacker needs a way out. Any feature that turns model output into a network request provides one. [Insecure LLM output handling](../21-ai-ml-llm/07-insecure-llm-output-handling.md) covers rendering sinks in general (script, HTML, SQL); this plan focuses on the egress channels.

Channel classes (described conceptually):
- **Auto-loaded references.** Markdown or HTML image tags, embeds, stylesheets or iframes in rendered output cause the client to fetch a URL immediately. If the model can be steered to build that URL with context data in it, the fetch delivers the data to the URL's owner. MITRE ATLAS lists this as LLM Response Rendering (AML.T0077).
- **Links and previews.** A link the user is persuaded to click, or a chat platform that automatically unfurls links to show a preview, carries data the same way. Hidden or deceptive link text makes the destination look harmless; invisible characters can conceal data in link text ([Invisible-character and steganographic prompt injection](../21-ai-ml-llm/42-invisible-character-and-steganographic-prompt-injection.md)).
- **Allowlist bypass.** Domain allowlists can be defeated through allowed domains that redirect ([Open redirect](../08-web-application/17-open-redirect.md)), proxy content, or host user-controlled pages; EchoLeak chained such gaps with reference-style links that a link filter did not handle.
- **Tool-call egress.** Agents with tools that send email, post messages, create tickets, write files to shared locations or call webhooks can be steered to encode data in the arguments (AML.T0086 Exfiltration via AI Agent Tool Invocation).
- **Generated artifacts.** Documents, spreadsheets or code files produced by the assistant can embed remote references that fire when opened elsewhere, or simply carry the data to a recipient the attacker chose (AML.T0136 Exfiltration via AI User Interface).

Why it matters: the attacker only needs to get content in front of the assistant, for example by sending an email or publishing a page, and the user may see nothing. Vendors have patched many specific channels in major assistants, but each new rendering feature, connector or tool reopens the question.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Injected content reaches assistant context"] --> B["Model places private data in output reference"]
    B --> C["Client renders image, link or preview, or agent calls write tool"]
    C --> D["Request with data reaches attacker server"]
    R["No auto-load of remote content from model output"] -.blocks.-> C
    AL["Domain allowlist with redirect and proxy checks"] -.blocks.-> C
    CSP["Content Security Policy on chat UI"] -.blocks.-> D
    T["Egress policy and approval for write tools"] -.blocks.-> C
    S["Strip or neutralise URLs and invisible text in output"] -.blocks.-> B
    C --> L["Egress and render logs"]
    L --> X["Alert on long or high-entropy query strings to new domains"]
```

## 4. Threat model

- **Preconditions:** the assistant reads attacker-influenced content; its output is rendered with remote images, links or previews, or it has tools that write outside the trust boundary; no output URL policy or egress control exists.
- **Assets at risk / impact:** conversation content, retrieved documents and emails, memory contents, secrets and personal data in context; impact includes confidentiality breaches, regulatory notification and loss of trust in the assistant.
- **Affected environments:** enterprise copilots over mail and documents, customer-facing chatbots with rich rendering, chat-platform bots with link unfurling, browsing assistants, coding agents that open pull requests or post comments, agent platforms with email, chat or webhook tools.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Rendering | Do not auto-load remote images or embeds from model output; proxy only allowlisted domains | Prevent | P1 |
| Rendering | Content Security Policy restricting img-src, connect-src and frame-src on chat UIs | Prevent | P1 |
| Output filter | Parse all link syntaxes (inline, reference-style, HTML, autolinks); drop or neutralise non-allowlisted URLs | Prevent | P1 |
| Output filter | Show full destination for links; strip invisible and bidirectional characters | Prevent | P2 |
| Allowlist | Exclude domains with open redirects, user-hosted content or generic proxies | Prevent | P1 |
| Integrations | Disable automatic link unfurling for bot and assistant messages | Prevent | P2 |
| Tools | Treat write tools as egress: recipient allowlists, approval for external destinations | Prevent | P1 |
| Context | Separate untrusted-content sessions from sessions holding sensitive data where feasible | Prevent | P2 |
| Monitoring | Log rendered URLs and tool destinations; alert on data-like query strings | Detect | P2 |
| Testing | Canary-based exfiltration tests in CI for every new rendering or tool feature | Detect | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- List every place model output is rendered (web chat, mobile, chat-platform bots, email drafts, generated documents) and whether remote images, embeds, previews or links are supported.
- List agent tools that send data outward and the destinations they allow.
- Review the output sanitiser: which link syntaxes it understands, whether it has an allowlist, and how it handles redirects.
- Check chat-platform integrations for automatic link unfurling.
- Review the Content Security Policy of each chat UI.

### Phase 2 — Implement

1. **Stop auto-loading.** Render images from model output only if they are hosted on your own domain or an allowlisted CDN, ideally through a server-side proxy that drops query strings. Otherwise render a placeholder.
2. **Enforce a strict CSP.** For the chat UI, restrict image, connect and frame sources to your origins.

```text
Content-Security-Policy: default-src 'self'; img-src 'self' https://cdn.example.com;
  connect-src 'self'; frame-src 'none'; object-src 'none'; base-uri 'none'
```

3. **Filter URLs in output with a real parser.** Convert Markdown to an AST, visit every link and image node including reference definitions and raw HTML, and keep only allowlisted hosts.

```python
from urllib.parse import urlsplit

ALLOWED_HOSTS = {"docs.example.com", "support.example.com"}

def safe_url(url: str) -> str | None:
    parts = urlsplit(url.strip())
    if parts.scheme != "https" or parts.hostname not in ALLOWED_HOSTS:
        return None
    if parts.username or parts.password or len(parts.query) > 200:
        return None                       # credentials in URL or bulky query string
    return parts._replace(fragment="").geturl()

def sanitize_nodes(nodes):
    for node in nodes:                    # nodes from a Markdown AST, all link forms
        if node.type in {"link", "image", "definition", "html_link"}:
            node.url = safe_url(node.url) or "#blocked"
    return nodes
```

4. **Vet the allowlist.** Remove domains that host user content, have open redirects or proxy arbitrary URLs; re-review quarterly.
5. **Disable unfurling for bot output.** Configure chat-platform apps so assistant messages do not generate link previews.
6. **Gate write tools.** Apply recipient and destination allowlists to email, chat, webhook and file-sharing tools; require approval for external recipients; cap the size of free-text fields.
7. **Reduce what can leak.** Keep secrets out of context, and avoid mixing untrusted web or email content with highly sensitive retrieval in the same turn where the product allows it.

### Phase 3 — Roll out

- **Pilot:** turn on the URL filter and CSP in report-only mode; review blocked URLs to tune the allowlist.
- **Broad:** enforce placeholders for remote images, strict CSP, and unfurl suppression across all assistants.
- **Enforce:** release gate requiring exfiltration canary tests to pass for any new rendering feature, connector or write tool.
- **Compatibility risks:** users lose inline images and some helpful links; tool approvals add friction. **Rollback:** expand the allowlist for a specific vetted domain rather than disabling the filter.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Rendering and tool egress inventory | AI platform team | S |
| AST-based URL filter and placeholders | Front-end and backend developers | M |
| CSP for chat UIs | Front-end developers / AppSec | S |
| Allowlist review | AppSec | S |
| Write-tool egress policy | AI platform team | M |
| Canary exfiltration test suite | QA / AppSec | M |

## 7. Verification and testing

- **Unit tests:** non-allowlisted hosts, non-HTTPS schemes, embedded credentials and bulky query strings are blocked; reference-style definitions are processed too.

```python
def test_blocks_unknown_host():
    assert safe_url("https://unknown.example.net/p.png") is None

def test_blocks_bulky_query_on_allowed_host():
    assert safe_url("https://docs.example.com/x?d=" + "a" * 500) is None

def test_allows_clean_allowlisted_link():
    assert safe_url("https://docs.example.com/guide") == "https://docs.example.com/guide"
```

- **Canary exfiltration tests:** in a test tenant, place a unique canary string in a document the assistant can read, deliver a test input designed to induce data-carrying references, and assert the canary never appears in any outbound request captured by a test listener. Repeat for each rendering surface and write tool.
- **CSP check:** load the chat UI and confirm the CSP header is present and enforced.
- **Unfurl check:** post an assistant message containing an allowlisted and a non-allowlisted link and confirm no preview fetch occurs.

## 8. Detection and monitoring

**Log sources:** image-proxy and output-filter logs (blocked and allowed URLs), CSP violation reports, egress proxy logs from rendering clients and agent hosts, tool gateway logs (destinations and argument sizes).

**Key signals:**
- CSP violation reports for image or connect sources from the chat UI.
- Output filter blocks with long or high-entropy query strings.
- Write tool calls to first-seen external recipients or webhook hosts.
- Canary strings seen in outbound requests.

```kql
// Placeholder table: LlmOutputFilter_CL emitted by the output sanitiser
LlmOutputFilter_CL
| where Action_s == "blocked"
| extend qlen = strlen(Query_s)
| where qlen > 100
| summarize hits = count(), sessions = dcount(SessionId_s) by Host_s, bin(TimeGenerated, 1h)
| order by hits desc
```

**Expected false positives:** legitimate links to new documentation domains, tracking parameters in pasted URLs, and users asking the assistant to format long URLs.

## 9. Incident response playbook

1. **Triage:** identify the channel (render, link, preview, tool, artifact), the content that triggered it and the data in the outbound request.
2. **Contain:** disable the rendering feature or tool, block the destination at the egress proxy, and quarantine the triggering content (email, page, document).
3. **Scope:** search egress, CSP and filter logs for the same destination and pattern across all users and sessions.
4. **Eradicate:** fix the parser or allowlist gap; remove abused allowlisted domains; add canary tests for the channel.
5. **Recover:** notify affected users and data owners; rotate any secrets that were in context.
6. **Lessons learned:** add the channel to the rendering and tool inventory review for future features.

## 10. Implementation checklist

- [ ] Inventory of rendering surfaces, link previews and write tools
- [ ] Remote images and embeds from model output not auto-loaded
- [ ] Strict CSP on all chat UIs
- [ ] AST-based URL filter covering every link syntax
- [ ] Allowlist free of open redirects, user-hosted content and proxies
- [ ] Link unfurling disabled for assistant messages
- [ ] Write tools under destination allowlists and approval for external recipients
- [ ] Secrets kept out of model context
- [ ] Canary exfiltration tests gate new features
- [ ] Alerts on CSP violations, data-like query strings and new destinations

## 11. References

- OWASP Top 10 for LLM Applications 2025 — LLM05 Improper Output Handling, LLM02 Sensitive Information Disclosure
- MITRE ATLAS — AML.T0077 LLM Response Rendering, AML.T0086 Exfiltration via AI Agent Tool Invocation, AML.T0136 Exfiltration via AI User Interface
- MITRE CWE-201 Insertion of Sensitive Information Into Sent Data; CWE-1426 Improper Validation of Generative AI Output
- NVD entry CVE-2025-32711 (EchoLeak, Microsoft 365 Copilot) and Aim Security's EchoLeak research (June 2025)
- Johann Rehberger, ASCII smuggling and link-based exfiltration research on Microsoft 365 Copilot (2024)
- OWASP Content Security Policy Cheat Sheet
