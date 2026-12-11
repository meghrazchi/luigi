# Shadow AI and data leakage to public AI tools

> **Category:** AI, ML & LLM systems · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Sensitive information disclosure via LLMs](../21-ai-ml-llm/09-sensitive-information-disclosure-via-llms.md), [Shadow IT and unsanctioned SaaS](../28-saas-collaboration/07-shadow-it-and-unsanctioned-saas.md), [Data exfiltration](../15-cryptography-data/07-data-exfiltration.md), [Insider threat](../17-other/03-insider-threat.md), [Malicious browser extensions](../24-browser-client-side/02-malicious-browser-extensions.md), [Cross-border and third-party data sharing leaks](../30-privacy-data/07-cross-border-and-third-party-data-sharing-leaks.md)
> **Standards:** CWE-359 / MITRE ATT&CK T1567 Exfiltration Over Web Service / OWASP Top 10 for LLM Applications 2025 LLM02 Sensitive Information Disclosure

## 1. Summary

Shadow AI is the use of AI tools the organisation has not approved: consumer chatbots, free-tier APIs, AI browser extensions, meeting note-takers and AI features switched on inside existing SaaS. The main risk is well-meaning staff pasting or uploading source code, customer data, contracts or credentials into services whose retention, training and access terms the organisation has not agreed to. Unlike the disclosure paths in [Sensitive information disclosure via LLMs](../21-ai-ml-llm/09-sensitive-information-disclosure-via-llms.md), the organisation does not own the model or the application here, so the only levers are governance, a good sanctioned alternative, and data-loss controls at the endpoint, browser and network edge. The control that matters most is to provide an approved enterprise AI service with contractual no-training terms and SSO, then steer and enforce traffic toward it with DLP that inspects prompts and uploads.

## 2. How the attack works

This is primarily an exposure, not a targeted attack, though it creates opportunities for attackers and for insiders.

In depth:
- **Copy-paste and upload leakage.** Employees paste code to debug it, upload spreadsheets to summarise them, or drop meeting recordings into transcription sites. Depending on the service tier, inputs may be retained, reviewed by humans or used for training. Widely reported 2023 incidents involved engineers pasting confidential source code and meeting notes into a public chatbot, after which several large firms restricted such tools.
- **Personal accounts on approved vendors.** Even where an enterprise tenant exists, staff may use a personal account on the same domain, which falls outside the enterprise agreement, retention settings and audit logs.
- **AI browser extensions and desktop apps.** Extensions that read every page to offer "summarise" or "rewrite" features can access email, CRM and internal apps. Some are later sold or updated to collect data.
- **Embedded AI in sanctioned SaaS.** Vendors enable AI features by default, sometimes sending content to sub-processors. These features bypass procurement review because the parent app was already approved.
- **Meeting bots and note-takers.** Third-party bots join calls via calendar integrations and record, transcribe and store conversations, sometimes auto-joining meetings of other attendees.
- **Shared links and conversation sharing.** Public share links to chatbot conversations have been indexed by search engines, exposing whatever was pasted.
- **Insider and attacker abuse.** A departing employee can launder data through an AI service ("summarise this customer list"). Attackers can also distribute trojanised "AI assistant" apps and extensions that act as infostealers.

Why it matters: generative AI adoption runs far ahead of procurement. Blocking everything drives usage to personal devices, so the realistic goal is visibility, a better approved path, and targeted enforcement on sensitive data.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Employee needs help with code, document or data"] --> B["Opens unsanctioned AI site, app or extension"]
    B --> C["Signs in with personal account"]
    C --> D["Pastes or uploads sensitive content"]
    D --> E["Provider retains or trains on content"]
    E --> F["Data outside contractual and regulatory control"]
    S["Sanctioned enterprise AI with SSO and no-training terms"] -.blocks.-> B
    G["SSE or proxy category controls and coaching page"] -.blocks.-> B
    T["Tenant restrictions, block personal accounts on approved vendors"] -.blocks.-> C
    DLP["Endpoint and browser DLP on paste and upload"] -.blocks.-> D
    EXT["Extension allowlist policy"] -.blocks.-> B
    B --> DIS["CASB discovery of AI app usage"]
    D --> AL["DLP alert on sensitive data to AI domain"]
```

## 4. Threat model

- **Preconditions:** staff can reach consumer AI services from managed or unmanaged devices; no approved alternative of comparable quality exists; DLP does not inspect browser paste or upload to AI domains; browser extensions are unrestricted; SaaS AI features are not reviewed.
- **Assets at risk / impact:** source code and trade secrets, customer and employee personal data (GDPR, HIPAA, contractual obligations), financial and M&A information, credentials pasted with logs or config, meeting content. Impact includes regulatory breach notification, loss of trade-secret status and contract violations.
- **Affected environments:** corporate browsers and endpoints, developer workstations, mobile devices, SaaS tenants with built-in AI features, calendar and conferencing platforms.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Governance | AI acceptable-use policy with data classes allowed per tool tier | Prevent | P1 |
| Enablement | Sanctioned enterprise AI service with SSO, no-training, defined retention, audit logs | Prevent | P1 |
| Discovery | CASB / SSE discovery of generative AI apps from proxy and DNS logs | Detect | P1 |
| Network | Category-based block or coach page for unsanctioned AI; allow sanctioned tenant | Prevent | P1 |
| Data | Endpoint and browser DLP for paste, upload and form submission to AI domains | Prevent/Detect | P1 |
| Identity | Restrict sign-in on approved vendors to the corporate tenant | Prevent | P2 |
| Browser | Extension allowlist; block unreviewed AI extensions | Prevent | P2 |
| SaaS | Review and configure embedded AI features and meeting-bot integrations | Prevent | P2 |
| Procurement | AI vendor risk assessment covering retention, training, sub-processors and region | Prevent | P2 |
| Awareness | Just-in-time coaching and training with concrete examples | Prevent | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Pull 30–90 days of proxy, DNS and SSE logs and classify generative AI destinations (most SSE and CASB products ship a generative AI app category). Rank by users, upload volume and business unit.
- List AI browser extensions installed across the fleet using browser management reports.
- Review sanctioned SaaS tenants for AI features enabled by default and for third-party meeting bots connected through calendar or OAuth consent.
- Survey teams on what they use AI for; this defines what the sanctioned service must do.
- Map data classification labels to allowed AI tiers (for example public data to any approved tool, confidential only to enterprise tenant, restricted never).

### Phase 2 — Implement

1. **Publish an AI use policy and a tool register.** State approved tools, allowed data classes, prohibited uses, how to request a new tool, and that personal accounts must not be used for work data.
2. **Deploy a sanctioned alternative.** Contract an enterprise AI service or host an internal gateway to approved model APIs, with SSO, zero or limited retention, no training on inputs, audit logs and regional data residency where required.
3. **Discover and control at the edge.** In the SSE or proxy, block high-risk unsanctioned AI apps, show a coaching page that links to the approved tool for others, and allow only the corporate tenant of approved vendors where the vendor supports tenant restriction headers or SSO enforcement.
4. **Enforce browser extension policy.** Block all extensions by default and allow reviewed ones (Chrome and Edge enterprise policy).

```json
{
  "ExtensionInstallBlocklist": ["*"],
  "ExtensionInstallAllowlist": [
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
  ],
  "BlockExternalExtensions": true
}
```

5. **Apply DLP to AI destinations.** Use endpoint or browser DLP (for example Microsoft Purview Endpoint DLP with a sensitive service domain group for AI sites, or the SSE vendor's inline DLP) to block or warn on paste and upload of labelled or pattern-matched content: source code, customer identifiers, secrets.
6. **Add a lightweight pre-send check in the sanctioned gateway.** Redact secrets and high-risk identifiers before prompts leave for the provider.

```python
import re
SECRET_PATTERNS = [
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),                    # AWS access key ID
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"\bghp_[A-Za-z0-9]{36}\b"),                 # GitHub classic PAT
]

def gate_prompt(text: str, user) -> str:
    for rx in SECRET_PATTERNS:
        if rx.search(text):
            audit("ai_prompt_secret_blocked", user=user.id, rule=rx.pattern)
            raise PromptBlocked("Remove credentials before sending to AI tools.")
    return text
```

7. **Govern embedded AI and meeting bots.** Turn off or scope vendor AI features until reviewed; restrict user OAuth consent for apps requesting calendar and meeting access; require admin approval for note-taker integrations.
8. **Train with examples.** Short, role-specific guidance: what developers, sales and HR may and may not paste, and where the approved tool is.

### Phase 3 — Roll out

- **Pilot:** monitor-only DLP and coaching pages for one department; measure top blocked destinations and false positives; confirm the sanctioned tool covers the main use cases.
- **Broad:** expand coaching to all users; enforce extension allowlist; block the riskiest unsanctioned apps.
- **Enforce:** block paste and upload of restricted data to any AI destination except the sanctioned tenant; review exceptions quarterly.
- **Compatibility risks:** over-blocking drives usage to personal phones; some legitimate SaaS features call AI endpoints; extension allowlists break niche workflows. **Rollback:** switch DLP rules from block to warn per policy; keep discovery running.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| AI use policy and tool register | CISO office / legal / privacy | S |
| Sanctioned AI service and contracts | IT / procurement / AI platform | L |
| SSE discovery and category rules | Network security | M |
| Endpoint and browser DLP rules | Data protection team | M |
| Extension allowlist | Endpoint management | S |
| SaaS AI feature and meeting-bot review | SaaS owners / identity team | M |
| Awareness content | Security awareness team | S |

## 7. Verification and testing

- **Discovery check:** confirm the CASB or SSE report lists known AI destinations used in a controlled test from a pilot device.
- **DLP tests:** from a test endpoint, paste a synthetic document carrying a test classification label and synthetic identifiers into an unsanctioned AI site; verify block or warn and an alert. Repeat for file upload.
- **Tenant restriction test:** attempt sign-in with a personal test account to an approved vendor from a managed device; verify it is blocked.
- **Extension policy:** verify via `chrome://policy` or `edge://policy` that the blocklist and allowlist are applied, and that installing an unlisted extension fails.
- **Gateway unit test:** `gate_prompt` raises on each secret pattern and passes clean text.
- **Contract check:** confirm in the vendor admin console that training on customer data is disabled and retention matches the agreement.

## 8. Detection and monitoring

**Log sources:** SSE or secure web gateway logs, DNS logs, CASB app discovery, endpoint DLP events, browser management reports, SaaS audit logs for OAuth consents, sanctioned AI gateway audit logs.

**Key signals:**
- Large uploads or high POST volume to generative AI domains outside the sanctioned tenant.
- DLP matches for source code, secrets or labelled documents going to AI destinations.
- New AI apps appearing in discovery with many users.
- OAuth consent to AI note-taker or assistant apps.
- A single user's AI upload volume spiking before resignation (insider indicator, coordinate with HR process).

```spl
index=proxy category="Generative AI" http_method=POST
| eval sanctioned=if(match(dest_host, "^(ai\.corp\.example\.com)$"), 1, 0)
| where sanctioned=0
| stats sum(bytes_out) AS bytes_out count AS requests dc(dest_host) AS apps BY user
| where bytes_out > 5000000
| sort - bytes_out
```

**Expected false positives:** telemetry and autosave requests to AI sites, approved research teams testing models, public marketing content, sanctioned SaaS features that call AI endpoints.

## 9. Incident response playbook

1. **Triage:** identify the user, destination, account type (corporate or personal) and what was submitted, using DLP evidence and proxy logs.
2. **Contain:** if credentials were included, revoke and rotate them immediately; block the destination or personal-account sign-in; delete public share links.
3. **Request deletion:** ask the user to delete the conversation and, where supported, file a deletion request with the provider; record the provider's retention terms.
4. **Assess impact:** determine data classes and subjects involved; involve privacy and legal for notification decisions and contractual obligations.
5. **Recover:** give the user access to the sanctioned tool; tune DLP rules that missed the event.
6. **Lessons learned:** treat repeated events as a signal that the sanctioned service lacks a needed capability, not only as a training issue; update the tool register.

## 10. Implementation checklist

- [ ] AI acceptable-use policy and approved tool register published
- [ ] Sanctioned enterprise AI service with SSO, no-training and defined retention
- [ ] Generative AI app discovery running in CASB or SSE
- [ ] Coaching page or block for unsanctioned AI destinations
- [ ] Personal-account sign-in to approved vendors restricted on managed devices
- [ ] Endpoint or browser DLP for paste and upload to AI domains
- [ ] Secret and identifier gate in the sanctioned AI gateway
- [ ] Browser extension allowlist enforced
- [ ] Embedded SaaS AI features and meeting bots reviewed and scoped
- [ ] Admin approval required for AI app OAuth consent
- [ ] Alerts for large uploads and DLP matches to AI destinations
- [ ] IR runbook covers credential rotation and provider deletion requests

## 11. References

- OWASP Top 10 for LLM Applications 2025 — LLM02 Sensitive Information Disclosure
- OWASP LLM AI Cybersecurity and Governance Checklist
- NIST AI 600-1 — Artificial Intelligence Risk Management Framework: Generative AI Profile
- NIST AI RMF 1.0 — Govern function
- ISO/IEC 42001 Artificial intelligence management system
- MITRE ATT&CK T1567 Exfiltration Over Web Service
- Microsoft Purview Endpoint DLP documentation (sensitive service domains); Microsoft Defender for Cloud Apps generative AI app discovery
- Google Chrome Enterprise policy list (ExtensionInstallBlocklist, ExtensionInstallAllowlist)
