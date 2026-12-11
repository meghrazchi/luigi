# Browser fingerprinting and tracking

> **Category:** Privacy & data protection · **Part:** Part III — Specialized domains · **Severity:** Medium · **Related:** [Third-party script and CDN compromise](../24-browser-client-side/08-third-party-script-and-cdn-compromise.md), [Cross-site leaks (XS-Leaks)](../24-browser-client-side/05-cross-site-leaks-xs-leaks.md), [Malicious browser extensions](../24-browser-client-side/02-malicious-browser-extensions.md), [Cross-border and third-party data sharing leaks](../30-privacy-data/07-cross-border-and-third-party-data-sharing-leaks.md), [Spyware](../11-malware-endpoint/06-spyware.md)
> **Standards:** CWE-359

## 1. Summary

Browser fingerprinting and tracking means identifying and following a person across sites and sessions using cookies, storage, tracking pixels, or a fingerprint built from browser and device characteristics that survives cookie clearing. For an organization the risk is twofold: its own websites may leak visitor data to third-party trackers without a lawful basis, and its employees' browsing can be profiled by outside parties. The control that matters most is governing what runs on your pages: an inventory of third-party tags, a consent management platform that blocks non-essential trackers until consent, and a Content Security Policy that limits where scripts can load and send data. For staff, managed browsers with tracking protection reduce exposure.

## 2. How the attack works

Tracking ties browsing activity to a persistent identifier. Third-party cookies set by an embedded domain were the historical mechanism; as browsers restrict them, trackers move to techniques that do not need stored identifiers.

In depth:
- **Third-party cookies and pixels.** Ad, analytics and social widgets embedded on many sites read the same cookie, building a cross-site browsing history. Pixels in emails reveal when and where a message was opened.
- **Active fingerprinting.** Scripts query attributes such as canvas and WebGL rendering output, installed fonts, audio stack behavior, screen size, time zone, language, hardware concurrency and user-agent client hints, and hash them into an identifier that is often unique among millions of browsers.
- **Passive fingerprinting.** Servers observe HTTP header order, TLS client hello characteristics and IP address without running script.
- **Bounce tracking and link decoration.** Identifiers are passed in URL parameters or via redirects through a tracker domain to evade cookie partitioning.
- **CNAME cloaking.** A tracker is served from a first-party subdomain that is a DNS alias to the vendor, so its cookies look first-party; this can also expose first-party session cookies scoped to the parent domain.
- **Server-side tracking and data brokers.** Collected events are joined with offline data and identity graphs and sold.
- **Session replay and form capture.** Some third-party scripts record keystrokes and page content, sometimes capturing personal data typed before submission.

Why it matters: regulators treat cookie and fingerprint identifiers as personal data. The ePrivacy Directive Article 5(3) requires consent for storing or reading information on a device except where strictly necessary, and data protection authorities have stated this covers fingerprinting. Tracking pixels on healthcare and tax sites have led to enforcement and litigation when they sent sensitive data to ad platforms.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Visitor loads site with third-party tags"] --> B["Tracker script runs in page"]
    B --> C["Collects cookies, fingerprint attributes and page data"]
    C --> D["Sends events to tracker endpoints"]
    D --> E["Profile joined across sites and sold"]
    T["Tag inventory and approval"] -.blocks.-> A
    CMP["Consent platform blocks tags until consent"] -.blocks.-> B
    CSP["CSP script-src and connect-src allowlists"] -.blocks.-> D
    DM["Data minimization in tag configuration"] -.blocks.-> C
    BR["Managed browser tracking protection for staff"] -.blocks.-> C
    D --> D1["Client-side monitoring of outbound requests"]
    B --> D2["CSP violation reports"]
```

## 4. Threat model

- **Preconditions:** third-party scripts, pixels or SDKs run on the organization's pages or apps; consent is not enforced technically; CSP is absent or permissive; employees use unmanaged browsers.
- **Assets at risk / impact:** visitor browsing behavior, identifiers, health or financial context inferred from page URLs, form contents; regulatory fines and litigation; employee profiling that aids targeted phishing.
- **Affected environments:** public websites, logged-in portals, mobile apps with ad and analytics SDKs, marketing email, employee browsers.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Governance | Inventory and approval process for every third-party tag and SDK | Prevent | P1 |
| Consent | Consent management platform with prior blocking | Prevent | P1 |
| Browser policy | CSP `script-src` and `connect-src` allowlists | Prevent | P1 |
| Data | No tags on authenticated, health, finance or checkout pages unless reviewed | Prevent | P1 |
| Data | Strip personal data and sensitive URLs from analytics events | Prevent | P2 |
| DNS | Avoid CNAME-cloaked trackers on cookie-bearing domains | Prevent | P2 |
| Endpoint | Managed browser with tracking protection and extension control | Prevent | P2 |
| Email | Block remote images by default in mail clients | Prevent | P3 |
| Monitoring | Client-side script and network monitoring, CSP reports | Detect | P2 |
| Response | Tag removal and regulator notification playbook | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Crawl the website with a headless browser in a clean profile and record every third-party domain contacted, cookie set and script loaded, both before and after consent.
- Export tag manager containers and list every tag, trigger and the data sent.
- Check whether trackers fire on login, account, checkout, health or support pages.
- Look for CNAME records on subdomains pointing to analytics or ad vendors.
- Review mobile apps for embedded advertising and analytics SDKs and their data collection.
- Check employee browser management: is tracking protection set, are extensions controlled?

### Phase 2 — Implement

1. **Tag governance.** Require privacy and security review for any new tag; record purpose, data collected, vendor and legal basis in the record of processing.
2. **Consent with prior blocking.** Configure the CMP so non-essential tags load only after an affirmative choice; reject must be as easy as accept. Use the tag manager's consent mode so tags check consent state before firing.
3. **Content Security Policy.** Restrict scripts and outbound connections to approved origins; collect violation reports.

```http
Content-Security-Policy: default-src 'self';
  script-src 'self' 'nonce-{random}' https://cmp.example-vendor.com;
  connect-src 'self' https://analytics.example.com;
  img-src 'self' data:;
  frame-ancestors 'none';
  report-to csp-endpoint
```

4. **Keep tags off sensitive pages.** Exclude authenticated and sensitive paths from tag manager triggers; never put personal data or search terms in page URLs that analytics captures.
5. **Minimize event data.** Disable features that send form contents or full URLs with query strings; truncate IP addresses where the analytics product supports it; mask all inputs in session replay tools by default.
6. **Prefer first-party, privacy-preserving analytics** hosted on infrastructure you control where possible.
7. **Avoid CNAME cloaking** on domains that carry session cookies; scope session cookies to the exact host (no `Domain` attribute) and set `SameSite` and `Secure`.
8. **Managed browsers for staff.** Enable built-in tracking protection via policy and restrict extensions to an allowlist.

```json
{
  "BlockThirdPartyCookies": true,
  "ExtensionInstallBlocklist": ["*"],
  "ExtensionInstallAllowlist": ["<approved-extension-id>"]
}
```

This is a Chrome enterprise policy excerpt; Firefox offers `EnableTrackingProtection` in its `policies.json`, and Edge has `TrackingPrevention`.

9. **Email.** Configure mail clients to not load remote images automatically, which blocks most open-tracking pixels.

### Phase 3 — Roll out

- **Pilot:** deploy CSP in `Content-Security-Policy-Report-Only` mode and the CMP on one site; review reports and marketing impact.
- **Broad:** enforce CSP and CMP across all sites; remove unused or unreviewed tags.
- **Enforce:** block publication of tag manager changes without review (workspace approvals).
- **Compatibility risks:** CSP can break legitimate widgets; consent reduces analytics coverage; browser policies may break sites relying on third-party cookies for SSO. **Rollback:** revert CSP to report-only; per-site cookie exceptions in browser policy.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Tag inventory and approval workflow | Marketing ops with privacy office | M |
| CMP configuration and consent mode | Web team | M |
| CSP rollout | Web / AppSec | M |
| Sensitive page exclusion and data minimization | Web team | S |
| Managed browser policy | Endpoint engineering | S |
| Client-side monitoring | AppSec | M |

## 7. Verification and testing

- **Pre-consent crawl:** an automated job loads key pages in a clean browser, declines consent, and fails if any non-essential third-party request or cookie appears.
- **CSP check:** response headers on every page contain the enforced policy; a CI test asserts the header.
- **Sensitive page check:** confirm no third-party requests on login, account and checkout pages.
- **Browser policy:** `chrome://policy` or `about:policies` on a managed device shows the policies applied.

```python
def test_no_trackers_before_consent(page):
    hosts = set()
    page.on("request", lambda r: hosts.add(urlparse(r.url).hostname))
    page.goto("https://www.example.com/")
    assert hosts <= ALLOWED_FIRST_PARTY_HOSTS
```

## 8. Detection and monitoring

**Log sources:** CSP violation reports, client-side monitoring product, tag manager change history, web proxy logs for staff, scheduled crawl results.

**Key signals:**
- New third-party domain appearing in crawl results or CSP reports.
- Tag manager publish without an approval ticket.
- Requests carrying email addresses or form values to third-party endpoints.

```kql
// Placeholder table: CspReports
CspReports
| where TimeGenerated > ago(24h)
| extend Blocked = tostring(parse_url(BlockedUri).Host)
| where Blocked !in ("analytics.example.com", "cmp.example-vendor.com")
| summarize Count=count(), Pages=make_set(DocumentUri, 10) by Blocked, ViolatedDirective
| order by Count desc
```

**Expected false positives:** browser extensions injecting scripts (they produce CSP reports), A/B testing tools, approved vendors on new subdomains.

## 9. Incident response playbook

1. **Triage:** identify the tag or SDK, which pages it ran on, since when, and what data it sent (reproduce in a test browser).
2. **Contain:** pause the tag in the tag manager, block the domain in CSP, release an app update removing the SDK.
3. **Scope:** estimate affected visitors and data categories, including sensitive inferences from URLs.
4. **Eradicate:** request deletion from the vendor under the contract; remove the integration permanently if it lacked a lawful basis.
5. **Recover:** assess notification duties with legal; update privacy notices and consent records.
6. **Lessons learned:** add the vendor to the blocklist, tighten tag approval, extend crawl coverage.

## 10. Implementation checklist

- [ ] Inventory of every third-party tag, pixel and SDK with purpose and legal basis
- [ ] Tag manager changes require approval
- [ ] CMP blocks non-essential tags until consent, reject as easy as accept
- [ ] CSP with `script-src` and `connect-src` allowlists enforced
- [ ] No third-party tags on authenticated or sensitive pages
- [ ] Session replay masks all inputs and analytics excludes personal data
- [ ] Session cookies host-only and not exposed to CNAME-cloaked trackers
- [ ] Managed browsers with tracking protection and extension allowlist
- [ ] Remote images blocked by default in mail clients
- [ ] Scheduled pre-consent crawl in CI
- [ ] CSP violation report monitoring
- [ ] Tracker incident playbook with vendor deletion requests

## 11. References

- ePrivacy Directive 2002/58/EC Article 5(3)
- European Data Protection Board Guidelines 2/2023 on the technical scope of Art. 5(3) of the ePrivacy Directive
- GDPR Article 6 (lawful basis) and Article 7 (conditions for consent)
- OWASP Top 10 Privacy Risks
- W3C Content Security Policy Level 3
- W3C Mitigating Browser Fingerprinting in Web Specifications
- Chrome Enterprise policy list, Mozilla Firefox enterprise policies documentation
- MITRE CWE-359: Exposure of Private Personal Information to an Unauthorized Actor
