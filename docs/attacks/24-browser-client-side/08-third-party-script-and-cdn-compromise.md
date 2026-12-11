# Third-party script and CDN compromise

> **Category:** Browser & client-side · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Web skimming (Magecart)](../24-browser-client-side/01-web-skimming-magecart.md), [Supply chain dependency attack](../14-cloud-container/08-supply-chain-dependency-attack.md), [Repository and package takeover (repojacking)](../23-supply-chain-cicd/08-repository-and-package-takeover-repojacking.md), [Subdomain takeover](../25-dns-domain/01-subdomain-takeover.md), [Expired domain reuse](../25-dns-domain/06-expired-domain-reuse.md), [Exposed storage bucket](../14-cloud-container/01-exposed-storage-bucket.md)
> **Standards:** CWE-829 Inclusion of Functionality from Untrusted Control Sphere / CWE-494 Download of Code Without Integrity Check / MITRE ATT&CK T1195 Supply Chain Compromise / OWASP Top 10 2021 A08

## 1. Summary

Most websites load JavaScript from third parties — analytics, tag managers, chat widgets, consent banners, A/B testing, ad tech and public CDNs — and every one of those scripts runs with full access to the page, its DOM and the user's session. If the provider, its CDN, a storage bucket or the domain serving the script is compromised or changes hands, malicious code is delivered to every site that includes it. The control that matters most is treating third-party scripts as dependencies: minimize them, pin and verify them (self-hosting or Subresource Integrity), confine them with Content Security Policy or sandboxed iframes, and monitor them for change.

## 2. How the attack works

The browser fetches whatever the script URL returns at load time, and executes it in the including page's origin.

In depth:
- **Provider compromise.** Attackers breach the vendor's build system or CDN account and modify the hosted file; all customers receive it on the next page load.
- **Ownership change.** A popular free CDN or library domain is sold, and the new owner serves modified code (for example injecting redirects or ads on mobile users), as seen in a widely reported 2024 incident involving a polyfill service.
- **Storage and DNS weaknesses.** A world-writable bucket behind a CDN, an expired domain still referenced by script tags, or a dangling CNAME let an attacker serve content from a trusted URL.
- **Tag manager abuse.** Compromised tag-manager accounts allow publishing arbitrary scripts without touching the site's code repository.
- **Fourth parties.** Third-party scripts load further scripts dynamically, extending trust to parties the site owner never reviewed.

It matters because one compromised provider can affect thousands of sites simultaneously, and because evergreen script URLs ("latest") mean the site owner never sees what changed.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Provider, CDN, bucket or domain compromised"] --> B["Hosted script modified"]
    B --> C["Site loads script by URL"]
    C --> D["Script runs in site origin"]
    D --> E["Data theft, redirects or malware delivery"]
    P1["Vendor due diligence and minimization"] -.blocks.-> A
    P2["Self-host pinned versions or SRI hashes"] -.blocks.-> C
    P3["CSP host allowlist and strict-dynamic"] -.blocks.-> D
    P4["Sandboxed iframes for widgets"] -.blocks.-> E
    P5["Tag manager MFA and change approval"] -.blocks.-> B
    C --> D1["Script hash change monitoring"]
    E --> D2["CSP violation reports"]
```

## 4. Threat model

- **Preconditions:** pages include scripts from external hosts without integrity pinning; scripts are loaded in the main document origin; CSP is absent or permissive; tag-manager or CDN accounts lack strong access control.
- **Assets at risk / impact:** user credentials, payment data, session tokens, personal data typed into forms; site integrity (defacement, malicious redirects, cryptomining); regulatory exposure (PCI DSS 6.4.3, privacy laws).
- **Affected environments:** marketing sites, e-commerce, SaaS front ends, internal portals that use public CDNs, single-page apps, CMS plugins that inject vendor tags.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Governance | Third-party script inventory, owner and business justification | Prevent | P1 |
| Build | Self-host vetted library versions via package manager and lockfile | Prevent | P1 |
| Browser | Subresource Integrity for remaining static external scripts | Prevent | P1 |
| Browser | CSP `script-src` with nonces/`strict-dynamic` and `connect-src` allowlist | Prevent | P1 |
| Architecture | Run widgets in sandboxed cross-origin iframes | Prevent | P2 |
| Accounts | MFA, least privilege and approval workflows on tag manager and CDN accounts | Prevent | P1 |
| DNS/Cloud | Monitor referenced domains and buckets for expiry and takeover | Prevent | P2 |
| Monitoring | Synthetic crawl hashing loaded scripts; CSP reporting | Detect | P1 |
| Response | Kill-switch to remove a vendor tag quickly | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Crawl key pages with a headless browser and record every script URL, including those loaded dynamically by other scripts.
- For each, note vendor, purpose, pages, data access, whether the URL is versioned and whether SRI is used.
- Review tag-manager containers: who can publish, whether MFA and approvals are enabled.
- Check domains and buckets referenced in script tags for ownership and expiry.

### Phase 2 — Implement

1. **Minimize.** Remove unused tags and restrict vendors to the pages that need them; keep them off login and payment pages where possible.
2. **Self-host libraries.** Install public libraries through the package manager with a lockfile and serve them from your own origin, so updates go through code review and dependency scanning.
3. **SRI for remaining static external files.**

```bash
# Compute an SRI hash for a reviewed file
curl -s https://cdn.example.net/lib/1.8.2/lib.min.js \
  | openssl dgst -sha384 -binary | openssl base64 -A
```

```html
<script src="https://cdn.example.net/lib/1.8.2/lib.min.js"
        integrity="sha384-REPLACE_WITH_COMPUTED_HASH"
        crossorigin="anonymous"></script>
```

4. **CSP confinement.** Combine nonces with `strict-dynamic` for scripts, and keep `connect-src`, `img-src` and `form-action` tight to limit exfiltration if a script is compromised. There is no standard CSP directive that forces SRI on every script, so pair CSP with the inventory check in CI.
5. **Sandbox widgets.** Load chat, video and social widgets from their own origin in an iframe with a minimal `sandbox` token list and an `allow` attribute limited to what is needed.

```html
<iframe src="https://widget.vendor.example/embed?id=123"
        sandbox="allow-scripts allow-popups"
        allow="clipboard-write"
        referrerpolicy="strict-origin-when-cross-origin"
        loading="lazy"></iframe>
```

6. **Lock down tag management.** Enforce SSO with MFA, separate publish rights from edit rights, require approval for new custom HTML tags, and enable the platform's built-in tag allowlists where available.
7. **Contracts.** Require vendors to notify you of security incidents and ownership changes, and to support versioned URLs.
8. **Kill-switch.** Load optional vendors through a server-side config flag so a tag can be removed without a full deployment.

### Phase 3 — Roll out

- **Pilot:** self-host and SRI-pin libraries on one property; CSP in report-only.
- **Broad:** apply to all properties; move widgets to iframes.
- **Enforce:** CI check fails when a new external script appears without inventory entry and SRI or nonce.
- **Compatibility risks:** vendors that update files in place break SRI; agree on versioned URLs or self-host. **Rollback:** CSP to report-only via config; kill-switch individual vendors.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Script inventory and minimization | AppSec / marketing technology | M |
| Self-hosting and SRI | Frontend developers | M |
| CSP rollout | Frontend developers / AppSec | M |
| Tag manager hardening | Marketing technology / identity | S |
| Monitoring crawl and alerts | Security operations | M |

## 7. Verification and testing

- **SRI enforcement:** in a test environment, serve a modified copy of a pinned file and confirm the browser refuses to execute it (console integrity error).
- **Inventory check in CI:** a headless crawl lists loaded scripts; compare to the approved list and fail on differences.

```javascript
// Playwright snippet: collect script URLs loaded by a page
const { chromium } = require("playwright");
(async () => {
  const browser = await chromium.launch();
  const page = await browser.newPage();
  const urls = new Set();
  page.on("request", (r) => { if (r.resourceType() === "script") urls.add(r.url()); });
  await page.goto(process.env.TARGET_URL, { waitUntil: "networkidle" });
  console.log(JSON.stringify([...urls].sort(), null, 2));
  await browser.close();
})();
```

- **CSP:** confirm enforcement headers and absence of wildcard script hosts.
- **Tag manager:** audit that all publishers have MFA and that approval workflows are on.

## 8. Detection and monitoring

**Log sources:** CSP violation reports, synthetic crawl results, tag-manager change logs, CDN and bucket access logs, domain expiry and certificate transparency monitoring.

**Key signals:**
- Hash change in a third-party script outside the vendor's announced release.
- New script hosts appearing in crawls or CSP reports.
- Tag-manager publications of custom HTML tags outside change windows.

```kql
// ScriptInventory is a placeholder table written by the scheduled crawl job
ScriptInventory
| where TimeGenerated > ago(7d)
| summarize Hashes = dcount(Sha384), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated)
    by ScriptUrl, Page
| where Hashes > 1
```

**Expected false positives:** vendors that legitimately update unversioned files, A/B testing variants, geography-specific bundles.

## 9. Incident response playbook

1. **Triage:** confirm the malicious change by retrieving the script from multiple locations; determine first-seen time and affected pages.
2. **Contain:** use the kill-switch or remove the tag; block the host in CSP; notify the vendor.
3. **Scope:** identify users who loaded affected pages during the window and what data the script could access.
4. **Eradicate:** switch to a self-hosted, reviewed version or a different vendor; fix the root cause if it was your tag-manager account, bucket or domain.
5. **Recover:** rotate any secrets exposed in the page, reset sessions if tokens were reachable, and meet breach-notification obligations.
6. **Lessons learned:** extend SRI and self-hosting, and add the vendor to contractual security review.

## 10. Implementation checklist

- [ ] Inventory of all third-party and fourth-party scripts with owners
- [ ] Unused vendor tags removed; vendors kept off login and payment pages
- [ ] Public libraries self-hosted via package manager and lockfile
- [ ] SRI on all remaining static external scripts
- [ ] CSP with nonces, `strict-dynamic` and tight `connect-src` enforced
- [ ] Widgets isolated in sandboxed iframes
- [ ] Tag manager requires MFA and approval for custom code
- [ ] Referenced domains and buckets monitored for expiry and takeover
- [ ] Scheduled crawl hashes scripts and alerts on change
- [ ] Kill-switch for vendor tags tested

## 11. References

- OWASP Third Party JavaScript Management Cheat Sheet
- W3C Subresource Integrity specification
- W3C Content Security Policy Level 3
- PCI DSS v4.0 — Requirement 6.4.3 payment page scripts
- CISA and NIST guidance on software supply chain security (NIST SP 800-161 Rev. 1)
- MITRE ATT&CK T1195 Supply Chain Compromise
- MDN Web Docs — iframe sandbox attribute
