# Web skimming (Magecart)

> **Category:** Browser & client-side · **Part:** Part III — Specialized domains · **Severity:** Critical · **Related:** [Third-party script and CDN compromise](../24-browser-client-side/08-third-party-script-and-cdn-compromise.md), [Stored XSS](../08-web-application/04-stored-xss.md), [Supply chain dependency attack](../14-cloud-container/08-supply-chain-dependency-attack.md), [Card testing and payment fraud](../29-business-logic-fraud/03-card-testing-and-payment-fraud.md), [Data exfiltration](../15-cryptography-data/07-data-exfiltration.md)
> **Standards:** CWE-829 / OWASP Top 10 2021 A08 Software and Data Integrity Failures / PCI DSS v4.0 requirements 6.4.3 and 11.6.1

## 1. Summary

Web skimming (often called Magecart, after the loose group of crews that popularized it) is the injection of malicious JavaScript into checkout or login pages so that card numbers, credentials and personal data are copied from the browser to an attacker-controlled server as the customer types. Because the theft happens inside the victim's browser, server logs, TLS and payment-gateway controls see nothing unusual. The control that matters most is removing card entry from your own page (hosted payment fields or iframes from the payment provider) combined with a strict script inventory, Content Security Policy and change detection on payment pages, as PCI DSS v4.0 now requires.

## 2. How the attack works

The attacker gets JavaScript to run on a page where sensitive data is entered, then reads form fields and sends the values out of the browser.

In depth:
- **First-party injection.** Attackers compromise the e-commerce platform itself — an unpatched CMS or shop extension, stolen admin credentials, or a writable web root — and append skimmer code to a theme file, a database-stored footer script or a bundled JavaScript asset.
- **Third-party and supply-chain injection.** Instead of the merchant, attackers compromise a script the merchant loads: an analytics tag, chat widget, A/B testing library or a CDN bucket. One compromise reaches every site that includes the script. See [Third-party script and CDN compromise](../24-browser-client-side/08-third-party-script-and-cdn-compromise.md).
- **Collection and exfiltration.** The skimmer listens to form events or the submit action, serializes field values and sends them via an image request, `fetch`, WebSocket or a lookalike domain designed to resemble a legitimate analytics endpoint.
- **Fake payment forms.** Where the real checkout uses a provider-hosted iframe, some skimmers overlay or inject a counterfeit card form, collect the data, show an error, then reveal the real form.
- **Evasion.** Code is obfuscated, loaded only on checkout URLs, skipped when developer tools are open or for admin sessions, and sometimes hidden inside image files, favicons or tag-manager configurations, which makes it hard to spot by browsing the site.

It matters because a single injected line can silently harvest every card used on a site for months; large public incidents (airline, ticketing and retail breaches) led to major regulatory fines and to PCI DSS v4.0 adding explicit payment-page script controls (6.4.3 script inventory and authorization, 11.6.1 change and tamper detection).

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker gains write access to site or a third-party script"] --> B["Skimmer code added to checkout page"]
    B --> C["Customer loads page and script executes"]
    C --> D["Script reads card and form fields"]
    D --> E["Data sent to attacker domain"]
    E --> F["Cards sold or used for fraud"]
    P1["Patching, admin MFA, file integrity monitoring"] -.blocks.-> A
    P2["Script inventory, SRI, self-hosting, change approval"] -.blocks.-> B
    P3["Hosted payment fields in provider iframe"] -.blocks.-> D
    P4["CSP script-src and connect-src allowlists"] -.blocks.-> E
    C --> D1["Payment-page change detection alerts"]
    E --> D2["CSP violation reports to unknown hosts"]
    F --> D3["Card brand common point of purchase notice"]
```

## 4. Threat model

- **Preconditions:** the attacker can modify code served on a page where sensitive data is typed — via the platform, a build pipeline, a storage bucket or a third-party script provider — and the page has no effective CSP or integrity checks that would stop unapproved code or outbound connections.
- **Assets at risk / impact:** payment card data (PAN, expiry, CVV), billing addresses, credentials and session tokens; PCI DSS non-compliance and fines, card-brand assessments, breach-notification costs, chargebacks and reputational damage.
- **Affected environments:** e-commerce platforms (Magento/Adobe Commerce, WooCommerce, PrestaShop, custom shops), SaaS storefronts with custom script injection, single-page apps that render their own card forms, login and account pages, any page using tag managers.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Architecture | Provider-hosted payment fields or redirect so card data never touches your DOM | Prevent | P1 |
| Platform | Patch CMS/extensions, MFA on admin, restrict admin by IP | Prevent | P1 |
| Browser | Strict CSP: nonce-based `script-src`, tight `connect-src`, `form-action` | Prevent | P1 |
| Browser | Subresource Integrity on static third-party scripts | Prevent | P2 |
| Governance | Payment-page script inventory with business justification (PCI 6.4.3) | Prevent | P1 |
| Build | Immutable, signed deployments; read-only web root at runtime | Prevent | P2 |
| Monitoring | Payment-page change and tamper detection (PCI 11.6.1), CSP reporting | Detect | P1 |
| Monitoring | File integrity monitoring on web root and DB-stored script fields | Detect | P2 |
| Response | Skimmer removal and forensic playbook with PCI forensic investigator contact | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Map every page where card, credential or PII data is entered, and record whether card fields are provider-hosted iframes, redirects or your own inputs.
- Build a script inventory per payment page: first-party bundles, third-party tags, tag-manager containers and any inline scripts. Record owner, purpose and whether it is needed on that page.
- Review where scripts can be changed: theme files, CMS "custom HTML/footer" settings stored in the database, tag-manager accounts, storage buckets serving assets.
- Check existing headers (`Content-Security-Policy`, `Content-Security-Policy-Report-Only`) and whether any reports are collected.
- Check platform patch level and admin account hygiene (MFA, stale accounts, API keys of extensions).

### Phase 2 — Implement

1. **Remove card data from your DOM.** Use the payment provider's hosted fields, embedded iframe or full redirect, so a script on your page cannot read card inputs. Note that PCI DSS v4.0 still expects script controls on the page that embeds the iframe.
2. **Deploy a strict CSP on payment pages.** Start in report-only, then enforce. Use per-response nonces and `strict-dynamic`, and restrict where data can be sent.

```http
Content-Security-Policy: default-src 'self';
  script-src 'nonce-{RANDOM}' 'strict-dynamic';
  connect-src 'self' https://api.payments.example;
  frame-src https://js.payments.example;
  form-action 'self' https://pay.payments.example;
  img-src 'self' data:;
  object-src 'none'; base-uri 'none';
  report-to csp-endpoint
Reporting-Endpoints: csp-endpoint="https://csp-reports.example.com/r"
```

3. **Generate nonces server-side per response** and never reuse them.

```python
import secrets
from flask import g, make_response, render_template

@app.before_request
def set_nonce():
    g.csp_nonce = secrets.token_urlsafe(16)

@app.after_request
def add_csp(resp):
    resp.headers["Content-Security-Policy"] = (
        f"script-src 'nonce-{g.csp_nonce}' 'strict-dynamic'; "
        "object-src 'none'; base-uri 'none'; "
        "connect-src 'self' https://api.payments.example"
    )
    return resp
```

4. **Pin static third-party scripts with SRI** (or self-host a reviewed copy).

```html
<script src="https://cdn.example.net/lib/widget-4.2.1.min.js"
        integrity="sha384-REPLACE_WITH_REAL_HASH"
        crossorigin="anonymous"></script>
```

5. **Authorize every script (PCI 6.4.3).** Keep the inventory in version control; require security review for additions; remove tag-manager access from payment pages or restrict the container to approved tags.
6. **Lock down the platform.** Apply security patches, enforce MFA and IP restrictions on admin panels, disable unused extensions, and make the web root read-only for the runtime user.
7. **Tamper detection (PCI 11.6.1).** Deploy a payment-page monitoring service or synthetic checkout that hashes served scripts and HTTP headers at least weekly (more often is better) and alerts on change.

### Phase 3 — Roll out

- **Pilot:** CSP in `Report-Only` on checkout for two weeks; triage reports to build the allowlist.
- **Broad:** enforce on checkout and login, then extend report-only to the whole site.
- **Enforce:** block deployments that add scripts to payment pages without an inventory entry.
- **Compatibility risks:** tag managers and A/B tools inject inline code that breaks under nonces; payment-provider SDKs need their documented hosts. **Rollback:** switch the header back to report-only via config flag rather than removing it.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Migrate to hosted payment fields | Application developers / payments team | M |
| CSP design and nonce plumbing | Frontend developers / AppSec | M |
| Script inventory and approval workflow | AppSec / compliance | S |
| Platform patching and admin hardening | Platform / e-commerce ops | M |
| Tamper detection and CSP reporting pipeline | Security operations | M |

## 7. Verification and testing

- **Header checks:** confirm CSP is present and enforced on all payment URLs.

```bash
curl -sI https://shop.example.com/checkout | grep -i '^content-security-policy'
```

- **CSP quality:** run the policy through a CSP evaluator and confirm no `unsafe-inline`, wildcard hosts or `data:` in `script-src`.
- **Integrity tests:** in CI, a test that changes one byte of an SRI-pinned script must fail to load in a headless browser.
- **Inventory reconciliation:** a scheduled headless-browser crawl of checkout lists every loaded script and compares it with the approved inventory; any difference fails the job.
- **Card-field isolation:** confirm in browser dev tools that card inputs live inside the provider iframe origin, not your origin.
- **Authorized testing:** include a client-side script review in in-scope penetration tests.

## 8. Detection and monitoring

**Log sources:** CSP violation reports, payment-page monitoring alerts, web server and CDN logs, file integrity monitoring, CMS admin audit logs, tag-manager change history, card-brand and acquirer fraud notifications.

**Key signals:**
- CSP `connect-src` or `script-src` violations naming a host not in the inventory.
- Hash change of a script served on checkout outside a deployment window.
- Admin changes to footer/header script settings or new admin users.

```kql
// CspReports is a placeholder table fed by the CSP reporting endpoint
CspReports
| where DocumentUri has "/checkout"
| where EffectiveDirective in ("connect-src", "script-src-elem", "form-action")
| summarize Reports = count(), Pages = dcount(DocumentUri) by BlockedUri, bin(TimeGenerated, 1h)
| where Reports > 5
```

**Expected false positives:** browser extensions injecting scripts (these generate violations from customers' browsers), new marketing tags added without inventory updates, and provider SDK host changes.

## 9. Incident response playbook

1. **Triage:** confirm the unexpected script or change, capture the served page and script from several vantage points, and record first-seen time.
2. **Contain:** remove the skimmer, revoke the compromised path (admin account, tag-manager user, bucket write key), and if needed take checkout offline or switch to full redirect payment.
3. **Scope:** determine the exposure window and affected transactions using order and access logs; identify how the code was introduced.
4. **Eradicate:** patch the entry point, rotate admin and API credentials, rebuild from a known-good artifact, and review the database for injected script fields.
5. **Recover:** restore enforcement of CSP and monitoring, notify the acquirer and card brands, engage a PCI Forensic Investigator if required, and meet breach-notification obligations.
6. **Lessons learned:** tighten the script inventory, shorten monitoring intervals and add the indicator domains to egress and CSP denylists.

## 10. Implementation checklist

- [ ] Card entry uses provider-hosted fields, iframe or redirect
- [ ] Payment-page script inventory with owner and justification exists
- [ ] CSP with nonces, `strict-dynamic`, tight `connect-src` and `form-action` enforced on checkout
- [ ] CSP reports collected and alerted on
- [ ] SRI on all static third-party scripts or reviewed self-hosted copies
- [ ] Tag managers removed from or restricted on payment pages
- [ ] Platform and extensions patched; admin MFA and IP restriction enabled
- [ ] Web root read-only at runtime; file integrity monitoring active
- [ ] Payment-page tamper detection running at least weekly
- [ ] Headless inventory reconciliation job in CI or scheduled
- [ ] Incident playbook includes acquirer notification and PFI engagement

## 11. References

- PCI DSS v4.0 — Requirements 6.4.3 and 11.6.1
- PCI SSC Information Supplement: Best Practices for Securing E-commerce
- OWASP Content Security Policy Cheat Sheet
- OWASP Third Party JavaScript Management Cheat Sheet
- W3C Content Security Policy Level 3 and Subresource Integrity specifications
- NIST SP 800-53 Rev. 5 — SI-7 Software, Firmware, and Information Integrity
