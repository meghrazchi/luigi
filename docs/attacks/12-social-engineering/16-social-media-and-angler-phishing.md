# Social media and angler phishing

> **Category:** Social engineering · **Part:** Part II — Common · **Severity:** Medium · **Related:** [Phishing](../12-social-engineering/01-phishing.md), [Fake recruitment and job scams](../12-social-engineering/15-fake-recruitment-and-job-scams.md), [Lookalike and typosquatted domains](../25-dns-domain/03-lookalike-and-typosquatted-domains.md), [OAuth illicit consent grant](../28-saas-collaboration/01-oauth-illicit-consent-grant.md), [AI-generated content abuse and deepfakes](../21-ai-ml-llm/12-ai-generated-content-abuse-and-deepfakes.md)
> **Standards:** MITRE ATT&CK T1566.003 / T1585.001 / T1586.001 / T1593.001 / T1656 / CAPEC-98

## 1. Summary

Social media phishing uses fake or hijacked accounts on platforms such as X, LinkedIn, Facebook, Instagram, TikTok, Telegram and Discord to lure people to credential, payment or malware pages. Angler phishing is a specific form: attackers watch for customers complaining to a brand and reply first from a lookalike "support" account, steering them to a fake help page or a direct message where they hand over account details. It harms both customers (fraud) and the organization (brand trust, account takeover of official handles). The control that matters most is owning and protecting the official presence — verified, MFA-protected accounts with a published list of official handles — combined with active brand monitoring and fast takedown of impersonators.

## 2. How the attack works

Social platforms give attackers free identities, built-in targeting and conversations that bypass email security entirely.

In depth:
- **Angler phishing.** A customer posts "@Brand my card was charged twice". Within minutes a lookalike account (`@BrandSupportHelp`, using the real logo) replies with sympathy and a link to a "support form" or asks the customer to DM their login, card number or one-time code. Banks, airlines, telecoms, retailers and crypto exchanges are frequent targets.
- **Impersonated executives and staff.** Fake LinkedIn or X profiles of executives contact employees, partners or investors with "urgent" requests, fake investment opportunities or event invitations.
- **Hijacked official accounts.** Attackers take over a brand or employee account (credential phishing, SIM swap, compromised social media management tool, rogue OAuth app) and post crypto giveaway scams or malicious links that inherit the account's credibility. The 2020 Twitter compromise of high-profile accounts began with phone-based social engineering of platform staff.
- **Malvertising and fake pages.** Sponsored posts for fake "AI tools", software updates or brand promotions link to infostealer downloads or credential pages.
- **Reconnaissance.** Employee posts reveal org structure, tools, travel and new hires, fuelling spear phishing, help desk pretexts and fake recruiter approaches.

It matters because the organization does not control the platform, the customer often blames the brand, and response depends on platform takedown processes.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Customer complains to brand on social media"] --> B["Lookalike support account replies first"]
    B --> C["Link to fake support page or DM request"]
    C --> D["Customer submits credentials, card or OTP"]
    D --> E["Account takeover or payment fraud"]
    H["Attacker hijacks official brand account"] --> C
    R["Fast official response with verified handle"] -.blocks.-> B
    BM["Brand monitoring and takedown"] -.blocks.-> B
    PL["Published official handles and never-ask policy"] -.blocks.-> D
    MFA["Phishing-resistant MFA on social accounts and management tools"] -.blocks.-> H
    RB["Risk-based checks and OTP context in customer auth"] -.blocks.-> E
    B --> D1["Detect: new handle with brand name and logo"]
    H --> D2["Detect: login or post from unknown device on official account"]
```

## 4. Threat model

- **Preconditions:** the brand has a visible customer base on social platforms; response times to public complaints are slow; official handles are not clearly published or verified; social accounts are shared by passwords among staff or agencies; customer authentication can be completed with information a customer can be tricked into sharing.
- **Assets at risk / impact:** customer accounts and payment data, brand reputation and trust, official social media accounts, executive reputation, and internal information leaked through employee profiles.
- **Affected environments:** consumer-facing brands, financial services, travel, telecom, retail, gaming and crypto; social media management platforms (for example Hootsuite, Sprout Social); marketing agencies with delegated access.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Brand | Verified official accounts; list of official handles on the website and in apps | Prevent | P1 |
| Brand | Brand-protection monitoring for lookalike handles, pages and ads, with takedown workflow | Detect/Respond | P1 |
| Brand | Register common handle variations defensively on major platforms | Prevent | P3 |
| Account security | Phishing-resistant MFA (passkeys/security keys) on all official accounts; no shared passwords | Prevent | P1 |
| Account security | Access only through a social media management platform with SSO and role-based access; review agency access | Prevent | P1 |
| Customer support | Fast public responses that direct customers to official channels; never request credentials or OTPs in DMs | Prevent | P1 |
| Customer auth | OTP messages state purpose and "we will never ask for this code"; risk-based step-up | Prevent | P2 |
| Employees | Social media policy, executive profile hygiene, training on fake recruiters and executive impersonation | Prevent | P2 |
| Monitoring | Alerts on official account logins, setting changes and unusual posts | Detect | P1 |
| Response | Account recovery contacts with each platform; customer warning templates | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory every official account per platform, its owner, recovery email/phone, MFA method and who (staff, agency, tools) has access.
- Search each platform for existing impersonating handles, pages and ads using the brand name, product names and executive names.
- Measure median time for the support team to respond publicly to complaints.
- Check customer-facing OTP and authentication flows for what an attacker could do with details a customer might share.

### Phase 2 — Implement

1. **Secure official accounts.** Move recovery emails to a monitored group mailbox under corporate control, remove personal phone numbers, enable passkeys or security keys where the platform supports them, and remove SMS as a factor.
2. **Centralize access.** Use a social media management platform with SSO to your IdP, least-privilege roles and approval workflows for posts; remove direct password sharing and rotate passwords afterwards. Review third-party apps authorized on each account.
3. **Verify and publish.** Obtain platform verification for brand and executive accounts; publish an "Official channels" page listing every handle and stating that support never asks for passwords, full card numbers or one-time codes.
4. **Brand monitoring and takedown.** Subscribe to a brand-protection service or configure monitoring for brand keywords and logo matches; define a takedown runbook using each platform's impersonation and trademark reporting forms.
5. **Beat the angler.** Set a response-time target for public complaints and reply with a link to the official support page; auto-reply in DMs with the same warning.
6. **Harden customer auth messages.** Include purpose and a warning in OTP texts.

```text
Your Example Bank code to APPROVE A NEW PAYEE is 482913.
Example Bank staff will NEVER ask you for this code by phone, DM or social media.
```

7. **Employee guidance.** Publish a social media policy (no posting badges, internal screenshots or travel plans; verify recruiter and executive contact through internal channels); help executives lock down personal profiles.
8. **Monitor official accounts.** Forward login and change notifications from each platform and from the management tool to the SOC.

### Phase 3 — Roll out

- **Pilot:** secure the highest-follower brand accounts and the CEO's accounts first; trial brand-monitoring alerts for two weeks to tune keywords.
- **Broad:** all brand, regional and product accounts; agencies onboarded to the management platform.
- **Enforce:** no account access outside the management platform; quarterly access review; monthly impersonation sweep.
- **Compatibility risks:** some platforms limit security-key support or multiple admins; agencies may resist SSO. **Rollback:** keep a sealed break-glass credential in the corporate vault for each account, with its own strong MFA.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Inventory and secure official accounts | Social media / marketing lead with security | M |
| Management platform with SSO | Marketing operations / identity team | M |
| Brand monitoring and takedown runbook | Brand protection / legal | M |
| Support response targets and scripts | Customer support lead | S |
| OTP message and customer auth hardening | Product / fraud team | S |
| Employee and executive social media guidance | Security awareness / communications | S |

## 7. Verification and testing

- **Account audit:** for each official account, record evidence of MFA method, recovery contacts and authorized apps; sample quarterly.
- **Access path:** confirm agency and staff users can post only through the management platform and that SSO deprovisioning removes access within one business day.
- **Monitoring:** create a benign internal test post or settings change on a low-risk official account and confirm the SOC receives the notification.
- **Takedown drill:** time a takedown of a known impersonating account through the runbook.
- **Customer journey:** with approval, run an authorized, in-scope mystery-shopper test in which a tester complains publicly and checks whether official support responds first and with the correct guidance.

## 8. Detection and monitoring

**Log sources:** brand-protection service alerts, social media management platform audit logs, platform login notification emails, customer fraud reports, contact-center reports mentioning social media, fraud analytics.

**Key signals:**
- New accounts using the brand name, logo or executive names, especially ones replying to complaints directed at the official handle.
- Logins to official accounts from new devices or locations, changes to recovery email, phone or MFA, and newly authorized apps.
- Spikes of fraud cases where customers mention "support on X/Instagram/Facebook".

```spl
index=brand_protection sourcetype=<placeholder_brand_monitor_alerts>
| eval lookalike=if(match(lower(handle), "(examplebrand|example_brand|examplebrnd)") AND NOT
    handle IN ("ExampleBrand","ExampleBrandHelp"), 1, 0)
| where lookalike=1 AND (replied_to="ExampleBrand" OR uses_logo="true")
| stats count earliest(_time) AS first_seen values(platform) AS platforms BY handle
| sort - count
```

The index, sourcetype and field names are placeholders for your brand-monitoring feed.

**Expected false positives:** fan accounts, legitimate resellers, employees mentioning the brand in their handle, and parody accounts that platform rules permit.

## 9. Incident response playbook

1. **Triage:** confirm whether the case is an impersonator, a hijacked official account or an employee account; capture screenshots, URLs and handle IDs.
2. **Contain (impersonator):** submit platform impersonation/trademark reports, block the phishing domain via registrar and hosting abuse reports, and post an official warning reply where the impersonator is active.
3. **Contain (hijack):** use the platform's account recovery channel, revoke sessions and authorized apps, reset credentials and MFA from a clean device, and remove malicious posts.
4. **Protect customers:** notify the fraud team to monitor affected customers, reset exposed accounts and refund where policy allows; publish a warning on official channels.
5. **Recover:** restore normal posting, re-verify the account and review all access holders including agencies.
6. **Lessons learned:** add new lookalike patterns to monitoring, adjust response-time targets and update customer warnings.

## 10. Implementation checklist

- [ ] Inventory of all official accounts with owners and recovery contacts
- [ ] Phishing-resistant MFA and corporate recovery contacts on every official account
- [ ] Access only through SSO-backed management platform; no shared passwords
- [ ] Brand and executive accounts verified where available
- [ ] Official channels page published with never-ask statement
- [ ] Brand monitoring and takedown runbook operating
- [ ] Public complaint response-time target set and measured
- [ ] OTP messages include purpose and warning
- [ ] Employee and executive social media guidance published
- [ ] Official account security notifications routed to SOC
- [ ] Hijack and impersonation playbooks tested

## 11. References

- FTC — Social media scams consumer guidance and Consumer Sentinel data spotlights
- CISA — Avoiding Social Engineering and Phishing Attacks
- NCSC (UK) — Social media: how to use it safely
- Platform impersonation and account security help centers (X, Meta, LinkedIn, TikTok)
- MITRE ATT&CK T1566.003 Spearphishing via Service
- MITRE ATT&CK T1585.001 Establish Accounts: Social Media Accounts; T1586.001 Compromise Accounts: Social Media Accounts
