# AI-generated content abuse and deepfakes

> **Category:** AI, ML & LLM systems · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Deepfake voice and video impersonation](../12-social-engineering/12-deepfake-voice-and-video-impersonation.md), [Business email compromise (BEC)](../12-social-engineering/08-business-email-compromise-bec.md), [Help desk social engineering](../12-social-engineering/14-help-desk-social-engineering.md), [Fake account creation and bot sign-ups](../29-business-logic-fraud/05-fake-account-creation-and-bot-sign-ups.md), [Spear phishing](../12-social-engineering/02-spear-phishing.md), [Lookalike and typosquatted domains](../25-dns-domain/03-lookalike-and-typosquatted-domains.md), [Watermark and content-provenance tampering](../21-ai-ml-llm/51-watermark-and-content-provenance-tampering.md)
> **Standards:** MITRE ATT&CK T1656 Impersonation / T1566 Phishing / OWASP Top 10 for LLM Applications 2025 LLM09 Misinformation

## 1. Summary

Generative AI makes it cheap to produce convincing synthetic voices, faces, videos, documents and text at scale. Attackers use it to impersonate executives and employees, defeat remote identity verification, run personalized phishing and fraud, fabricate evidence, and spread disinformation about an organization. Organizations face two sides: being targeted by synthetic content, and having their own generative AI services abused to create it. The control that matters most is process, not detection: high-risk actions (payments, credential resets, data release, identity proofing) must require verification through an independent, pre-established channel that a synthetic voice or video cannot satisfy.

## 2. How the attack works

Modern voice-cloning models need only short samples of a person's speech, often available from earnings calls, conference talks or social media. Face-swap and avatar tools can run in real time on video calls. Large language models write fluent, context-aware messages in any language and style, removing the spelling and grammar cues users were taught to spot.

In depth:
- **Executive and colleague impersonation.** A cloned voice on a phone call, or a synthetic video participant in a meeting, instructs finance to make an urgent transfer or asks IT to reset credentials. A widely reported 2024 case involved an employee in Hong Kong who transferred roughly 25 million US dollars after a video call in which other participants, including a "CFO", were deepfakes.
- **Identity verification bypass.** Synthetic selfies, injected camera feeds and forged documents target remote onboarding (know-your-customer checks) and account recovery that rely on face matching or liveness.
- **Fraudulent hiring.** Candidates use face and voice alteration in remote interviews to obtain jobs and insider access, a pattern publicly attributed to state-linked IT-worker schemes.
- **Scaled phishing and fraud content.** LLMs generate tailored lures, fake reviews, fake support sites and chat conversations at volume.
- **Reputation and disinformation.** Fabricated audio or video of executives, fake press releases or synthetic product-defect "evidence" can move markets or damage brands.
- **Abuse of your own generative service.** If an organization offers image, voice or text generation, attackers may use it to produce impersonation content, non-consensual imagery or spam, creating legal and reputational exposure.

Why it matters: humans and many legacy controls rely on recognizing a familiar voice or face. Detection tools for synthetic media are improving but are probabilistic and lag new generators, so they cannot be the primary control.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker collects voice, face or writing samples"] --> B["Generates synthetic voice, video or documents"]
    B --> C["Contacts target via call, meeting, email or onboarding flow"]
    C --> D["Requests high-risk action"]
    D --> E["Payment, credential reset, data release or account opened"]
    PUB["Limit public high-quality media of key staff where practical"] -.blocks.-> A
    GEN["Abuse controls on own generation services"] -.blocks.-> B
    ID["Verified caller ID, meeting lobby and external tagging"] -.blocks.-> C
    CB["Callback to known number and out-of-band approval"] -.blocks.-> D
    DUAL["Dual control and code words for payments"] -.blocks.-> E
    KYC["Certified liveness with injection-attack detection"] -.blocks.-> E
    C --> DET["Synthetic media detection and anomaly signals"]
    DET --> SOC["Report button and SOC triage"]
```

## 4. Threat model

- **Preconditions:** high-risk actions can be authorized by voice, video or email alone; staff are not trained or empowered to verify; public samples of key individuals exist; remote identity proofing relies on unhardened face matching.
- **Assets at risk / impact:** funds (wire fraud), accounts (help-desk resets leading to takeover), sensitive data, hiring integrity, brand reputation and share price, and legal exposure for abuse of an organization's own generative tools.
- **Affected environments:** finance and treasury operations, IT help desks, HR and recruiting, customer onboarding and account recovery, executive communications, contact centers using voice biometrics, and any public-facing generative AI product.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Process | Callback or out-of-band verification for payments, bank-detail changes and resets | Prevent | P1 |
| Process | Dual approval and payment limits in ERP/banking platforms | Prevent | P1 |
| Identity | Phishing-resistant MFA; help-desk reset requires strong identity proof, not voice | Prevent | P1 |
| People | Training with synthetic-media examples; explicit permission to pause and verify | Prevent | P1 |
| Collaboration | External-participant labels, lobbies and verified tenants in meetings and chat | Prevent | P2 |
| Onboarding | Certified liveness detection with presentation and injection attack detection | Prevent | P2 |
| Detection | Synthetic voice/video detection in contact center and KYC | Detect | P3 |
| Provenance | Sign official media with C2PA content credentials | Detect | P2 |
| Own services | Usage policies, abuse classifiers, rate limits, watermarking for generated output | Prevent | P2 |
| Response | Brand monitoring, takedown process and crisis communications plan | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- List processes where a voice, video or message alone can trigger a payment, credential reset, access grant or data release.
- Review help-desk reset procedures and contact-center authentication (voice biometrics, knowledge questions).
- Identify executives and staff with high public exposure and high authority.
- Review remote identity proofing vendors for liveness and injection-attack detection certifications.
- Inventory any generative AI features the organization offers to customers and their abuse controls.

### Phase 2 — Implement

1. **Verification policy.** Publish a rule that no payment, bank-detail change, credential reset or sensitive-data release is executed on the strength of a call, video or message alone; it requires a callback to a number from the system of record or approval in a separate authenticated system.
2. **Dual control in finance systems.** Configure ERP and banking portals so new beneficiaries and changed bank details require a second approver and a cooling-off period; set thresholds for extra review.
3. **Help-desk hardening.** Require identity proof that cannot be satisfied by voice: manager approval in the ticketing system, a verified identity-proofing flow, or in-person verification; issue temporary access passes rather than reading out passwords.
4. **Collaboration settings.** Label external participants, restrict anonymous meeting join, and show verification state for external chat. In Microsoft Teams, for example, these are controlled through meeting and external access policies.

```powershell
# Microsoft Teams: restrict anonymous join and route externals through the lobby
Set-CsTeamsMeetingPolicy -Identity Global `
  -AllowAnonymousUsersToJoinMeeting $false `
  -AutoAdmittedUsers "EveryoneInCompanyExcludingGuests"
```

5. **Liveness and document checks.** Use identity-proofing vendors tested against ISO/IEC 30107-3 presentation attack detection and that address camera-injection attacks; add step-up review for high-risk onboarding.
6. **Content provenance.** Publish official executive video and press media with C2PA content credentials and tell stakeholders where official statements are published.
7. **Abuse controls for your own generation services.** Enforce acceptable-use policies, prompt and output classifiers for impersonation of real people, rate limits, account verification, and invisible watermarking or provenance metadata on generated media.

```yaml
# Illustrative policy config for a generation service (placeholder schema)
generation_policy:
  require_verified_account: true
  rate_limits: { images_per_hour: 50, voice_clips_per_day: 20 }
  voice_cloning:
    require_speaker_consent_verification: true
  blocked_categories: [real_person_impersonation, non_consensual_intimate, minors]
  output_provenance: { c2pa_manifest: true, invisible_watermark: true }
  abuse_review_queue: trust-and-safety
```

8. **Training.** Run awareness sessions using realistic synthetic samples, and practice the callback procedure in tabletop exercises with finance and help-desk teams.

### Phase 3 — Roll out

- **Pilot:** apply callback and dual control to treasury and accounts payable first; run a tabletop with the executive team.
- **Broad:** extend to HR, help desk, procurement and customer support; adjust meeting policies organization-wide.
- **Enforce:** audit exceptions monthly; make verification failures a reportable event.
- **Compatibility risks:** callbacks slow urgent payments; stricter meeting policies disrupt external collaboration. **Rollback:** use documented, time-bound exceptions approved by two senior roles rather than dropping the control.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Verification policy and dual control | Finance / CFO office | M |
| Help-desk reset hardening | IT service management / IAM | M |
| Meeting and chat external policies | Collaboration platform admins | S |
| Liveness vendor review | Fraud / identity team | M |
| C2PA signing of official media | Communications | S |
| Abuse controls for generation services | Trust and safety / AI product team | L |

## 7. Verification and testing

- **Process tests:** finance and help-desk staff receive authorized, in-scope simulated requests (approved by leadership, using consenting staff's voices) and the outcome is measured by whether callbacks were performed.
- **System configuration:** confirm ERP workflows require a second approver for beneficiary changes; attempt a change with one approver in test and confirm it is held.
- **Collaboration settings:** verify policies with `Get-CsTeamsMeetingPolicy -Identity Global` and confirm externals land in the lobby.
- **KYC:** review the vendor's independent presentation-attack-detection test reports and run the vendor's supported test procedure in a sandbox.
- **Own services:** run a red-team prompt set requesting impersonation of named public figures and confirm refusals, and confirm outputs carry provenance metadata.

## 8. Detection and monitoring

**Log sources:** ERP and banking audit logs (beneficiary changes), identity provider audit logs (password resets, MFA method changes), help-desk ticket logs, contact-center analytics, collaboration audit logs, employee reports, brand-monitoring services.

**Key signals:**
- Bank-detail or beneficiary changes followed quickly by a payment.
- Admin password reset or MFA method change followed by sign-in from a new device or location.
- Help-desk tickets marked "urgent executive request" without a verification record.
- Social media or news mentions of executive audio or video not published by communications.

```kql
// Microsoft Entra ID: admin reset followed by new security info registration within 1 hour
AuditLogs
| where OperationName == "Reset password (by admin)"
| extend Target = tostring(TargetResources[0].userPrincipalName)
| join kind=inner (
    AuditLogs
    | where OperationName == "User registered security info"
    | extend Target = tostring(TargetResources[0].userPrincipalName)
    | project RegTime = TimeGenerated, Target
  ) on Target
| where RegTime between (TimeGenerated .. TimeGenerated + 1h)
```

**Expected false positives:** legitimate onboarding and device replacement, scheduled supplier bank-detail updates, and executives' genuine but unscheduled media appearances.

## 9. Incident response playbook

1. **Triage:** collect the recording, meeting details, caller numbers and messages; establish what action was requested or taken.
2. **Contain:** for payments, contact the bank immediately to recall or freeze funds; for resets, revoke sessions and re-secure the account; block the sender identities and numbers.
3. **Scope:** check whether other staff received similar contacts; review approvals and resets in the same period.
4. **Eradicate:** close process gaps that allowed the action; report fraud to law enforcement and, for impersonation content online, file takedown requests with platforms.
5. **Recover:** restore accounts and records; for public disinformation, publish an official statement through verified channels with provenance.
6. **Lessons learned:** update training with the real example (with consent), and add the scenario to tabletop exercises.

## 10. Implementation checklist

- [ ] Written rule: no high-risk action on voice, video or message alone
- [ ] Callback to system-of-record number for payments and bank-detail changes
- [ ] Dual approval and cooling-off period in ERP/banking platforms
- [ ] Help-desk resets require strong identity proof, not voice
- [ ] Phishing-resistant MFA for privileged and finance staff
- [ ] External participant labels, lobbies and anonymous-join restrictions
- [ ] KYC vendor with tested presentation and injection attack detection
- [ ] Official media signed with C2PA content credentials
- [ ] Abuse controls, rate limits and provenance on own generation services
- [ ] Awareness training and tabletop exercises with synthetic examples
- [ ] Alerts on reset-then-MFA-change and beneficiary-change-then-payment
- [ ] Takedown and crisis communications plan

## 11. References

- MITRE ATT&CK T1656 Impersonation and T1566 Phishing
- OWASP Top 10 for LLM Applications 2025 — LLM09 Misinformation
- NIST AI 100-4 — Reducing Risks Posed by Synthetic Content
- NIST SP 800-63A — Digital Identity Guidelines: Enrollment and Identity Proofing
- ISO/IEC 30107-3 — Biometric presentation attack detection: testing and reporting
- C2PA (Coalition for Content Provenance and Authenticity) technical specification
- FBI IC3 and CISA public advisories on synthetic media and business email compromise
- Microsoft Teams documentation — meeting policies and external access
