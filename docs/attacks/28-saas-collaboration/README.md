# SaaS & collaboration platforms

[← All categories](../README.md) · Part III — Specialized domains · 8 attacks

SaaS and collaboration platforms such as Microsoft 365, Google Workspace, Salesforce, Slack and Teams now hold most of an organization's mail, documents and customer data, and attackers increasingly target them directly instead of the network. The attacks in this category rarely exploit software bugs; they abuse legitimate features such as OAuth consent, sharing links, inbox rules, integrations and external chat, or take over valid sessions. The common root cause is identity and configuration: permissive tenant defaults, unreviewed third-party access and session tokens that are not bound to a trusted device.

```mermaid
flowchart TD
    R["SaaS and collaboration platforms"] --> I["Identity and session abuse"]
    R --> T["Third-party access"]
    R --> D["Data exposure and persistence"]
    R --> G["Governance and configuration"]
    I --> I1["Adversary-in-the-middle session theft for SaaS"]
    I --> I2["Chat platform phishing Teams and Slack"]
    T --> T1["OAuth illicit consent grant"]
    T --> T2["Third-party SaaS integration abuse"]
    D --> D1["Malicious mailbox rules and forwarding"]
    D --> D2["Public sharing link exposure"]
    G --> G1["Shadow IT and unsanctioned SaaS"]
    G --> G2["SaaS tenant misconfiguration"]
```

## Attacks in this category

| Attack | Severity | Summary |
| --- | --- | --- |
| [OAuth illicit consent grant](01-oauth-illicit-consent-grant.md) | High | An illicit consent grant tricks a user into approving a malicious or over-privileged OAuth application, which then receives delegated tokens to read mail, files or contacts through the platform's own APIs. |
| [Malicious mailbox rules and forwarding](02-malicious-mailbox-rules-and-forwarding.md) | High | After compromising a mailbox, attackers create inbox rules and forwarding settings that silently copy mail to an external address or hide replies from the victim, so they can watch payment conversations and intercept security alerts. |
| [Public sharing link exposure](03-public-sharing-link-exposure.md) | High | Collaboration suites let users create "anyone with the link" URLs for files and folders. |
| [Third-party SaaS integration abuse](04-third-party-saas-integration-abuse.md) | High | SaaS platforms are wired together with OAuth grants, API keys and service accounts: a chatbot connected to the CRM, a CI service connected to source control, a marketing tool connected to the mail tenant. |
| [Adversary-in-the-middle session theft for SaaS](05-adversary-in-the-middle-session-theft-for-saas.md) | Critical | Adversary-in-the-middle (AiTM) session theft places a reverse proxy between the user and the real identity provider sign-in page, so the user completes a genuine password-plus-MFA sign-in while the proxy captures the resulting session cookie. |
| [Chat platform phishing (Teams, Slack)](06-chat-platform-phishing-teams-slack.md) | High | Chat platform phishing delivers lures through Microsoft Teams, Slack and similar tools instead of email, using external federation, guest access, shared channels or a compromised internal account. |
| [Shadow IT and unsanctioned SaaS](07-shadow-it-and-unsanctioned-saas.md) | Medium | Shadow IT is the use of SaaS applications that the organization has not reviewed, approved or connected to its identity, logging and data-protection controls: a team signs up for a project tool with a credit card, an engineer pastes code into an unvetted AI assistant, or a user syncs work files to a personal storage account. |
| [SaaS tenant misconfiguration](08-saas-tenant-misconfiguration.md) | High | SaaS tenant misconfiguration is any insecure setting in a Microsoft 365, Google Workspace, Salesforce, Slack or similar tenant: MFA not enforced, legacy authentication allowed, anonymous sharing open, unrestricted app consent, too many global admins, or audit logging off. |

## How to use these plans

Each plan follows the same structure: summary, how the attack works, an attack-and-defense diagram, threat model, defensive controls, a phased implementation plan (assess → implement → roll out), verification, detection, an incident-response playbook, and a checklist. Start with the P1 controls of the Critical and High items.
