# Social engineering

[← All categories](../README.md) · Part II — Common attacks · 16 attacks

Social engineering targets people rather than code, manipulating trust, urgency, or
authority to make a victim reveal secrets or perform actions. Defenses combine technical
controls (MFA, filtering, verification workflows) with training and a culture of verification.

```mermaid
flowchart LR
  P["Pretext / lure"] --> D["Deliver (email, call, SMS, in person)"]
  D --> V{"Victim acts?"}
  V -->|"Clicks / discloses / pays"| C["Credential theft, malware, or fraud"]
  V -->|"Verifies out-of-band"| S["Reported / blocked"]
  C --> O["Account takeover / financial loss"]
```

## Attacks in this category

| Attack | Severity | Summary |
| --- | --- | --- |
| [Phishing](01-phishing.md) | High | Phishing is mass deceptive email that lures users to fake login pages or malicious attachments to harvest credentials or deploy malware. |
| [Spear phishing](02-spear-phishing.md) | High | Spear phishing sends targeted, personalized messages to specific individuals, using researched details (role, projects, contacts) that dramatically raise click rates compared with generic phishing. |
| [Whaling](03-whaling.md) | High | Whaling is spear phishing aimed at — or impersonating — executives, to gain high-value access or to pressure staff into authorizing fraudulent transfers. |
| [Vishing](04-vishing.md) | High | Vishing uses phone calls impersonating IT, banks, or vendors to extract secrets or push victims into harmful actions. |
| [Smishing](05-smishing.md) | Medium | Smishing is phishing over SMS (and messaging apps): texts posing as delivery notices, banks, or the boss carry malicious links or urgent lures. |
| [Pretexting](06-pretexting.md) | Medium | Pretexting uses a fabricated scenario and false identity — auditor, new vendor, IT technician — to build enough trust to obtain information or access. |
| [Baiting (USB drop)](07-baiting-usb-drop.md) | Medium | Baiting leaves infected media — typically a USB stick labelled "payroll" or "confidential" — where victims will find it and plug it in, running malware or acting as a keyboard that injects keystrokes. |
| [Business email compromise (BEC)](08-business-email-compromise-bec.md) | Critical | In business email compromise, a spoofed or genuinely compromised executive or vendor account requests fraudulent payments or sensitive data. |
| [Watering hole](09-watering-hole.md) | High | In a watering-hole attack, the attacker compromises a website the target group frequents — an industry association, supplier portal, or niche forum — so visitors are infected during normal browsing. |
| [Tailgating / impersonation](10-tailgating-impersonation.md) | Medium | Tailgating is following staff through secure doors; impersonation is posing as a worker, courier, or contractor to gain physical access. |
| [QR code phishing (quishing)](11-qr-code-phishing-quishing.md) | High | QR code phishing ("quishing") hides a phishing URL inside a QR code — in an email body, a PDF attachment, a parking meter sticker or a printed flyer — so the victim scans it with a personal phone and lands on a credential or payment harvesting page. |
| [Deepfake voice and video impersonation](12-deepfake-voice-and-video-impersonation.md) | High | Deepfake impersonation uses AI-cloned voices or synthetic video to pose as an executive, colleague, supplier or employee on a phone call, voicemail or video meeting, usually to authorize a payment, reset credentials or extract information. |
| [Callback phishing](13-callback-phishing.md) | High | Callback phishing (also called telephone-oriented attack delivery, TOAD, or hybrid vishing) sends a message with no malicious link or attachment — typically a fake invoice or subscription renewal — and a phone number to "cancel" or "dispute" the charge. |
| [Help desk social engineering](14-help-desk-social-engineering.md) | Critical | Help desk social engineering is an attacker calling or chatting with IT support while posing as an employee — often a privileged one — to get a password reset, an MFA method reset, a new device enrolled or a temporary access pass. |
| [Fake recruitment and job scams](15-fake-recruitment-and-job-scams.md) | High | Fake recruitment scams run in two directions. |
| [Social media and angler phishing](16-social-media-and-angler-phishing.md) | Medium | Social media phishing uses fake or hijacked accounts on platforms such as X, LinkedIn, Facebook, Instagram, TikTok, Telegram and Discord to lure people to credential, payment or malware pages. |

## How to use these plans

Each plan follows the same structure: summary, how the attack works, an attack-and-defense diagram, threat model, defensive controls, a phased implementation plan (assess → implement → roll out), verification, detection, an incident-response playbook, and a checklist. Start with the P1 controls of the Critical and High items.
