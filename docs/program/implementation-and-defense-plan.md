# Security Implementation & Defense Plan

[← Documentation home](../README.md) · [Attack plan catalog](../attacks/README.md) · [Defensive principles & checklist](../guides/defensive-principles.md)

A companion to the [attack plan catalog](../attacks/README.md). The catalog says what each
attack is and how to defend against it; this document turns that into an actionable program:

- **Part A — Implementation Plan:** a risk-based, phased rollout of the controls, with
  objectives, key actions, owners, and success metrics per phase.
- **Part B — Defense Plan:** the standing defensive architecture — prevention layers,
  detection and monitoring, incident response, and continuous validation.

> **Scope note.** This is a generic blueprint. Tailor the phases, owners, and timelines to
> your environment, risk appetite, and compliance obligations. All offensive testing named
> here (pentests, red/purple team) is performed only under written authorization and scope.

---

# Part A — Implementation Plan

## Guiding principles

- **Risk-based ordering.** Do the highest-impact, lowest-effort controls first (identity,
  patching, backups), then structural hardening, then detection, then advanced assurance.
- **Defense in depth.** No single control is trusted; layers are deployed so one failure is
  contained.
- **Measure and iterate.** Each phase has exit criteria and metrics; nothing is "done"
  without evidence.
- **Least disruption.** Roll out in rings (pilot → broad → enforce) with rollback paths.

## Phased roadmap

```mermaid
gantt
  title Phased Security Implementation (illustrative, ~12 months)
  dateFormat YYYY-MM-DD
  axisFormat %b %Y
  section Phase 0: Baseline
  Asset inventory & attack-surface map      :p0a, 2026-01-01, 30d
  Risk assessment & authorized pentest      :p0b, after p0a, 30d
  section Phase 1: Critical quick wins
  MFA + strong auth rollout                 :p1a, after p0b, 45d
  Patch cadence, backups, disable defaults  :p1b, after p0b, 45d
  Email auth (SPF/DKIM/DMARC) + egress      :p1c, after p0b, 30d
  section Phase 2: Harden
  Network & identity segmentation           :p2a, after p1a, 60d
  OS / app / compiler / cloud hardening     :p2b, after p1b, 60d
  Secrets management & IAM least privilege  :p2c, after p1b, 45d
  section Phase 3: Detect & respond
  Central logging / SIEM + EDR              :p3a, after p2a, 60d
  IR runbooks + tabletop exercise           :p3b, after p2b, 45d
  section Phase 4: Assure
  Continuous testing / purple team          :p4a, after p3a, 90d
```

## Phase 0 — Baseline & discovery

*Objective:* know what you are defending and where you stand.

- Build an asset inventory (hosts, services, cloud accounts, identities, data stores, third parties).
- Map the external and internal attack surface; enumerate internet-facing services.
- Run a current-state assessment against the catalog's threat categories; commission an authorized penetration test for a real-world baseline.
- Classify data and systems by criticality to drive prioritization.

*Exit criteria:* approved asset inventory, prioritized risk register, baseline pentest report.

**Implementation detail**

| Task | How to implement | Output / evidence |
| --- | --- | --- |
| Asset inventory | Combine sources: AD/Entra ID computer objects, MDM (Intune/Jamf), cloud inventories (AWS Config, Azure Resource Graph, GCP Cloud Asset Inventory), DHCP/ARP tables, authenticated network discovery. De-duplicate on hostname + MAC + cloud instance ID into a CMDB. | CMDB with owner, criticality, OS, internet-exposure flag for every asset |
| Identity inventory | Export all users, service accounts, groups and role assignments (AD, Entra ID, IAM in each cloud, SaaS admins). Flag dormant (>90 days), shared, and privileged accounts. | Privileged-account register |
| External attack surface | Enumerate owned domains/IP ranges, certificate-transparency logs for subdomains, DNS zone exports, and cloud public IPs/load balancers. Run an authorized external scan against that list only. | List of every internet-facing service with owner and justification |
| Data classification | Define 3–4 tiers (Public / Internal / Confidential / Restricted). Tag data stores (S3 tags, SharePoint labels, DB catalog). | Data map: where Restricted data lives and who can reach it |
| Risk assessment | Score each threat category from the catalog as likelihood × impact for your environment; map to existing controls; record gaps. | Risk register (ID, threat, asset, score, owner, treatment, due date) |
| Baseline pentest | Written scope + rules of engagement signed by the asset owner; external, internal (assumed-breach) and cloud configuration scope. | Report with findings ranked, fed into Phase 1 backlog |

## Phase 1 — Critical quick wins (0–3 months)

*Objective:* close the highest-frequency, highest-impact gaps fast.

- **Identity:** enforce phishing-resistant MFA everywhere; remove/disable default and dormant accounts; ban breached passwords.
- **Patch & backup:** establish a patch cadence (emergency path for criticals); stand up tested, offline/immutable backups.
- **Email & egress:** publish and enforce SPF/DKIM/DMARC; add outbound egress filtering and block known-bad.
- **Exposure reduction:** shut unneeded internet-facing services; fix critical findings from Phase 0.

*Exit criteria:* MFA coverage >95%, critical patches within SLA, restorable backups verified, DMARC at enforcement.

**Implementation detail**

- **MFA rollout.** In the identity provider (e.g. Entra ID Conditional Access, Okta policies), create a policy requiring MFA for all users and all cloud apps, starting in report-only mode for one week. Then enforce in rings: IT → pilot department → everyone. Require FIDO2/passkeys or Windows Hello for Business for admins, and an authentication-strength policy that excludes SMS and voice. Block legacy authentication (IMAP/POP/SMTP AUTH, basic auth), because it bypasses MFA. Keep two break-glass accounts, excluded from Conditional Access, protected by FIDO2 keys in a safe and alerted on any sign-in.
- **Password policy.** Follow NIST SP 800-63B: a minimum of 12–14 characters, no forced periodic rotation, screening against a breached-password list (Entra ID Password Protection / a k-anonymity HIBP check in custom apps), and smart lockout instead of hard lockout.
- **Default and dormant accounts.** Disable accounts inactive for more than 90 days through a scheduled script (e.g. `Search-ADAccount -AccountInactive -TimeSpan 90.00:00:00`). Change or disable vendor default credentials on network gear, printers and appliances, and record each one in the CMDB.
- **Patching.** Define rings: ring 0 (IT/test, day 0), ring 1 (pilot, day 3), ring 2 (broad, day 7), with an emergency path for KEV-listed (CISA Known Exploited Vulnerabilities) CVEs within 72 hours. Tooling: WSUS/Intune/Autopatch for Windows, unattended-upgrades/dnf-automatic or a configuration manager for Linux, and vendor channels for network devices.
- **Backups.** Apply the 3-2-1-1-0 rule: 3 copies, 2 media, 1 offsite, 1 immutable/offline (S3 Object Lock in compliance mode, Azure immutable blob, or tape), and 0 errors on restore tests. Keep backup admin credentials separate from the domain. Run a restore test of one critical system every month and record the time it took against the RTO.
- **Email authentication.** Publish SPF (`v=spf1 include:<provider> -all`) and DKIM signing for every sending service. Then publish DMARC at `p=none; rua=mailto:...` and review the aggregate reports for 2–4 weeks. Move to `p=quarantine`, then `p=reject`. Park non-sending domains with `v=spf1 -all` and `p=reject`.
- **Egress filtering.** Default-deny outbound from servers. Allow only through a proxy or explicit firewall rules. Send DNS through a filtering resolver. Block direct outbound SMB (445), RDP (3389) and other uncommon ports at the perimeter.
- **Exposure reduction.** For every internet-facing service in the Phase 0 list, either justify it with a named owner, put it behind VPN/ZTNA, or turn it off. Track this as tickets with due dates.

## Phase 2 — Harden (3–7 months)

*Objective:* make successful exploitation and lateral movement structurally hard.

- **Segmentation:** segment networks and cloud (VPCs/subnets, security groups); tier identities and restrict admin logon paths.
- **Platform hardening:** apply OS/app hardening baselines; enable compiler/link hardening (NX, ASLR, canary, RELRO, CFI, PIE) for in-house software; harden switches (DHCP snooping, DAI, port security, 802.1X, RA Guard, DTP off); enable Secure Boot/measured boot and IOMMU on fleets that support it.
- **Identity & secrets:** enforce least-privilege IAM; move secrets to a managed store with rotation; adopt dependency pinning/SBOM.
- **Cloud:** block public storage by default, IMDSv2, CSPM scanning, unprivileged containers with seccomp/Pod Security.

*Exit criteria:* segmentation enforced, hardening baselines applied to >90% of assets, no public buckets, secrets out of code.

**Implementation detail**

- **Network segmentation.** Define zones (user, server, management, OT/IoT, guest, DMZ) and write an allowed-flows matrix. Enforce it with firewall rules between VLANs/VRFs and default-deny between zones. Put management interfaces (iLO/iDRAC, switch management, hypervisors) on a management VLAN that is reachable only from jump hosts. Block workstation-to-workstation SMB/RDP/WinRM with the host firewall (GPO: Windows Defender Firewall inbound rules).
- **Identity tiering.** Apply the AD tier model: Tier 0 (DCs, PKI, identity systems), Tier 1 (servers) and Tier 2 (workstations). Tier 0 admins log on only to Tier 0 systems from privileged access workstations (PAWs). Enforce this with GPO "Deny log on" user rights, put privileged users in the Protected Users group, deploy LAPS (Windows LAPS) for local admin passwords, and set `msDS-SupportedEncryptionTypes` to AES only.
- **OS hardening.** Apply CIS Benchmarks or the Microsoft Security Baselines (via Intune security baselines or GPO). For Linux, use CIS or DISA STIG profiles through Ansible/OpenSCAP. Turn on attack surface reduction (ASR) rules, Credential Guard, LSA protection (`RunAsPPL`), and SMB signing required. Disable LLMNR, NBT-NS, WPAD and SMBv1.
- **Compiler and link hardening (in-house C/C++).** Set organization-wide build defaults: `-O2 -D_FORTIFY_SOURCE=3 -fstack-protector-strong -fstack-clash-protection -fcf-protection=full -fPIE -pie -Wl,-z,relro,-z,now -Wl,-z,noexecstack`. On MSVC, use `/GS /guard:cf /DYNAMICBASE /HIGHENTROPYVA /NXCOMPAT /CETCOMPAT`. Fail CI if `checksec` or BinSkim reports a missing mitigation.
- **Switch hardening.** Enable DHCP snooping plus Dynamic ARP Inspection on user VLANs, IP Source Guard, port security (max MACs per port), BPDU Guard on access ports, `switchport nonegotiate` (DTP off), an unused native VLAN, IPv6 RA Guard, and 802.1X/MAB with a NAC (e.g. Cisco ISE, Aruba ClearPass, or open-source FreeRADIUS).
- **Platform/firmware.** Turn on UEFI Secure Boot, TPM 2.0, Kernel DMA Protection/IOMMU (VT-d/AMD-Vi), and a BIOS admin password through vendor tooling (Dell Command | Configure, HP BCU, Lenovo). Use measured boot with remote attestation (Intune device health attestation) where available.
- **Secrets and supply chain.** Move secrets to a managed vault (HashiCorp Vault, AWS Secrets Manager, Azure Key Vault) and use workload identity (IAM roles, OIDC federation) instead of static keys. Add secret scanning (gitleaks/trufflehog, GitHub push protection) as a pre-commit hook and in CI. Pin dependencies with lockfiles and hashes, generate an SBOM (Syft/CycloneDX) on each build, and scan it (Grype/Dependabot/Renovate).
- **Cloud.** Turn on account-level S3 Block Public Access and the equivalent Azure/GCP org policies. Require IMDSv2 (`HttpTokens=required`, enforced by SCP/Config rule). Apply least-privilege IAM generated from access logs (IAM Access Analyzer policy generation). Use service control policies/guardrails to deny disabling CloudTrail/GuardDuty and to restrict regions. In Kubernetes, enforce Pod Security Admission `restricted`, `runAsNonRoot`, `allowPrivilegeEscalation: false`, dropped capabilities, the `RuntimeDefault` seccomp profile, NetworkPolicies default-deny, and an admission policy (Kyverno/Gatekeeper).

## Phase 3 — Detect & respond (6–10 months)

*Objective:* see attacks in progress and respond quickly.

- Deploy EDR to endpoints/servers; centralize logs (endpoint, network, cloud, app, identity) into a SIEM.
- Build detections mapped to the catalog's attack classes (see Part B detection table).
- Write and test incident-response runbooks; run a tabletop exercise; define on-call and escalation.
- Establish vulnerability management with recurring scans and remediation SLAs.

*Exit criteria:* key detections live with tuned alerts, IR runbooks tested, mean-time-to-detect/respond measured.

**Implementation detail**

- **EDR deployment.** Deploy in audit/detect mode to a pilot group, tune exclusions for one or two weeks, then move to block mode fleet-wide. Turn on tamper protection. Track coverage as "EDR-reporting assets ÷ CMDB assets" and alert on any asset that stops reporting for more than 24 hours.
- **Log sources (minimum set).** Windows Security log with advanced audit policy (logon 4624/4625, Kerberos 4768/4769, privileged use 4672, account and group changes 4720/4728/4732, scheduled tasks 4698, service install 7045, process creation 4688 with command line). Sysmon with a maintained config (e.g. SwiftOnSecurity or Olaf Hartong's modular config). Linux auditd + journald. Firewall/proxy/DNS logs. VPN/IdP sign-in logs. Cloud control plane (CloudTrail all regions + organization trail, Azure Activity + Entra sign-in/audit, GCP Cloud Audit Logs). WAF and application auth logs.
- **SIEM.** Normalize to a common schema (e.g. ECS, OCSF or ASIM). Ship logs to a separate security account/subscription with write-once storage (S3 Object Lock). Retain 90 days hot and 1 year or more cold, or as regulation requires.
- **Detection engineering.** Write detections as code (Sigma rules in Git, converted to the SIEM query language). Map every rule to a MITRE ATT&CK technique and to an attack class in the catalog. Each rule has an owner, a severity, a triage runbook link, and a test (e.g. an Atomic Red Team test run in a lab under authorization). Start with high-signal rules: impossible travel, MFA fatigue (many push denials), new inbox forwarding rule, new admin or role assignment, LSASS access, Kerberos RC4 service tickets, DCSync from non-DC, CloudTrail `StopLogging`/`DeleteTrail`, `PutBucketPolicy` making public, mass file renames.
- **IR runbooks.** One runbook per top scenario: account compromise, BEC, ransomware, cloud key leak, web app compromise, lost device, insider data theft. Each has triage questions, containment steps with exact console/CLI actions, evidence to collect, comms templates, and an escalation matrix.
- **Tabletop.** Run a 2–3 hour scenario with technical, legal, comms and an executive. Record decisions, time to each decision, and gaps as tickets.
- **Vulnerability management.** Run authenticated scans weekly (agent-based where possible) and container/image scanning in the registry. Prioritize by CVSS plus EPSS plus KEV plus asset criticality. Auto-create tickets with SLA dates, and report overdue items monthly.

## Phase 4 — Assure & mature (ongoing from ~9 months)

*Objective:* validate continuously and raise the bar.

- Recurring authorized pentests and purple-team exercises to validate detections and controls.
- Advanced controls where justified: hardware roots of trust, side-channel-resistant crypto, HVCI/vulnerable-driver blocklists, phishing-resistant passkeys everywhere.
- Security integrated into SDLC/CI: SAST/DAST, sanitizers, fuzzing, dependency and secret scanning.
- Periodic review of the risk register and this plan.

*Exit criteria:* continuous testing cadence established, findings fed back into the roadmap.

**Implementation detail**

- **Purple teaming.** Each quarter, pick 10–20 ATT&CK techniques from the detection backlog. Run them in an authorized, scoped exercise. For each one, record prevented / detected / missed and the time to alert. Missed items become detection or control tickets.
- **Secure SDLC gates (CI).** Pre-commit: secret scanning and linting. On PR: SAST (Semgrep/CodeQL), dependency scan (SCA), IaC scan (Checkov/tfsec/KICS) and a container image scan. Nightly: DAST against staging (OWASP ZAP baseline in authorized test environments) and fuzzing for parsers (libFuzzer/AFL++ with ASan/UBSan, OSS-Fuzz-style harnesses). Block the merge on critical findings, and allow an exception only with a recorded risk acceptance.
- **Threat modeling.** For every new system or major change, use STRIDE or the "four questions" (What are we building? What can go wrong? What will we do? Did we do a good job?). Store it with the design doc and review it in architecture review.
- **Advanced controls.** Turn on HVCI/Memory Integrity and the Microsoft vulnerable driver blocklist. Use WDAC/AppLocker in enforce mode for servers and PAWs. Move to passkeys for the workforce. Use HSM/KMS-backed keys with rotation, and constant-time crypto libraries (libsodium, BoringSSL) rather than custom implementations.
- **Program review.** Each quarter, review the risk register, metric trends and the year's exercise findings, and re-prioritize the roadmap. Each year, benchmark against a framework (NIST CSF 2.0, CIS Controls v8 IG levels, ISO 27001 Annex A).

## Ownership (RACI-style)

| Workstream | Accountable | Responsible | Consulted | Informed |
| --- | --- | --- | --- | --- |
| Identity & MFA | CISO | IAM / IT | HR, App owners | All staff |
| Patch & vulnerability mgmt | CISO | IT Ops / Platform | App owners | Leadership |
| Network & cloud hardening | Head of Infra | Network / Cloud eng | Security | Auditors |
| Secure SDLC | VP Engineering | Dev teams | Security (AppSec) | Product |
| Logging, SIEM, EDR | SOC Lead | Security Ops | IT, Cloud | Leadership |
| Incident response | CISO | SOC / IR team | Legal, Comms, HR | Executives |
| Backups & recovery | Head of Infra | IT Ops | Business owners | Leadership |
| Awareness & training | CISO | Security + HR | Managers | All staff |

## Program metrics

- MFA coverage %, breached-password hits.
- Patch SLA compliance; mean time to patch criticals.
- % assets on hardening baseline; public-exposure count.
- Backup restore-test success rate and RTO/RPO.
- Mean time to detect (MTTD) and respond (MTTR); detection coverage vs attack classes.
- Phishing-simulation click/report rates.
- Open critical/high findings and age.

---

# Part B — Defense Plan

## Defensive architecture (defense in depth)

```mermaid
flowchart TD
  T["Threats: external, insider, supply chain"] --> P["Perimeter & edge: WAF, DDoS, email auth, DNS filtering"]
  P --> N["Network: segmentation, switch hardening, egress control, TLS"]
  N --> ID["Identity: phishing-resistant MFA, least privilege, PAM"]
  ID --> EP["Endpoint: EDR, hardening baselines, app allowlisting"]
  EP --> APP["Application: input validation, output encoding, secure SDLC"]
  APP --> DAT["Data: encryption, DLP, access control, key management"]
  DAT --> HW["Hardware/firmware: Secure Boot, TPM, IOMMU"]
  HW --> AST["Protected assets"]
  MON["Monitoring & detection"] -. observes all layers .- P
  MON -. observes all layers .- DAT
```

Every layer both **prevents** (blocks the attack) and **feeds detection** (emits telemetry).
The goal is that defeating any one layer still leaves the attacker inside the next.

## Control catalog — prevent / detect / respond

| Attack class | Prevent | Detect | Respond |
| --- | --- | --- | --- |
| Credential attacks | Phishing-resistant MFA, breached-password checks, lockout | Impossible-travel, spray/stuffing patterns, failed-login spikes | Force reset, revoke sessions, block source |
| Web app exploitation | Parameterized queries, encoding, WAF, secure SDLC | WAF alerts, anomalous queries/errors, new endpoints hit | Patch, block, rotate affected creds |
| Phishing / BEC | DMARC enforce, MFA, payment verification workflow | Reported phish, lookalike domains, inbox-rule changes | Isolate account, reset, recall, notify finance |
| Malware / ransomware | EDR, allowlisting, macro blocking, least privilege | EDR behavioral alerts, mass file changes, C2 beaconing | Isolate host, contain spread, restore from backup |
| Lateral movement | Segmentation, tiered admin, disable NTLM, SMB signing | Anomalous auth, pass-the-hash, new admin logons | Contain segment, disable creds, hunt |
| Network / MitM | TLS everywhere, DAI/DHCP snooping, 802.1X | ARP/DHCP anomalies, rogue devices, cert errors | Quarantine port, remove rogue, rotate secrets |
| Cloud / IAM | Least privilege, IMDSv2, no public buckets, CSPM | CloudTrail anomalies, new keys/roles, config drift | Revoke keys, tighten policy, snapshot & investigate |
| DoS / abuse | Rate limits, CDN/scrubbing, resource limits | Traffic spikes, latency, error rates | Scale/scrub, block sources, throttle |
| Data exfiltration | DLP, egress allowlists, encryption | Unusual outbound volume/destinations, DNS tunneling | Block egress, isolate, assess scope, disclose |
| Low-level / endpoint | Hardening (NX/ASLR/CFI), Secure Boot, IOMMU, patching | Integrity monitoring, crash/exploit telemetry | Rebuild from known-good, patch, forensics |

## Detection & monitoring pipeline

```mermaid
flowchart LR
  SRC["Sources: endpoints, network, cloud, apps, identity, DNS"] --> COL["Collect: agents, flow logs, audit logs"]
  COL --> SIEM["SIEM / analytics + normalization"]
  SIEM --> DET["Detections & correlation rules"]
  DET --> AL["Alert, enrich, triage (SOC)"]
  AL --> IR["Incident response"]
  AL --> TUNE["Tune & suppress false positives"]
  TUNE --> DET
```

*Logging priorities:* authentication and privilege use, endpoint process/command lines,
network flow and DNS, cloud control-plane (e.g., CloudTrail), WAF/app logs, and
configuration changes. Protect log integrity (write-once, separate account) and retain per
policy.

## Incident response lifecycle

```mermaid
flowchart LR
  PR["Prepare"] --> DA["Detect & analyze"] --> CO["Contain"] --> ER["Eradicate"] --> RE["Recover"] --> LL["Lessons learned"]
  LL -.-> PR
```

- **Prepare:** IR plan, roles/on-call, contact tree, legal/comms playbooks, backups, tooling, tabletop exercises.
- **Detect & analyze:** validate the alert, scope the incident, classify severity, preserve evidence.
- **Contain:** short-term (isolate hosts/accounts) and long-term (segment, block) containment without tipping off the adversary prematurely.
- **Eradicate:** remove malware/persistence, close the entry vector, rotate credentials and keys.
- **Recover:** restore from clean backups, rebuild from known-good, monitor closely, confirm normal operation.
- **Lessons learned:** post-incident review, root-cause, and feed fixes back into the implementation roadmap.

## Vulnerability & patch management

- Continuous asset discovery and authenticated vulnerability scanning.
- Risk-based remediation SLAs (e.g., critical 7 days, high 30, medium 90), with an emergency path for actively exploited bugs.
- Track exposure against threat intelligence; verify fixes.

## Continuous validation

- Recurring authorized penetration tests against external, internal, and cloud scopes.
- Purple-team exercises that run specific attack techniques to confirm detections fire.
- Secure-SDLC gates in CI: SAST, DAST, dependency and secret scanning, sanitizers, fuzzing.
- Track detection coverage against the catalog's attack classes and close gaps.

## Operating cadence

| Cadence | Activity |
| --- | --- |
| Continuous | Monitoring/SOC, EDR, vulnerability scanning, backups |
| Weekly | Alert review and tuning, patch deployment rings |
| Monthly | Metrics review, access reviews, phishing simulations |
| Quarterly | Tabletop/purple-team exercise, risk-register review, config audits |
| Annually | Full penetration test, IR plan and policy refresh, DR test |

---

*Prepared as a defensive-security planning blueprint. Tailor to your environment; perform all
offensive testing only under written authorization.*
