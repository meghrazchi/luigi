# Fake recruitment and job scams

> **Category:** Social engineering · **Part:** Part II — Common · **Severity:** High · **Related:** [Spear phishing](../12-social-engineering/02-spear-phishing.md), [Insider threat](../17-other/03-insider-threat.md), [Malicious package typosquatting](../17-other/02-malicious-package-typosquatting.md), [Infostealer](../11-malware-endpoint/13-infostealer.md), [Social media and angler phishing](../12-social-engineering/16-social-media-and-angler-phishing.md)
> **Standards:** MITRE ATT&CK T1566.003 / T1585.001 / T1204.002 / T1656 / CAPEC-98

## 1. Summary

Fake recruitment scams run in two directions. Outbound, attackers pose as recruiters for attractive jobs and send employees "skills tests", coding assignments or offer documents that install malware or steal credentials — the long-running Lazarus "Operation Dream Job" and "Contagious Interview" campaigns target developers, crypto and defense staff this way. Inbound, fraudulent candidates (notably North Korean IT workers using stolen or synthetic identities) get hired and gain legitimate insider access. The controls that matter most are running untrusted code only in isolated environments and verifying the real identity of every hire before access is granted.

## 2. How the attack works

**Outbound (employees targeted as candidates):**
- Attackers create convincing recruiter profiles on LinkedIn or job boards, sometimes impersonating real recruiters or companies, and approach engineers, finance staff and executives with well-paid roles.
- After rapport over LinkedIn, WhatsApp or Telegram, they send a job description PDF, a trojanized PDF reader or VPN client, or a coding challenge hosted on GitHub/GitLab/Bitbucket. Running `npm install` or the project's build step executes malicious dependencies or scripts that drop infostealers and backdoors (for example the BeaverTail and InvisibleFerret families reported in Contagious Interview).
- Victims often run the test on their work laptop, giving the attacker a foothold in the corporate network, source code and crypto wallets. The 2022 Ronin bridge theft was widely reported to have started with a fake job offer PDF sent to an engineer.

**Inbound (attackers as candidates):**
- Fraudulent applicants use stolen or fabricated identities, AI-enhanced photos and sometimes real-time face filters in video interviews, with "laptop farms" in the hiring country to receive company devices.
- Once employed, they draw salaries for sanctioned regimes and may exfiltrate data or extort the employer after termination. US agencies have issued repeated advisories on DPRK IT workers since 2022.

**Consumer job scams** (fake offers requiring upfront payment, check-cashing or "task" schemes) also abuse your brand; they are covered under brand protection in [Social media and angler phishing](../12-social-engineering/16-social-media-and-angler-phishing.md).

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Fake recruiter profile approaches employee"] --> B["Move to WhatsApp or Telegram"]
    B --> C["Coding test or offer file sent"]
    C --> D["Code run on work device"]
    D --> E["Infostealer or backdoor installed"]
    E --> F["Credential, code or crypto theft"]
    G["Fraudulent candidate applies"] --> H["Interview with synthetic identity"]
    H --> I["Hired, receives laptop and access"]
    I --> F
    T["Training: report unsolicited recruiter contact"] -.blocks.-> B
    S["Untrusted code only in sandbox or devcontainer"] -.blocks.-> D
    AC["Application control and EDR on developer endpoints"] -.blocks.-> E
    IV["Identity verification and in-person or verified-ID onboarding"] -.blocks.-> H
    DS["Device shipped only to verified address"] -.blocks.-> I
    E --> D1["Detect: node or python spawning shell and network beacons"]
    I --> D2["Detect: remote access tools or KVM indicators on new hire laptop"]
```

## 4. Threat model

- **Preconditions:** employees list roles and skills publicly; developers can run arbitrary repositories on corporate endpoints with access to secrets; hiring is fully remote with identity checked only by documents over video; laptops can be shipped to any address.
- **Assets at risk / impact:** source code, cloud and CI/CD credentials, crypto wallets and signing keys, customer data, payroll funds paid to sanctioned entities (legal exposure), and insider-level persistent access.
- **Affected environments:** software, fintech, crypto, defense and aerospace companies; remote-first employers; developer endpoints with Node.js/Python toolchains; HR applicant tracking systems.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Endpoint | Run untrusted repositories only in disposable VMs, devcontainers or cloud dev environments with no corporate credentials | Prevent | P1 |
| Endpoint | EDR and application control on developer machines; block unsigned loaders in user-writable paths | Prevent/Detect | P1 |
| Secrets | No long-lived secrets on laptops; short-lived cloud credentials and hardware-backed SSH/Git signing keys | Prevent | P2 |
| People | Policy and training: report unsolicited recruiter contact and never run external tests on work devices | Prevent | P2 |
| Hiring | Document verification plus liveness / verified-ID check, consistent identity across interviews | Prevent | P1 |
| Hiring | Background and reference checks through independently sourced contacts | Prevent | P1 |
| Onboarding | Ship devices only to verified addresses; first-day identity re-check | Prevent | P1 |
| Payroll | Flag payroll accounts in mismatched names or frequent changes | Detect | P2 |
| Monitoring | New-hire device telemetry for remote access tools and impossible-travel VPN patterns | Detect | P1 |
| Response | Coordinated HR, legal and security offboarding playbook | Respond | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Survey developers on how they handle external code (interview tests, open-source PRs, vendor samples) and where it runs.
- Check which secrets live on developer laptops (cloud keys in `~/.aws/credentials`, tokens in `.npmrc`, browser-saved sessions, wallet extensions).
- Review the hiring workflow: where identity is verified, who verifies it, how references are sourced, and where devices are shipped.
- Query HR and IT data for new hires whose shipping address, payroll bank account and stated location disagree.

### Phase 2 — Implement

1. **Isolate untrusted code.** Provide a standard disposable environment (cloud dev environment, Windows Sandbox, a throwaway VM, or a devcontainer with no mounted credentials and outbound network restricted) and require it for any code from outside the organization.

```json
{
  "name": "untrusted-code-sandbox",
  "image": "mcr.microsoft.com/devcontainers/base:ubuntu",
  "runArgs": ["--network=none", "--cap-drop=ALL", "--security-opt=no-new-privileges"],
  "mounts": [],
  "remoteEnv": { "AWS_PROFILE": "", "GITHUB_TOKEN": "" },
  "postCreateCommand": "echo 'Sandbox: no network, no host credentials'"
}
```

2. **Disable install scripts by default** for external projects so dependency lifecycle scripts do not run automatically.

```ini
# ~/.npmrc for the sandbox user (and recommended for reviewing unknown projects)
ignore-scripts=true
audit=true
```

3. **Harden developer endpoints.** EDR in block mode, ASR rules (for example "Block executable files from running unless they meet a prevalence, age, or trusted list criterion"), and removal of long-lived cloud keys in favor of SSO-issued short-lived credentials.
4. **Publish a recruiter-contact policy.** Employees report unsolicited offers involving tests or downloads to security; HR publishes the company's real recruiting domains and states it never requests payment or software installs.
5. **Strengthen candidate identity verification.** Use a document-plus-liveness identity verification service before offer; require cameras on for interviews; check the same person appears across all rounds; call references via independently found numbers; verify prior employers through official channels.
6. **Secure onboarding.** Ship devices only to the verified home address (no freight forwarders or changed addresses at the last minute); re-verify identity on day one via video with ID or in person; enroll MFA only after verification.
7. **Monitor new-hire devices** for 90 days with tighter alerting on remote access tools, KVM-over-IP indicators and VPN logins from unexpected countries.

### Phase 3 — Roll out

- **Pilot:** engineering teams most targeted (blockchain, infrastructure, security) adopt the sandbox and `ignore-scripts` default.
- **Broad:** all developers; integrate the recruiter-contact policy into security awareness.
- **Enforce:** hiring checks mandatory for all remote hires and contractors (including staffing agencies via contract clauses).
- **Compatibility risks:** `ignore-scripts` breaks packages with native builds; stricter onboarding lengthens time to hire. **Rollback:** allow scripts per-project after review; keep identity checks but parallelize them with other onboarding steps.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Sandbox environments and developer guidance | Platform / developer experience | M |
| Endpoint hardening and secret removal | Endpoint engineering / cloud security | M |
| Candidate identity verification and reference process | HR / talent acquisition | M |
| Device shipping and day-one verification | IT asset management | S |
| New-hire monitoring rules | SOC | S |
| Employee policy and training | Security awareness | S |

## 7. Verification and testing

- **Sandbox:** inside the devcontainer, confirm there is no network (`curl` to an external host fails) and no host credential files are visible.
- **npm config:** `npm config get ignore-scripts` returns `true` for the sandbox profile.
- **Endpoint:** check ASR rule state with `Get-MpPreference | Select AttackSurfaceReductionRules_Ids, AttackSurfaceReductionRules_Actions` on developer devices.
- **Hiring audit:** sample recent remote hires and confirm each record has an identity verification result, independently verified references and a matching shipping address.
- **Exercise:** run an authorized, in-scope phishing simulation using a recruiter pretext and measure report rates.

## 8. Detection and monitoring

**Log sources:** EDR process and network telemetry, proxy/DNS logs, HRIS and payroll change logs, VPN and IdP sign-in logs, user reports.

**Key signals:**
- `node`, `python` or `npm` processes spawning shells, PowerShell or curl to newly seen domains, or reading browser profile and wallet extension paths.
- New hires with remote access tools, multiple simultaneous logins, or VPN egress from countries inconsistent with their record.
- Payroll bank account changes shortly after onboarding.

```kql
DeviceProcessEvents
| where Timestamp > ago(7d)
| where InitiatingProcessFileName in~ ("node.exe","python.exe","pythonw.exe")
| where FileName in~ ("powershell.exe","cmd.exe","curl.exe","wscript.exe","mshta.exe")
| where InitiatingProcessFolderPath has_any (@"\Downloads\", @"\Desktop\", @"\AppData\Local\Temp\")
| project Timestamp, DeviceName, AccountName, InitiatingProcessCommandLine, ProcessCommandLine
| order by Timestamp desc
```

**Expected false positives:** legitimate build tooling that shells out, developers working from Downloads, and staff traveling or working remotely abroad with approval.

## 9. Incident response playbook

1. **Triage (outbound):** identify the repository or file run, the device and the time; collect the recruiter's profile and messages before they are deleted.
2. **Contain:** isolate the device; revoke the user's sessions, tokens, SSH keys and cloud credentials; rotate any secrets present on the device; move crypto assets from exposed wallets.
3. **Triage (inbound):** if a fraudulent hire is suspected, involve HR and legal before confronting; preserve logs and device images.
4. **Contain (inbound):** disable access in a single coordinated action, recover the device, and block payroll; report to law enforcement (in the US, FBI) because sanctions law may apply.
5. **Eradicate and recover:** reimage affected devices; review code commits and data access by the account; notify the impersonated recruiter or company and the platform (LinkedIn) to remove fake profiles.
6. **Lessons learned:** add indicators to blocklists, update the hiring checklist with the gap exploited, and share anonymized details with industry peers.

## 10. Implementation checklist

- [ ] Disposable sandbox available and required for external code
- [ ] `ignore-scripts=true` default for reviewing unknown Node projects
- [ ] EDR and ASR rules enforced on developer endpoints
- [ ] Long-lived cloud and Git secrets removed from laptops
- [ ] Recruiter-contact reporting policy published and trained
- [ ] Document plus liveness identity verification before offers
- [ ] References verified through independently sourced contacts
- [ ] Devices shipped only to verified addresses; day-one identity re-check
- [ ] New-hire device monitoring for remote access tools and location anomalies
- [ ] Joint HR, legal and security playbook for fraudulent hires

## 11. References

- FBI, US Department of State and US Treasury — Guidance on the Democratic People's Republic of Korea Information Technology Workers (2022) and subsequent FBI PSAs
- CISA — North Korean state-sponsored cyber actor advisories
- Microsoft Threat Intelligence and Google Threat Intelligence reporting on DPRK fake recruiter and IT worker operations
- npm documentation — `ignore-scripts` configuration
- Microsoft Learn — Attack surface reduction rules reference
- FTC — Job scams consumer guidance
- MITRE ATT&CK T1566.003 Spearphishing via Service; T1585.001 Establish Accounts: Social Media Accounts
