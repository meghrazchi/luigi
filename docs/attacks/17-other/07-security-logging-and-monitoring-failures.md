# Security logging and monitoring failures

> **Category:** Other common · **Part:** Part II — Common · **Severity:** High · **Related:** [Cloud logging tampering](../14-cloud-container/10-cloud-logging-tampering.md), [PII leakage in logs and telemetry](../30-privacy-data/04-pii-leakage-in-logs-and-telemetry.md), [Insider threat](../17-other/03-insider-threat.md), [Data exfiltration](../15-cryptography-data/07-data-exfiltration.md), [Credential stuffing](../09-authentication-session/01-credential-stuffing.md), [Ransomware](../11-malware-endpoint/01-ransomware.md)
> **Standards:** CWE-778 (Insufficient Logging), CWE-223 (Omission of Security-relevant Information), CWE-117 (Improper Output Neutralization for Logs) / MITRE ATT&CK T1562.002 (Disable Windows Event Logging), T1070.001 (Clear Windows Event Logs), T1562.008 (Disable or Modify Cloud Logs) / OWASP Top 10 2021 A09 Security Logging and Monitoring Failures

## 1. Summary

Security logging and monitoring failures are gaps that let an intrusion proceed unseen: security-relevant events are never recorded, logs are kept locally where an attacker can erase them, nobody reviews alerts, or retention is too short to reconstruct what happened. They do not cause a breach on their own, but they turn a contained incident into a months-long one and leave responders unable to scope it. The control that matters most is centralized, tamper-resistant log collection of a defined set of security events, paired with tested alerts that a named team actually triages.

## 2. How the attack works

This is a defensive weakness that attackers exploit rather than an attack technique in itself. Industry breach reports have repeatedly found that intrusions are often discovered by an outside party (a customer, a regulator, law enforcement) rather than by the victim's own monitoring, and that dwell time is measured in weeks or months.

In depth:
- **Events never generated.** Applications do not log failed logins, authorization denials, admin actions or high-value transactions; operating systems run with default audit policy, so process creation or account changes are not recorded.
- **Logs not collected.** Events exist only on the host or container that produced them. Ephemeral workloads disappear with their logs, and a compromised host can be wiped.
- **Logs tampered with.** An intruder with admin rights clears event logs, stops the logging agent, changes audit policy or disables a cloud audit trail to hide activity. These actions themselves are strong signals if anything is watching for them.
- **Logs collected but not watched.** Data lands in a SIEM with no detections, or alerts fire into an unread mailbox. Alert fatigue from noisy rules causes real alerts to be ignored.
- **Logs unusable.** Missing timestamps or time sync, no user or request identifiers, inconsistent formats, or retention too short to cover the dwell period. Logs that accept unescaped user input can be forged with fake lines (log injection), undermining their evidential value.
- **Logs that leak.** Overcorrecting by logging secrets, tokens or full request bodies creates a new data-exposure problem; logging must be selective.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Initial access via any vector"] --> B["Attacker activity on host or app"]
    B --> C["Security events generated"]
    C --> D["Events shipped off host"]
    D --> E["Detections evaluate events"]
    E --> F["Analyst triages alert"]
    B --> T["Attacker clears logs or stops agent"]
    P1["Audit policy and app security logging"] -.blocks.-> C
    P2["Forwarding agent to central SIEM"] -.blocks.-> T
    P3["Immutable WORM log storage"] -.blocks.-> T
    P4["Detection-as-code with tests"] -.blocks.-> E
    P5["On-call rota and SLAs"] -.blocks.-> F
    T --> D1["Alert on log clear 1102 and agent heartbeat loss"]
```

## 4. Threat model

- **Preconditions:** security-relevant events are not generated, not forwarded, stored where an attacker can modify them, or not reviewed; no alert exists for logging being disabled.
- **Assets at risk / impact:** every other asset indirectly — longer dwell time increases data loss and ransomware blast radius; inability to scope an incident can force worst-case breach notifications; regulatory non-compliance (PCI DSS Requirement 10, SOC 2, ISO/IEC 27001 logging controls).
- **Affected environments:** Windows and Linux servers and endpoints, cloud control planes (AWS CloudTrail, Azure Activity Log, Google Cloud Audit Logs), Kubernetes audit logs, SaaS admin logs, network devices, and custom applications.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Policy | Defined list of mandatory security events per system type | Prevent | P1 |
| Host | Advanced audit policy on Windows, auditd on Linux | Detect | P1 |
| Application | Structured security event logging with user, source and request IDs | Detect | P1 |
| Pipeline | Agents forward logs off-host in near real time | Prevent | P1 |
| Storage | Immutable or write-once storage, separate account, restricted delete | Prevent | P1 |
| Cloud | Organization-wide audit trails that member accounts cannot disable | Prevent | P1 |
| Time | NTP sync on all sources, UTC timestamps | Prevent | P2 |
| SIEM | Detection-as-code, tested rules, coverage mapped to ATT&CK | Detect | P1 |
| Monitoring | Alert on log clearing, agent silence and audit policy change | Detect | P1 |
| Operations | Named triage owner, on-call rota, alert SLAs | Respond | P1 |
| Data | Log sanitization: encode CR/LF, redact secrets and PII | Prevent | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Build a log-source inventory: every host class, cloud account, SaaS tenant, network device and application, and whether its logs reach the SIEM. Compare against the CMDB to find silent sources.
- For each source, check: which events are produced, where they are stored, retention, time sync, and who can delete them.
- Review Windows audit policy with `auditpol /get /category:*` and Linux rules with `auditctl -l`.
- Confirm cloud audit trails are multi-region and organization-wide, and whether data-plane events (for example S3 object-level) are needed.
- List existing detections, when each last fired, and who receives the alert. Run a tabletop: "could we tell what an admin account did last Tuesday?"

### Phase 2 — Implement

1. **Define a minimum security event set** (OWASP Logging Cheat Sheet is a good baseline): authentication success and failure, authorization failures, account and privilege changes, admin actions, input validation failures, application start/stop, and logging configuration changes.
2. **Windows audit policy** via GPO (Computer Configuration > Policies > Windows Settings > Security Settings > Advanced Audit Policy Configuration). Enable command-line capture for process creation.

```powershell
auditpol /set /subcategory:"Logon" /success:enable /failure:enable
auditpol /set /subcategory:"Process Creation" /success:enable
auditpol /set /subcategory:"User Account Management" /success:enable /failure:enable
auditpol /set /subcategory:"Security Group Management" /success:enable
auditpol /set /subcategory:"Audit Policy Change" /success:enable
# Include command line in 4688 events
reg add "HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit" `
  /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f
```

3. **Linux auditd rules** for identity files, privilege use and audit tampering.

```bash
# /etc/audit/rules.d/50-security.rules
-w /etc/passwd -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /etc/sudoers -p wa -k privilege
-w /etc/sudoers.d/ -p wa -k privilege
-w /etc/audit/ -p wa -k audit_config
-w /sbin/auditctl -p x -k audit_tools
-a always,exit -F arch=b64 -S execve -F euid=0 -k root_exec
# Make rules immutable until reboot (place last)
-e 2
```

4. **Structured application security logging.** Log events as JSON with a stable event name, actor, source IP, request ID and outcome; never log passwords, tokens or full card numbers. Use the logging framework's encoder so CR/LF in user input cannot forge lines.

```python
import logging, json

sec_log = logging.getLogger("security")

def log_security_event(event: str, user_id: str | None, src_ip: str,
                       request_id: str, outcome: str, **fields) -> None:
    record = {"event": event, "user_id": user_id, "src_ip": src_ip,
              "request_id": request_id, "outcome": outcome, **fields}
    # json.dumps escapes newlines, preventing log line injection
    sec_log.info(json.dumps(record, default=str))

# usage
log_security_event("auth.login", None, "203.0.113.7", "req-91", "failure",
                   username_hash="sha256:...")
```

5. **Ship logs off-host** with a forwarding agent (Windows Event Forwarding, Azure Monitor Agent, Splunk Universal Forwarder, Elastic Agent, Fluent Bit). Configure local buffering so short outages do not drop events.
6. **Protect the log store.** Write to a separate security account or project; enable object lock or immutable retention; restrict delete rights to a break-glass role.

```hcl
resource "aws_cloudtrail" "org" {
  name                          = "org-trail"
  s3_bucket_name                = aws_s3_bucket.logs.id
  is_organization_trail         = true
  is_multi_region_trail         = true
  include_global_service_events = true
  enable_log_file_validation    = true
  kms_key_id                    = aws_kms_key.logs.arn
}

resource "aws_s3_bucket_object_lock_configuration" "logs" {
  bucket = aws_s3_bucket.logs.id
  rule {
    default_retention {
      mode = "COMPLIANCE"
      days = 365
    }
  }
}
```

7. **Prevent disabling in member accounts** with an organization guardrail (for example an AWS SCP denying `cloudtrail:StopLogging` and `cloudtrail:DeleteTrail`, or Azure Policy requiring diagnostic settings).
8. **Detection-as-code.** Store SIEM rules in version control, peer-review them, and test each with sample events in CI. Map coverage to ATT&CK and track gaps.
9. **Operational ownership.** Route alerts to a ticketing or paging system with severity-based SLAs; review noisy rules monthly to fight alert fatigue.

### Phase 3 — Roll out

- **Pilot:** enable the full audit policy and forwarding on a representative set of servers and one application; measure event volume and SIEM licensing cost.
- **Broad:** extend via GPO, configuration management and IaC to all hosts and accounts; onboard applications in priority order (internet-facing and identity systems first).
- **Enforce:** organization guardrails preventing trail deletion; heartbeat alerts for every source; quarterly coverage review.
- **Compatibility risks:** verbose audit settings increase CPU, disk and ingestion cost; `-e 2` in auditd requires a reboot to change rules. **Rollback:** keep previous GPO and audit rule versions; filter at the forwarder rather than disabling events at the source.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Log-source inventory and event standard | Security architecture | M |
| Host audit policy and forwarding | Platform / endpoint team | M |
| Application security logging | Application developers | M |
| Immutable storage and cloud guardrails | Cloud platform team | S |
| Detection-as-code pipeline | Detection engineering | M |
| Triage rota and SLAs | SOC manager | S |

## 7. Verification and testing

- **Coverage check:** a scheduled SIEM query lists every expected source with its last event time; any source silent beyond its threshold is a finding.
- **Audit policy:** `auditpol /get /category:*` on sample hosts matches the baseline; `auditctl -s` shows `enabled 2` on Linux.
- **End-to-end tests:** in a test environment, generate benign known events (a failed login, adding a test user to a test group) and confirm each arrives in the SIEM and fires the expected alert within the SLA.
- **Tamper resistance:** verify that a non-break-glass role cannot delete log objects or stop the trail (policy simulator or a denied API call in a sandbox account); run `aws cloudtrail validate-logs` for digest integrity.
- **Unit tests:** assert that the security logger escapes newline characters and that redaction removes token and password fields.
- **Purple-team exercise:** an authorized, in-scope exercise replays ATT&CK techniques and records which were detected.

## 8. Detection and monitoring

**Log sources:** Windows Security and System logs, Sysmon, auditd, CloudTrail, Azure Activity Log, Google Cloud Audit Logs, Kubernetes audit log, SIEM ingestion health metrics.

**Key signals:**
- Windows Security event 1102 (audit log cleared), System event 104 (log cleared), event 4719 (system audit policy changed).
- CloudTrail `StopLogging`, `DeleteTrail`, `UpdateTrail`, `PutEventSelectors`.
- Logging agent service stopped, or a source going silent while the host is still reachable.
- auditd `CONFIG_CHANGE` records.

```kql
// Microsoft Sentinel: log clearing, audit policy change, and silent sources
SecurityEvent
| where EventID in (1102, 4719)
| project TimeGenerated, Computer, EventID, Account, Activity
| union (
    Heartbeat
    | summarize LastSeen = max(TimeGenerated) by Computer
    | where LastSeen < ago(30m)
    | project TimeGenerated = LastSeen, Computer, Activity = "Agent silent"
)
```

**Expected false positives:** planned maintenance and decommissioned hosts (keep the inventory current), image rebuilds that reset logs, and administrators changing audit policy through approved change tickets.

## 9. Incident response playbook

1. **Triage:** confirm whether the gap is malicious (log cleared, agent killed) or operational (outage, decommissioning); correlate with other alerts on the same host or account.
2. **Contain:** if tampering is suspected, isolate the host or restrict the account; re-enable the trail or agent immediately and lock its configuration.
3. **Scope:** reconstruct the missing window from secondary sources — EDR telemetry, network flow logs, proxy and DNS logs, identity provider sign-ins, cloud provider logs.
4. **Eradicate:** treat log tampering as evidence of compromise and run the relevant compromise playbook; remove the attacker's access.
5. **Recover:** restore logging from the hardened baseline; backfill any recoverable events; confirm alerts fire.
6. **Lessons learned:** add missing sources and detections, extend retention if the dwell period exceeded it, and record time-to-detect as a metric.

## 10. Implementation checklist

- [ ] Documented minimum security event set per system type
- [ ] Log-source inventory reconciled with the asset inventory
- [ ] Windows advanced audit policy and command-line logging via GPO
- [ ] auditd rules deployed and locked with `-e 2`
- [ ] Applications emit structured security events without secrets
- [ ] All sources forward to a central SIEM with local buffering
- [ ] Log storage immutable, in a separate account, delete restricted
- [ ] Organization-wide cloud trails with guardrails against disabling
- [ ] NTP sync and UTC timestamps on all sources
- [ ] Alerts on events 1102, 104, 4719 and CloudTrail `StopLogging`
- [ ] Silent-source heartbeat alert
- [ ] Detection rules version-controlled and tested in CI
- [ ] Named triage owner, on-call rota and alert SLAs
- [ ] Retention meets regulatory and expected dwell-time needs

## 11. References

- OWASP Top 10 2021 — A09 Security Logging and Monitoring Failures
- OWASP Logging Cheat Sheet
- OWASP Logging Vocabulary Cheat Sheet
- NIST SP 800-92 Guide to Computer Security Log Management
- NIST SP 800-53 Rev. 5 — AU (Audit and Accountability) family
- CIS Critical Security Controls v8 — Control 8 Audit Log Management
- PCI DSS v4.0 — Requirement 10
- Microsoft "Advanced security audit policy settings" documentation
- AWS CloudTrail User Guide — log file integrity validation
