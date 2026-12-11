# Disabling cloud security services and unused-region abuse

> **Category:** Cloud & container · **Part:** Part II — Common · **Severity:** High · **Related:** [Cloud logging tampering](../14-cloud-container/10-cloud-logging-tampering.md), [Cloud resource hijacking](../14-cloud-container/15-cloud-resource-hijacking.md), [Cloud organization guardrail gaps (SCP and org policy)](../14-cloud-container/38-cloud-organization-guardrail-gaps-scp-and-org-policy.md), [Over-permissioned IAM](../14-cloud-container/02-over-permissioned-iam.md), [Security logging and monitoring failures](../17-other/07-security-logging-and-monitoring-failures.md)
> **Standards:** CWE-693 / MITRE ATT&CK T1562.001 / MITRE ATT&CK T1562.008 / MITRE ATT&CK T1535 / MITRE ATT&CK T1578

## 1. Summary

An attacker with privileged cloud access turns off the detection services that would catch them — GuardDuty, Security Hub, AWS Config, Microsoft Defender for Cloud, Google Security Command Center — and then operates in regions the organization never uses, where monitoring was never enabled in the first place. This is a defense-evasion step that is distinct from deleting the audit trail itself ([cloud logging tampering](../14-cloud-container/10-cloud-logging-tampering.md)): here the detection and posture-management layer is suppressed rather than the raw logs. The control that matters most is making every detection service organization-managed from a delegated security account and protected by guardrails that deny disabling it, with coverage forced on in every enabled region including unused ones.

## 2. How the attack works

Detection services are resources configured by API. An identity with the right permissions can suspend a detector, remove protection plans, or stop a recorder as easily as it can launch a server. Just as important, these services are usually enabled per region, so any region the team never adopted is a blind spot by default — and attackers deliberately choose those regions (ATT&CK T1535, unused cloud regions) to run their workloads.

In depth:
- **Disabling threat detection.** `DeleteDetector` or `UpdateDetector` to suspend GuardDuty; `DisableSecurityHub`; `StopConfigurationRecorder` or `DeleteConfigurationRecorder` for AWS Config; disabling Defender for Cloud plans on a subscription; disabling Security Command Center services or detectors.
- **Downgrading, not deleting.** Removing specific finding types, disabling a single Defender plan (for example Defender for Servers while leaving Defender for Storage), or lowering Config recording scope so a health check still shows the service "on".
- **Severing delegated administration.** `DisassociateFromAdministratorAccount` or disabling organization auto-enable so new accounts and regions are unmonitored.
- **Unused-region operation.** Launching compute, creating identities or staging data in a region with no detectors, no Config recorder and no CSPM coverage, then cleaning up before anyone notices.
- **Region gaps at onboarding.** New accounts that join the organization without coverage auto-enabled inherit the gap silently.

Root causes are detection services enabled account-by-account instead of organization-wide, no guardrail preventing their modification, auto-enable turned off for new regions and accounts, and no inventory distinguishing "unused" from "unmonitored."

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker gains privileged cloud credentials"] --> B["Disables or downgrades detection services"]
    B --> C["Severs delegated administration or auto-enable"]
    C --> D["Operates in unused unmonitored region"]
    D --> E["Hidden compute, identity or data actions"]
    O["Org-managed detection from delegated account"] -.blocks.-> B
    S["SCP or org policy denying detection changes"] -.blocks.-> B
    R["Auto-enable new regions and accounts"] -.blocks.-> C
    G["Guardrail denying unused regions"] -.blocks.-> D
    B --> D1["Alert on DeleteDetector DisableSecurityHub"]
    D --> D2["Alert on API activity in unused region"]
```

## 4. Threat model

- **Preconditions:** attacker holds an identity with permissions on detection services (`guardduty:*`, `securityhub:*`, `config:*`, `Microsoft.Security/*`, `securitycenter.*`) or on organization administration; detection is not org-enforced or not auto-enabled for all regions and accounts.
- **Assets at risk / impact:** detection coverage and mean-time-to-detect; compliance posture (CIS, PCI DSS, SOC 2); the organization's ability to notice resource hijacking, data theft and persistence while they happen.
- **Affected environments:** AWS GuardDuty, Security Hub, Config, Detective, Inspector, Macie; Azure Microsoft Defender for Cloud and Defender plans; Google Security Command Center, Event Threat Detection; all enabled and all unused regions in each.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Architecture | Detection services managed organization-wide from a delegated security account | Prevent | P1 |
| Coverage | Auto-enable detection for all current and new accounts and regions | Prevent | P1 |
| Guardrail | SCP / Azure Policy deny / Org Policy denying disable of detection services | Prevent | P1 |
| Region | Deny or alert on activity in regions not approved for use | Prevent | P1 |
| IAM | Remove detection-service permissions from workload admin roles | Prevent | P2 |
| Posture | Continuous config check that each service is enabled everywhere | Detect | P1 |
| Monitoring | Real-time alerts on detection-service disable or downgrade events | Detect | P1 |
| Response | Playbook to re-enable, assume compromise and sweep unused regions | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- AWS: confirm GuardDuty, Security Hub and Config are enabled in every account and region and whether a delegated administrator and auto-enable are configured (`aws guardduty list-detectors`, `aws guardduty get-master-account`, `aws securityhub describe-hub`, `aws configservice describe-configuration-recorder-status`).
- Identify which roles and permission sets hold detection-service modification permissions.
- Azure: review Defender for Cloud plan coverage per subscription and whether a policy enforces it tenant-wide (`az security pricing list`).
- Google Cloud: confirm Security Command Center is activated at the organization level and which services/detectors are enabled.
- Build a region inventory: which regions hold resources or API activity, and which are truly unused; confirm detection is on in the unused ones too.

### Phase 2 — Implement

1. **Delegate administration and auto-enable.** Make detection organization-managed from a security account and auto-enable for new accounts and regions, so coverage cannot drift.

```bash
# AWS: delegate GuardDuty admin and auto-enable for the organization
aws guardduty enable-organization-admin-account --admin-account-id 999988887777
aws guardduty update-organization-configuration \
  --detector-id 12abc34d567e8fa901bc2d34e56789f0 \
  --auto-enable-organization-members ALL
```

2. **Guardrail against disabling.** Deny modification of detection services in all member accounts except a break-glass security role.

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Sid": "ProtectDetectionServices",
    "Effect": "Deny",
    "Action": [
      "guardduty:DeleteDetector", "guardduty:UpdateDetector",
      "guardduty:DisassociateFromAdministratorAccount",
      "securityhub:DisableSecurityHub",
      "config:StopConfigurationRecorder", "config:DeleteConfigurationRecorder",
      "inspector2:Disable", "macie2:DisableMacie", "detective:DeleteGraph"
    ],
    "Resource": "*",
    "Condition": { "ArnNotLike": {
      "aws:PrincipalArn": "arn:aws:iam::*:role/SecurityBreakGlass" } }
  }]
}
```

3. **Unused-region guardrail.** Deny actions outside approved regions (exempting global services), so an attacker cannot pivot into a blind spot.

```json
{
  "Sid": "DenyUnapprovedRegions",
  "Effect": "Deny",
  "NotAction": ["iam:*", "organizations:*", "sts:*", "cloudfront:*", "route53:*"],
  "Resource": "*",
  "Condition": {
    "StringNotEquals": { "aws:RequestedRegion": ["eu-west-1", "eu-central-1"] },
    "ArnNotLike": { "aws:PrincipalArn": "arn:aws:iam::*:role/break-glass" }
  }
}
```

4. **Azure.** Enforce Defender for Cloud plans with policy (built-in initiatives such as "Microsoft Cloud Security Benchmark" and `DeployIfNotExists` definitions that configure Defender plans) assigned at the management-group root; set "Allowed locations" to restrict regions; apply resource locks on the policy assignments.
5. **Google Cloud.** Activate Security Command Center at the organization level with the Premium/Enterprise tier for org-wide detectors; apply the `constraints/gcp.resourceLocations` organization policy to restrict regions; restrict `securitycenter.*` admin roles to the security team.
6. **Remove detection rights from workload admins.** Ensure custom admin roles exclude `guardduty:*`, `securityhub:*`, `config:Stop*`/`Delete*`, `Microsoft.Security/*` write and SCC admin permissions.
7. **Continuous posture check.** Use AWS Config / Azure Policy / SCC to confirm each service is enabled in every region and account, raising high-severity findings on gaps.

### Phase 3 — Roll out

- **Pilot:** apply the SCP and region policy to a sandbox OU; confirm pipelines and legitimate tooling still function.
- **Broad:** attach to all workload OUs; delegate administration and auto-enable in every region, including unused ones.
- **Enforce:** account-vending provisions new accounts with detection on and guardrails attached; posture checks alarm on any deviation.
- **Compatibility risks:** region SCPs can break disaster-recovery or global-service flows; enabling detection in all regions has a small cost. **Rollback:** keep DR regions in a separate OU with their own approved-region list; detach the SCP from an OU rather than disabling services.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Delegated administration and auto-enable | Cloud security | M |
| SCP and region guardrails | Cloud security | S |
| Azure Policy / SCC org enablement | Cloud security | M |
| Role permission cleanup | IAM team | M |
| Posture checks and dashboards | Detection engineering | S |
| Unused-region inventory | Cloud platform team | S |

## 7. Verification and testing

- **Coverage:** GuardDuty, Security Hub and Config show enabled with a delegated admin and auto-enable in every region; Defender for Cloud plans show enabled on every subscription; SCC shows organization-level activation.
- **Guardrail test:** from a member-account admin role in a sandbox, attempt `DeleteDetector` or `DisableSecurityHub` and confirm `AccessDenied` with an explicit SCP deny.
- **Region test:** attempt a `RunInstances --dry-run` in an unapproved region and confirm the explicit deny.
- **Posture:** AWS Config conformance pack / Security Hub controls for "GuardDuty should be enabled" and "Config should be enabled" are compliant across accounts.
- **Gap drill:** disable a service in a test account and confirm the disable alert fires and the posture check flags it.

## 8. Detection and monitoring

**Log sources:** CloudTrail management events (captured by the org trail even when a member service is altered), Azure Activity Log, Google Cloud Admin Activity audit logs, and the ingestion/health metrics of each detection service.

**Key signals:**
- AWS `DeleteDetector`, `UpdateDetector`, `DisableSecurityHub`, `StopConfigurationRecorder`, `DisassociateFromAdministratorAccount`, `Disable` (Inspector), `DisableMacie`.
- Azure `Microsoft.Security/pricings/write` lowering a plan to Free, or deleting policy assignments.
- Google Cloud `DeleteServiceAccount` on SCC service agents or disabling of SCC services.
- First-ever API activity or resource creation in a region previously showing no usage.

```yaml
title: Cloud Detection Service Disabled or Downgraded
logsource:
  product: aws
  service: cloudtrail
detection:
  selection:
    eventName:
      - DeleteDetector
      - UpdateDetector
      - DisableSecurityHub
      - StopConfigurationRecorder
      - DeleteConfigurationRecorder
      - DisassociateFromAdministratorAccount
  condition: selection
level: high
```

**Expected false positives:** planned changes by the security team through IaC, account decommissioning, and service migrations between delegated administrators.

## 9. Incident response playbook

1. **Triage:** identify the principal, source IP and session that disabled or downgraded the service; treat as confirmed compromise unless a change ticket matches.
2. **Contain:** re-enable the service immediately, disable the principal's credentials and revoke active sessions.
3. **Scope:** sweep all regions — especially unused ones — for resources, identities and keys created during the blind window, using the organization trail and any SIEM copy.
4. **Eradicate:** remove attacker persistence (new users, keys, roles, trust changes) and close the access path.
5. **Recover:** re-attach guardrails and auto-enable if missing; verify coverage in every region and account.
6. **Lessons learned:** add the missing guardrail or auto-enable setting and document the detection gap for any regulatory reporting.

## 10. Implementation checklist

- [ ] GuardDuty, Security Hub and Config organization-managed with delegated admin
- [ ] Auto-enable configured for all current and new accounts and regions
- [ ] Defender for Cloud plans enforced tenant-wide by policy
- [ ] Security Command Center activated at the organization level
- [ ] SCP / policy denies disabling detection services outside break-glass
- [ ] Guardrail denies or alerts on activity in unused regions
- [ ] Workload admin roles have no detection-service modification permissions
- [ ] Continuous posture check confirms coverage everywhere
- [ ] Alerts on detection-service disable and downgrade events
- [ ] Alerts on first-time activity in previously unused regions
- [ ] IR playbook includes re-enable and multi-region sweep

## 11. References

- Amazon GuardDuty User Guide — Managing accounts with AWS Organizations and auto-enable
- AWS Security Hub User Guide — Designating a delegated administrator
- AWS Config Developer Guide — Multi-account multi-region data aggregation
- Microsoft Learn — Enable Microsoft Defender for Cloud plans with Azure Policy
- Google Cloud — Activating Security Command Center for an organization
- MITRE ATT&CK T1562.001 Impair Defenses: Disable or Modify Tools and T1535 Unused/Unsupported Cloud Regions
- CIS Benchmarks for AWS, Azure and Google Cloud — Monitoring and logging sections
- NIST SP 800-53 Rev. 5 — SI-4 System Monitoring
