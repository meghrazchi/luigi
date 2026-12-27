# Cloud administration command and run command abuse

> **Category:** Cloud & container · **Part:** Part II — Common · **Severity:** High · **Related:** [Over-permissioned IAM](../14-cloud-container/02-over-permissioned-iam.md), [IAM privilege escalation paths](../14-cloud-container/17-iam-privilege-escalation-paths.md), [Cloud persistence mechanisms](../14-cloud-container/23-cloud-persistence-mechanisms.md), [Cloud ransomware](../14-cloud-container/14-cloud-ransomware.md), [Cloud logging tampering](../14-cloud-container/10-cloud-logging-tampering.md), [Living off the land binaries (LOLBins)](../11-malware-endpoint/17-living-off-the-land-binaries-lolbins.md)
> **Standards:** MITRE ATT&CK T1651 (Cloud Administration Command), T1059.009 (Cloud API), T1021.007 (Cloud Services) / CWE-250

## 1. Summary

Cloud providers ship agents and APIs that let administrators run commands on virtual machines without network access: AWS Systems Manager Run Command and Session Manager, Azure Run Command and VM extensions, and Google Cloud OS Login, serial console and guest startup scripts. Anyone who obtains a cloud identity with permission to call these APIs gains remote code execution, often as root or SYSTEM, on every managed instance, bypassing network segmentation, bastions and SSH key controls. The control that matters most is treating run-command permissions as administrative access to the guest: restrict them to a small set of roles, scope them to tagged instances and approved documents, and log and alert on every invocation.

## 2. How the attack works

The management agent on each instance (SSM Agent, Azure VM Agent, Google guest environment) polls the cloud control plane and executes what an authorized API call tells it to. Authorization lives entirely in cloud IAM, not in the operating system.

In depth:
- **Execution from stolen credentials.** An attacker with leaked access keys, a compromised CI role or a hijacked console session calls the run-command API against instance IDs and gets command output back through the API or an output bucket, without touching the network path to the VM.
- **Broad permissions.** Policies such as `ssm:SendCommand` on `*`, the Azure Virtual Machine Contributor role (which includes `Microsoft.Compute/virtualMachines/runCommand/action`), or `compute.instances.setMetadata` (which allows changing startup scripts and SSH keys) are often granted to developers and automation far beyond need.
- **Lateral movement and escalation.** Commands run as a privileged local user and can read the instance role's credentials, so a low-privileged cloud identity can move into a higher-privileged instance role.
- **Interactive sessions.** Session Manager, serial console access and Azure Bastion-less run commands give interactive shells that do not appear in SSH logs.
- **Mass execution.** Run command targets can be tag-based or fleet-wide, so one call can deploy ransomware or miners to every managed host; threat actors have used these features in cloud intrusions to spread tooling.

ATT&CK tracks this as T1651 Cloud Administration Command.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker obtains cloud identity or session"] --> B["Calls run command or session API"]
    B --> C["Management agent executes as root or SYSTEM"]
    C --> D["Reads instance role credentials and data"]
    C --> E["Fleet-wide execution of tooling"]
    P1["Run command permissions only for break-glass and automation roles"] -.blocks.-> B
    P2["Scope by instance tag and approved documents"] -.blocks.-> B
    P3["MFA and conditional access for console and session start"] -.blocks.-> A
    P4["Session logging to protected storage"] -.blocks.-> E
    D1["CloudTrail and Activity Log alerts on SendCommand and runCommand"] -.detects.-> B
```

## 4. Threat model

- **Preconditions:** managed instances run a management agent; an attacker controls a cloud principal allowed to invoke run command, sessions, extensions or metadata changes for those instances.
- **Assets at risk / impact:** every managed VM's data and credentials, instance roles' cloud permissions, availability of the fleet (ransomware, wipers), and the integrity of audit trails on the guests.
- **Affected environments:** AWS EC2 and hybrid nodes managed by Systems Manager; Azure VMs and Arc-enabled servers (Run Command, Custom Script Extension); Google Compute Engine (OS Login, metadata SSH keys, startup scripts, serial console); managed Kubernetes node pools built on these VMs.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| IAM | Grant run-command and session actions only to named admin and automation roles | Prevent | P1 |
| IAM | Scope `ssm:SendCommand` to tagged instances and approved document ARNs | Prevent | P1 |
| IAM | Custom Azure roles without `runCommand/action` and extension write for developers | Prevent | P1 |
| GCP | Enforce OS Login and disable serial port access via organization policy | Prevent | P1 |
| Identity | MFA and conditional access for principals that can start sessions | Prevent | P2 |
| Logging | Session Manager and Run Command output logged to a protected bucket or workspace | Detect | P2 |
| Monitoring | Alert on every run-command invocation outside automation and change windows | Detect | P1 |
| Response | Runbook to revoke the principal and quarantine targeted instances | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- List principals with `ssm:SendCommand`, `ssm:StartSession`, `ssm:CreateAssociation`, Azure `virtualMachines/runCommand/action` or `extensions/write`, and GCP `compute.instances.setMetadata`, `compute.projects.setCommonInstanceMetadata` or `roles/compute.osAdminLogin`.
- Check Organization Policy for `compute.requireOsLogin` and `compute.disableSerialPortAccess`.
- Review whether Session Manager logging and Run Command output logging are configured, and who can modify them.
- Baseline normal invocation volume and callers from CloudTrail and Azure Activity Log.

### Phase 2 — Implement

1. **Scope SSM permissions** to tagged instances and specific documents.

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Sid": "PatchOnlyOnTaggedInstances",
    "Effect": "Allow",
    "Action": "ssm:SendCommand",
    "Resource": [
      "arn:aws:ssm:*::document/AWS-RunPatchBaseline",
      "arn:aws:ec2:*:111122223333:instance/*"
    ],
    "Condition": {
      "StringEquals": { "ssm:resourceTag/PatchGroup": "web" }
    }
  }]
}
```

2. **Org guardrail.** Use an SCP to deny `ssm:SendCommand` and `ssm:StartSession` except for named roles, with `aws:PrincipalArn` conditions.
3. **Azure.** Remove built-in contributor roles from developers on production VMs; create custom roles that exclude `Microsoft.Compute/virtualMachines/runCommand/action` and `Microsoft.Compute/virtualMachines/extensions/write`; use Privileged Identity Management for time-bound activation.
4. **Google Cloud.** Enforce `constraints/compute.requireOsLogin` and `constraints/compute.disableSerialPortAccess`; grant `roles/compute.osAdminLogin` through time-bound IAM conditions; block project-wide SSH keys.
5. **Logging.** Send Session Manager transcripts and Run Command output to a bucket in a log archive account with object lock; for Azure, route Activity Log to a protected Log Analytics workspace.
6. **Session preferences.** Configure Session Manager to run as a non-root user by default and require KMS encryption for sessions.

### Phase 3 — Roll out

- **Pilot:** apply scoped policies to one environment and confirm patching and automation still work.
- **Broad:** remove broad grants from human roles; move ad hoc access to just-in-time elevation.
- **Enforce:** activate SCPs and organization policies; alert on any invocation from unapproved principals.
- **Compatibility risks:** patching, inventory and backup automation depend on these APIs; list them first. **Rollback:** temporary exception tags with expiry.

### Owners and effort

| Task | Owner role | Effort (S/M/L) |
| --- | --- | --- |
| Permission inventory | Cloud security | S |
| Scoped policies and custom roles | Cloud platform team | M |
| Organization guardrails | Cloud platform team | S |
| Session and output logging | Platform engineering | S |
| Detection rules and runbook | SOC / detection engineering | M |

## 7. Verification and testing

- **Policy tests:** use the IAM policy simulator or Azure `az role` checks to confirm developer roles cannot invoke run command on production instances.
- **Guardrail test:** from a non-approved test role, attempt a benign run-command call against a test instance and confirm explicit deny.
- **Logging test:** run an approved diagnostic document and confirm the transcript reaches the protected log store and cannot be deleted by the operator role.
- **GCP check:** `gcloud resource-manager org-policies describe` shows OS Login required and serial port access disabled.

## 8. Detection and monitoring

**Log sources:** AWS CloudTrail (`SendCommand`, `StartSession`, `CreateAssociation`), Azure Activity Log (`Microsoft.Compute/virtualMachines/runCommand/action`, extension writes), Google Cloud Audit Logs (`setMetadata`, serial port connections), guest EDR.

**Key signals:** invocations by principals not in the automation allowlist; fleet-wide targets; commands outside change windows; sessions started from new IPs or countries; changes to logging preferences.

```kql
AzureActivity
| where OperationNameValue in~ (
    "MICROSOFT.COMPUTE/VIRTUALMACHINES/RUNCOMMAND/ACTION",
    "MICROSOFT.COMPUTE/VIRTUALMACHINES/EXTENSIONS/WRITE")
| where ActivityStatusValue == "Success"
| where Caller !in ("automation-sp@example.com")  // placeholder allowlist
| summarize targets=dcount(_ResourceId), first=min(TimeGenerated) by Caller, CallerIpAddress
```

**Expected false positives:** patch and configuration management automation, incident responders using approved runbooks.

## 9. Incident response playbook

1. **Triage:** list invocations, callers, targets and command content or document names; retrieve output logs.
2. **Contain:** disable or revoke the calling principal's credentials and sessions; isolate targeted instances with restrictive security groups.
3. **Eradicate:** rebuild affected instances from known-good images; rotate instance role credentials and any secrets read on the hosts.
4. **Recover:** restore data from backups; re-enable automation through scoped roles only.
5. **Lessons learned:** narrow run-command grants further and add alerts for any new principal using them.

## 10. Implementation checklist

- [ ] Inventory of principals with run-command, session, extension and metadata permissions
- [ ] SSM permissions scoped to tags and approved documents
- [ ] Azure custom roles exclude run command and extension writes for developers
- [ ] GCP OS Login enforced and serial port access disabled
- [ ] SCP limits run command to named roles
- [ ] Session and output logs in protected storage
- [ ] Alert on every invocation outside the automation allowlist
- [ ] Incident runbook for instance quarantine and credential revocation

## 11. References

- MITRE ATT&CK T1651 Cloud Administration Command; T1059.009 Command and Scripting Interpreter: Cloud API
- AWS documentation — Systems Manager Run Command, Session Manager logging and IAM condition keys
- Microsoft Learn — Run scripts in your VM by using Run Command; Azure built-in roles
- Google Cloud documentation — OS Login, organization policy constraints for Compute Engine
- CIS Amazon Web Services Foundations Benchmark; CIS Microsoft Azure Foundations Benchmark
