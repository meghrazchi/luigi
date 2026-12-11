# Exposed RDP

> **Category:** Network · **Part:** Part II — Common · **Severity:** Critical · **Related:** [Password brute force](../09-authentication-session/02-password-brute-force.md), [Password spraying](../09-authentication-session/03-password-spraying.md), [Ransomware](../11-malware-endpoint/01-ransomware.md), [VPN appliance exploitation](../10-network/18-vpn-appliance-exploitation.md), [Port scanning / recon](../10-network/06-port-scanning-recon.md), [MFA bypass](../09-authentication-session/09-mfa-bypass.md)
> **Standards:** MITRE ATT&CK T1133, T1021.001, T1110 / CAPEC-49 / CIS Controls v8 12.7, 13.5

## 1. Summary

Exposed RDP means Windows Remote Desktop (TCP/UDP 3389 by default) is reachable directly from the internet or from broad untrusted networks. Internet-wide scanning finds such hosts within minutes, after which they face constant password guessing, credential stuffing with leaked passwords, and exploitation of RDP vulnerabilities; exposed RDP has long been one of the most common initial-access routes for ransomware. The control that matters most is never publishing RDP directly: put it behind a gateway that enforces MFA (RD Gateway, VPN/ZTNA, Azure Bastion, AWS Systems Manager), and require Network Level Authentication with account lockout everywhere.

## 2. How the attack works

RDP gives a full interactive desktop, so a valid credential on an exposed host is equivalent to sitting at the console with that user's rights.

In depth:
- **Discovery.** Internet scanning services and botnets continuously index hosts answering on 3389 (and common alternate ports); moving RDP to a non-standard port only delays discovery.
- **Password attacks.** Exposed hosts receive brute-force, spraying and credential-stuffing attempts around the clock. Local Administrator accounts, weak service-desk passwords and reused passwords from breaches are the usual winners.
- **Pre-authentication vulnerabilities.** Bugs in the RDP stack such as BlueKeep (CVE-2019-0708) and the DejaBlue family (CVE-2019-1181/1182) were remotely exploitable without credentials on unpatched hosts; Network Level Authentication reduces but does not remove that exposure.
- **Access brokers and ransomware.** Initial-access brokers sell working RDP logins; ransomware operators use them to log in, disable security tools, move laterally and deploy encryption, often within hours.
- **Credential exposure on the server.** Interactive RDP logons leave reusable credentials in memory on the target, which aids lateral movement if that host is compromised (Restricted Admin and Remote Credential Guard address this).

Root causes are cloud VMs launched with security groups open to `0.0.0.0/0`, port forwards on small-office routers, vendor support access, and "temporary" rules that are never removed.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Internet scanner finds port 3389"] --> B["Password guessing or stuffing"]
    A --> X["Pre-auth RDP vulnerability"]
    B --> C["Valid interactive logon"]
    X --> C
    C --> D["Disable defenses and harvest credentials"]
    D --> E["Lateral movement and ransomware"]
    GW["No direct exposure: RD Gateway, VPN or ZTNA"] -.blocks.-> A
    MFA["MFA at the gateway"] -.blocks.-> B
    NLA["NLA and account lockout"] -.blocks.-> B
    PATCH["Patching within SLA"] -.blocks.-> X
    PRIV["Restricted RDP user rights and LAPS"] -.blocks.-> C
    RCG["Remote Credential Guard"] -.blocks.-> D
    B --> D1["4625 burst alerts from public IPs"]
    C --> D2["4624 type 10 from new source alert"]
```

## 4. Threat model

- **Preconditions:** RDP is reachable from the internet or an untrusted network; accounts with RDP rights have weak, reused or default passwords, or the host lacks patches for RDP vulnerabilities; no MFA in front of the logon.
- **Assets at risk / impact:** full control of the host with the logged-on user's privileges, credential theft, lateral movement to domain resources, data theft and ransomware deployment across the estate.
- **Affected environments:** Windows Server and client editions with Remote Desktop enabled, Remote Desktop Services farms, cloud VMs (Azure, AWS, GCP) with public IPs, small-office port forwards, and third-party support access paths.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Network | No 3389 from the internet; deny in perimeter and cloud security groups | Prevent | P1 |
| Access | RD Gateway, VPN, ZTNA or cloud bastion with MFA | Prevent | P1 |
| Host | Network Level Authentication required | Prevent | P1 |
| Identity | Account lockout policy, strong unique passwords, LAPS for local admin | Prevent | P1 |
| Host | Patch RDP-related vulnerabilities within SLA | Prevent | P1 |
| Host | Restrict "Allow log on through Remote Desktop Services" to a named group | Prevent | P2 |
| Host | Restricted Admin mode / Remote Credential Guard for admin sessions | Prevent | P2 |
| Cloud | Policy guardrails denying open management ports, just-in-time access | Prevent | P2 |
| Monitoring | Alerts on failed and successful RDP logons from unusual sources | Detect | P1 |
| Response | Host isolation and credential reset playbook | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Run an authorized external attack-surface scan of all public IP ranges for TCP and UDP 3389 and common alternates; compare with internet scanning services' records of your ranges.
- Audit firewall NAT/port-forward rules and cloud security groups / NSGs for management ports open to `0.0.0.0/0` or `Any`.
- List hosts with Remote Desktop enabled (`fDenyTSConnections = 0`) via EDR or configuration management, and which groups hold RDP logon rights.
- Check NLA, lockout policy, LAPS coverage and patch level on each RDP-enabled host.

```bash
# AWS: security groups allowing 3389 from anywhere (single-port rules)
aws ec2 describe-security-groups \
  --filters Name=ip-permission.from-port,Values=3389 \
            Name=ip-permission.cidr,Values=0.0.0.0/0 \
  --query 'SecurityGroups[].{id:GroupId,name:GroupName,vpc:VpcId}' --output table
# Note: port-range rules spanning 3389 also need review
```

### Phase 2 — Implement

1. **Remove direct exposure.** Delete port forwards and security-group rules that publish 3389; reach RDP only through an access layer: RD Gateway (HTTPS 443 with MFA via NPS extension or Entra ID), VPN/ZTNA, Azure Bastion, or AWS Systems Manager Fleet Manager / Session Manager port forwarding.
2. **Require NLA and strong transport** by GPO: *Computer Configuration > Administrative Templates > Windows Components > Remote Desktop Services > Remote Desktop Session Host > Security* — "Require user authentication for remote connections by using Network Level Authentication" = Enabled, "Require use of specific security layer" = SSL. Equivalent registry for standalone hosts:

```powershell
$k = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'
Set-ItemProperty -Path $k -Name UserAuthentication -Value 1   # NLA required
Set-ItemProperty -Path $k -Name SecurityLayer      -Value 2   # TLS
Set-ItemProperty -Path $k -Name MinEncryptionLevel -Value 3   # High
# Scope the Windows Firewall rule to the gateway / jump subnet only
Get-NetFirewallRule -DisplayGroup 'Remote Desktop' |
  Set-NetFirewallRule -RemoteAddress 10.10.40.0/24
```

3. **Account lockout and passwords.** Domain policy: lockout threshold around 10 attempts, 15-minute window and duration (Windows 11 22H2+ ships similar local defaults). Deploy Windows LAPS so every local Administrator password is unique, and block local accounts from network/RDP logon via "Deny log on through Remote Desktop Services" for the local account SIDs where appropriate.
4. **Restrict who can RDP.** Grant "Allow log on through Remote Desktop Services" only to a dedicated group (for example `RDP-Users-Servers`), not Domain Users; use tiered admin accounts.
5. **Protect admin credentials.** Use Remote Credential Guard or Restricted Admin mode for administrative sessions (GPO "Restrict delegation of credentials to remote servers").
6. **Patch.** Keep RDP-related CVEs inside the critical patch SLA and track remaining legacy systems that cannot be patched as high-risk exceptions isolated from the internet.
7. **Cloud guardrails.** Enforce policies that deny management ports open to the internet and use just-in-time access.

```hcl
# Terraform: allow RDP only from the bastion subnet, never 0.0.0.0/0
resource "aws_security_group_rule" "rdp_from_bastion" {
  type              = "ingress"
  from_port         = 3389
  to_port           = 3389
  protocol          = "tcp"
  cidr_blocks       = ["10.10.40.0/24"]
  security_group_id = aws_security_group.windows_hosts.id
  description       = "RDP from bastion subnet only"
}
```

   Pair this with a policy check (for example Azure Policy "Management ports should be closed on your virtual machines", or an AWS Config rule on unrestricted ports) that flags any internet-open 3389.

### Phase 3 — Roll out

- **Pilot:** stand up the gateway with MFA for one admin team and one vendor; confirm workflows before closing public rules.
- **Broad:** close public 3389 site by site and account by account; publish the new access procedure; apply NLA and lockout GPOs to all servers.
- **Enforce:** cloud policy in deny mode, firewall change control rejecting any new inbound 3389, weekly external scan with alerting.
- **Compatibility risks:** very old RDP clients and thin clients may not support NLA or gateway access; vendors may resist MFA; lockout thresholds that are too low enable lockout denial of service. **Rollback:** a time-boxed, source-restricted firewall exception tracked in the change system, never an open rule.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| External exposure scan and rule cleanup | Network security | M |
| RD Gateway / ZTNA / bastion with MFA | Infrastructure / identity team | M |
| NLA, lockout and RDP-rights GPOs | Windows / AD administrators | S |
| LAPS deployment | Windows administrators | M |
| Cloud guardrail policies | Cloud platform team | S |
| Detection rules and dashboards | SOC / detection engineering | S |

## 7. Verification and testing

- **External:** an authorized external scan from outside the organization shows no host answering on 3389 (TCP or UDP) or alternate RDP ports.
- **Cloud:** the security-group query above returns no results; policy compliance shows zero non-compliant VMs.
- **Host configuration:** confirm NLA and firewall scoping on a sample of hosts.

```powershell
Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' |
  Select-Object UserAuthentication, SecurityLayer, MinEncryptionLevel
Get-NetFirewallRule -DisplayGroup 'Remote Desktop' | Get-NetFirewallAddressFilter |
  Select-Object RemoteAddress
net accounts    # shows lockout threshold, duration and window
```

- **Gateway:** a test account without MFA cannot establish a session; a session through the gateway is logged with the user identity.
- **Lockout:** in a test OU, repeated wrong passwords lock the account at the configured threshold.

## 8. Detection and monitoring

**Log sources:** Windows Security log (4624, 4625, 4740), `Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational` (1149), `Microsoft-Windows-TerminalServices-LocalSessionManager/Operational` (21, 24, 25), RD Gateway logs, firewall and flow logs, EDR.

**Key signals:**
- Bursts of 4625 failures from public IPs or across many usernames (with NLA, failed RDP logons appear as logon type 3; successful interactive RDP logons appear as type 10).
- A successful 4624 type 10 from a source never seen before, outside hours, or shortly after many failures.
- Any inbound 3389 connection in perimeter flow logs.

```kql
SecurityEvent
| where EventID == 4625 and LogonType in (3, 10)
| where isnotempty(IpAddress) and not(ipv4_is_private(IpAddress))
| summarize Failures = count(), Accounts = dcount(TargetUserName)
    by IpAddress, Computer, bin(TimeGenerated, 15m)
| where Failures > 20 or Accounts > 5
```

**Expected false positives:** users with expired passwords on saved RDP connections, service accounts with stale credentials, authorized penetration tests, and legitimate remote workers on new networks.

## 9. Incident response playbook

1. **Triage:** confirm whether any logon succeeded (4624 type 10, 1149, LocalSessionManager 21/25); identify the account, source IP, session duration and actions taken.
2. **Contain:** remove the public exposure immediately, isolate the host via EDR, disable or reset the compromised account, and block source IPs.
3. **Scope:** hunt for the same source and account across other hosts; look for new local users, security tool tampering, credential dumping and lateral RDP/SMB.
4. **Eradicate:** remove persistence, reset credentials for all accounts used on the host (including local admin via LAPS rotation), and patch.
5. **Recover:** rebuild the host if attacker activity reached administrative level; restore data from clean backups; reopen access only through the gateway with MFA.
6. **Lessons learned:** find why the port was exposed (cloud template, vendor request, router forward) and add a guardrail so it cannot recur.

## 10. Implementation checklist

- [ ] External scan confirms no internet-reachable RDP
- [ ] All RDP access goes through RD Gateway, VPN/ZTNA or cloud bastion with MFA
- [ ] NLA required on every RDP-enabled host
- [ ] Windows Firewall RDP rule scoped to gateway or jump subnet
- [ ] Account lockout policy applied domain-wide
- [ ] Windows LAPS manages every local Administrator password
- [ ] RDP logon right limited to a dedicated group
- [ ] Remote Credential Guard / Restricted Admin for admin sessions
- [ ] RDP vulnerabilities patched within the critical SLA
- [ ] Cloud policy denies management ports open to the internet
- [ ] Alerts on 4625 bursts and unusual 4624 type 10 logons
- [ ] Incident playbook covers isolation and credential reset

## 11. References

- Microsoft documentation: Securing Remote Desktop Services and Remote Desktop Gateway
- Microsoft documentation: Windows LAPS and Remote Credential Guard
- CISA and FBI guidance on securing remote desktop and ransomware initial access (#StopRansomware guide)
- CIS Microsoft Windows Server Benchmark — Remote Desktop Services sections
- NIST SP 800-46 Rev. 2 — Guide to Enterprise Telework, Remote Access, and BYOD Security
- MITRE ATT&CK T1133 External Remote Services and T1021.001 Remote Desktop Protocol
- Microsoft Security Response Center advisories for CVE-2019-0708 and CVE-2019-1181/1182
