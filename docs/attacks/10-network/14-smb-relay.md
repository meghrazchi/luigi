# SMB relay

> **Category:** Network · **Part:** Part II — Common · **Severity:** High · **Related:** [NTLM relay](../10-network/15-ntlm-relay.md), [Pass-the-hash](../09-authentication-session/10-pass-the-hash.md), [Man-in-the-middle](../10-network/01-man-in-the-middle.md), [ARP spoofing](../10-network/02-arp-spoofing.md), [Kerberoasting](../09-authentication-session/11-kerberoasting.md), [Ransomware](../11-malware-endpoint/01-ransomware.md)
> **Standards:** CWE-294 / MITRE ATT&CK T1557.001, T1187

## 1. Summary

In an SMB relay attack, an attacker who captures or coerces a victim's NTLM authentication over SMB forwards it in real time to another server, authenticating there as the victim without ever cracking a password. If the victim is a local administrator on the target, the attacker gains code execution, making it a staple of internal network compromise. The control that matters most is requiring SMB signing on all servers and clients, which cryptographically binds the session to the real client and breaks relaying; removing LLMNR/NBT-NS/WPAD and limiting admin rights shrinks the attack further.

## 2. How the attack works

Captured SMB authentication is relayed to another host to gain access without cracking any password.

An attacker who coerces or intercepts a victim's SMB authentication forwards it in real time to a third server, authenticating as the victim there — a staple of internal compromise. Authentication is typically obtained by answering broadcast name-resolution requests (LLMNR, NBT-NS, mDNS, WPAD) that Windows makes when DNS fails, by luring users to a UNC path, or by forcing a machine to authenticate via an RPC coercion method. NTLM challenge-response does not by itself prove which server the client meant to reach, so the attacker passes the server's challenge to the victim and the victim's response back to the server. SMB signing defeats this because the session key needed to sign subsequent messages is never available to the attacker. Kerberos authentication is not relayable in the same way, so reducing NTLM use also helps.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A1["Capture or coerce NTLM over SMB"] --> A2["Relay to target without signing"]
    A2 --> A3["Session as victim on target"]
    A3 --> A4["Admin rights lead to code execution"]
    C1["LLMNR, NBT-NS, WPAD disabled"] -.blocks.-> A1
    C2["SMB signing required on clients and servers"] -.blocks.-> A2
    C3["Host firewall blocks workstation to workstation 445"] -.blocks.-> A2
    C4["LAPS and no shared local admin"] -.blocks.-> A4
    D1["Detect: 4624 Type 3 NTLM IP mismatch, LLMNR traffic"] -.detects.-> A3
```

## 4. Threat model

- **Preconditions:** Attacker on the internal network (or controlling a compromised host); victim sends NTLM authentication (via name-resolution poisoning, coercion or lured UNC access); target SMB server does not require signing; victim account has useful rights on the target.
- **Assets at risk / impact:** Remote code execution on servers and workstations, lateral movement, data access, ransomware deployment; domain compromise if privileged accounts are relayed.
- **Affected environments:** Windows Active Directory domains, Samba servers not requiring signing, NAS devices, mixed environments where legacy systems keep NTLM in use. Default-on signing in Windows 11 24H2 and Windows Server 2025 reduces exposure for new builds only.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| SMB | Server signing required ("Digitally sign communications (always)") | Prevent | P1 |
| SMB | Client signing required | Prevent | P1 |
| Name resolution | Disable LLMNR, NetBIOS over TCP/IP, WPAD auto-detection | Prevent | P1 |
| SMB | Disable SMBv1 | Prevent | P1 |
| Host firewall | Block inbound 445 between workstations | Prevent | P2 |
| Identity | LAPS, no shared local admin, tiered admin | Prevent | P1 |
| Identity | Reduce/disable NTLM; Protected Users | Prevent | P2 |
| Patching | Remove coercion vectors | Prevent | P2 |
| Monitoring | 4624 analytics, Defender for Identity, LLMNR traffic | Detect | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Authorized internal scan listing hosts where SMB signing is not required (also Samba, NAS appliances).
- Collect `Get-SmbServerConfiguration` / `Get-SmbClientConfiguration` across the estate (via Intune, SCCM or remoting).
- Capture network traffic (Zeek) for LLMNR (UDP 5355), NBT-NS (UDP 137) and WPAD lookups to measure dependence.
- Inventory local admin rights and whether LAPS is deployed.

### Phase 2 — Implement

1. Require SMB signing on servers and clients via GPO `Computer Configuration\Windows Settings\Security Settings\Local Policies\Security Options`: "Microsoft network server: Digitally sign communications (always)" and "Microsoft network client: Digitally sign communications (always)" = Enabled (default-on in Windows 11 24H2 / Server 2025). Registry values written by the GPO:

```text
HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters
  RequireSecuritySignature (REG_DWORD) = 1
HKLM\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters
  RequireSecuritySignature (REG_DWORD) = 1
```

2. Equivalent PowerShell, plus SMBv1 removal and LLMNR off:

```powershell
Set-SmbServerConfiguration -RequireSecuritySignature $true -EnableSMB1Protocol $false -Force
Set-SmbClientConfiguration -RequireSecuritySignature $true -Force
# Turn off LLMNR (same as the GPO setting)
New-Item -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' -Force | Out-Null
New-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' `
  -Name EnableMulticast -Value 0 -PropertyType DWord -Force
```

3. Remove credential-capture vectors: disable LLMNR (`Administrative Templates\Network\DNS Client\Turn off multicast name resolution` = Enabled), NetBIOS over TCP/IP (DHCP option or adapter setting), and WPAD auto-detection where unused (publish an internal `wpad` DNS entry you control or block it via the DNS global query block list, which includes `wpad` by default on Windows DNS Server).

```powershell
# Disable NetBIOS over TCP/IP on all adapters (2 = disabled)
Get-CimInstance Win32_NetworkAdapterConfiguration -Filter "IPEnabled=True" |
  ForEach-Object { Invoke-CimMethod -InputObject $_ -MethodName SetTcpipNetbios -Arguments @{TcpipNetbiosOptions=2} }
```

4. Samba servers: require signing:

```ini
[global]
    server signing = mandatory
    client signing = mandatory
    server min protocol = SMB2_10
```

5. Disable SMBv1 and block inbound 445 between workstations with host firewalls (GPO Windows Defender Firewall rule allowing 445 only from file servers, admin jump hosts and management tools).
6. Restrict local admin rights and use LAPS (Windows LAPS built into current Windows) so relayed users rarely hold admin on targets; deny network logon for local accounts (`Deny access to this computer from the network` for "Local account and member of Administrators group").
7. Patch coercion vectors and reduce NTLM (see [NTLM relay](../10-network/15-ntlm-relay.md)).

### Phase 3 — Roll out

- **Pilot:** Enable client and server signing for IT department devices and a few file servers; monitor performance and access to NAS/printers/scanners.
- **Broad:** Roll GPO to servers, then workstations; disable LLMNR/NBT-NS after confirming DNS covers all name resolution.
- **Enforce:** Remove exceptions; add compliance baselines (Intune security baseline, Microsoft Security Compliance Toolkit) and alert on drift.
- **Compatibility risks:** Old NAS, scan-to-folder multifunction printers and non-Windows clients without SMB signing; some throughput reduction on very high-speed file transfers; legacy apps relying on NetBIOS names. **Rollback:** unlink or filter the GPO for affected OUs and set exceptions by security group while vendors are remediated.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Signing exposure scan | Security engineering | S |
| SMB signing GPOs | Windows / AD team | M |
| LLMNR, NBT-NS, WPAD removal | Windows / network teams | S |
| Workstation firewall 445 rules | Endpoint engineering | M |
| LAPS and admin rights reduction | Identity / endpoint teams | M |
| Detection rules | SOC / detection engineering | S |

## 7. Verification and testing

- `Get-SmbServerConfiguration | Select-Object RequireSecuritySignature, EnableSMB1Protocol` on a sample of hosts (expect `True`, `False`); same with `Get-SmbClientConfiguration`.
- An authorized internal scan lists zero hosts where SMB signing is not required.
- `gpresult /h report.html` shows the security options applied; `Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient'` shows `EnableMulticast = 0`.
- Zeek shows no LLMNR (UDP 5355) or NBT-NS (UDP 137) traffic from managed hosts after rollout.
- `Get-SmbConnection | Select ServerName, Signed` on clients shows `Signed = True`.
- LAPS: `Get-LapsADPassword -Identity <computer>` (authorized admins) confirms unique managed passwords.

## 8. Detection and monitoring

- **Log sources:** Windows Security log (4624, 4625, 4776), Microsoft Defender for Identity, Defender for Endpoint, Zeek/NDR, SMB server audit logs.
- **Key signals:** Event 4624 (Logon Type 3, NTLM) where the source `IpAddress` does not match the `WorkstationName`'s known address; Defender for Identity "Suspected NTLM relay attack"; any LLMNR/NBT-NS traffic (UDP 5355/137) seen after they were disabled; one account authenticating via NTLM to many hosts in a short window.
- **Example detection (KQL, Sentinel SecurityEvent):**

```kusto
let known = DeviceNetworkInfo
  | where Timestamp > ago(1d)
  | mv-expand ip = IPAddresses
  | extend ip = tostring(ip.IPAddress), host = toupper(tostring(split(DeviceName, ".")[0]))
  | distinct host, ip;
SecurityEvent
| where EventID == 4624 and LogonType == 3 and AuthenticationPackageName == "NTLM"
| extend host = toupper(WorkstationName)
| join kind=leftouter known on host
| where isnotempty(ip) and IpAddress != ip and IpAddress !in ("-", "127.0.0.1")
| project TimeGenerated, Computer, TargetUserName, WorkstationName, IpAddress, ExpectedIP = ip
```

- **Expected false positives:** Multi-homed hosts, VPN address changes, NAT, DHCP lease changes, terminal servers. Tune with time-bounded IP mappings.

## 9. Incident response playbook

1. **Triage:** Identify the relayed account, the attacker source IP, the targets authenticated to, and what was executed (service creation 7045, scheduled tasks, EDR process trees).
2. **Contain:** Isolate the attacker host via EDR/NAC; disable or reset the relayed account; block the source IP internally.
3. **Eradicate:** Remove persistence on targets; enforce signing on the target servers immediately (emergency GPO); disable LLMNR/NBT-NS if still active.
4. **Recover:** Reset passwords of all accounts that authenticated through the attacker host in the window; rotate LAPS passwords on affected targets; restore from backups if data was changed.
5. **Lessons learned:** Close remaining signing exceptions, reduce admin rights, accelerate NTLM reduction.

## 10. Implementation checklist

- [ ] Authorized scan of SMB signing status completed
- [ ] "Digitally sign communications (always)" enabled for server and client via GPO
- [ ] Samba/NAS devices set to mandatory signing
- [ ] SMBv1 disabled everywhere
- [ ] LLMNR disabled via GPO
- [ ] NetBIOS over TCP/IP disabled
- [ ] WPAD auto-detection disabled or `wpad` controlled
- [ ] Workstation-to-workstation inbound 445 blocked
- [ ] Windows LAPS deployed; local admin network logon denied
- [ ] Defender for Identity deployed on DCs
- [ ] 4624 NTLM IP-mismatch and LLMNR traffic alerts live
- [ ] Incident runbook for relay events documented

## 11. References

- Microsoft documentation: Overview of Server Message Block signing; SMB security hardening; SMB signing required by default in Windows
- Microsoft Security Compliance Toolkit and Windows security baselines
- Microsoft documentation: Windows LAPS overview
- Microsoft Defender for Identity: lateral movement alerts
- CIS Microsoft Windows Server and Windows 11 Benchmarks (Security Options: Microsoft network client/server)
- Samba smb.conf manual (server signing, client signing)
- MITRE ATT&CK T1557.001 LLMNR/NBT-NS Poisoning and SMB Relay; T1187 Forced Authentication
