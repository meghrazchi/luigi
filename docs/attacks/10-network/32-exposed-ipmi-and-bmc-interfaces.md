# Exposed IPMI and BMC interfaces

> **Category:** Network · **Part:** Part II — Common · **Severity:** Critical · **Related:** [UEFI/BIOS implants and firmware rootkits](../04-firmware-hardware/01-uefi-bios-implants-and-firmware-rootkits.md), [Hypervisor management plane compromise (ESXi, vCenter)](../26-virtualization/02-hypervisor-management-plane-compromise-esxi-vcenter.md), [Default credentials](../09-authentication-session/12-default-credentials.md), [Hash cracking](../15-cryptography-data/04-hash-cracking.md), [Cleartext management protocols (Telnet, FTP, TFTP)](../10-network/31-cleartext-management-protocols-telnet-ftp-tftp.md), [Flat networks and segmentation bypass](../10-network/35-flat-networks-and-segmentation-bypass.md)
> **Standards:** CWE-1392 / CWE-306 / MITRE ATT&CK T1078.001, T1133, T1542 / CVE-2013-4786

## 1. Summary

A baseboard management controller (BMC) is a small independent computer on a server's motherboard, reached through IPMI, Redfish, a web console and remote KVM (Dell iDRAC, HPE iLO, Lenovo XClarity Controller, Supermicro BMC and others). It can power-cycle the host, mount virtual media, open a console and update firmware, all below the operating system and invisible to EDR. BMCs exposed to user networks or the internet, running default credentials, IPMI-over-LAN or outdated firmware give attackers full control of the server and a persistence point that survives OS reinstalls. The control that matters most is placing every BMC on a dedicated, isolated management network reachable only from hardened admin hosts, with IPMI-over-LAN disabled and firmware kept current.

## 2. How the attack works

BMCs run their own firmware, network stack and accounts, independent of the host OS. Whoever controls the BMC controls the hardware.

In depth:
- **Protocol weaknesses in IPMI 2.0 (UDP 623).** The RAKP authentication handshake discloses a salted hash of a user's password to anyone who asks for a valid username, before authentication completes (CVE-2013-4786); the hash can then be cracked offline. Some implementations also accepted "cipher suite 0", which skips authentication entirely, and some allowed anonymous or null-user logins. These are design or configuration issues that patches alone do not fully remove, which is why IPMI-over-LAN should be disabled.
- **Default and shared credentials.** BMCs historically shipped with well-known defaults (for example `ADMIN`/`ADMIN` or `root`/`calvin`). Vendors now ship unique per-device passwords, but older fleets and reset devices still carry defaults, and many organizations reuse a single BMC password across hundreds of servers.
- **Firmware vulnerabilities.** BMC web servers and services have had critical authentication-bypass and remote code execution flaws (for example HPE iLO 4 CVE-2017-12542), and BMC firmware supply chains reuse common code bases, so one bug often affects many vendors.
- **Persistence below the OS.** In 2021 researchers reported "iLOBleed", an implant in HPE iLO firmware used to wipe servers and resist removal. Through virtual media and firmware update functions, a compromised BMC can also tamper with host UEFI firmware.
- **Impact actions.** With BMC access an attacker can power off or wipe servers, boot attacker-supplied media, read the console, reset host passwords via boot-time manipulation, and pivot into the management network that also hosts hypervisor and storage controllers.

Internet scans routinely find large numbers of BMCs exposed directly online. Inside organizations the more common problem is BMCs placed on the same network as servers or users.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker on user network or internet"] --> B["Reaches BMC: IPMI 623, web, KVM, Redfish"]
    B --> C["RAKP hash disclosure, default creds or firmware bug"]
    C --> D["BMC admin access"]
    D --> E["Virtual media boot, console, power control"]
    D --> F["Firmware implant and persistence"]
    E --> G["Host and hypervisor compromise or wipe"]
    NET["Isolated OOB management network"] -.blocks.-> B
    IPMI["IPMI over LAN disabled"] -.blocks.-> C
    CRED["Unique passwords and directory auth with MFA"] -.blocks.-> C
    FW["BMC firmware patching and signed updates"] -.blocks.-> F
    LOCK["Lockdown mode and minimal services"] -.blocks.-> E
    D --> DET["Detect: BMC login, virtual media, firmware events in SEL and syslog"]
```

## 4. Threat model

- **Preconditions:** the BMC network port (dedicated or shared with a host NIC) is reachable from a network the attacker can access; IPMI-over-LAN is enabled, credentials are default or weak, or firmware is vulnerable.
- **Assets at risk / impact:** complete control of physical servers and anything they host (hypervisors, domain controllers, storage); destructive attacks (mass power-off, wipes); firmware-level persistence; credentials reused between BMCs and other systems.
- **Affected environments:** data center and branch servers, hyperconverged nodes, storage arrays and network appliances built on server hardware, colocation and bare-metal cloud, and workstation-class devices with Intel AMT or similar out-of-band management.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Network | Dedicated OOB management VLAN/VRF; no route from user or internet zones | Prevent | P1 |
| Network | Disable shared-NIC (sideband) BMC mode unless isolated | Prevent | P2 |
| Protocol | Disable IPMI over LAN; use Redfish/HTTPS only | Prevent | P1 |
| Protocol | Where IPMI must stay: cipher suite 0 and anonymous users disabled | Prevent | P1 |
| Identity | Unique per-device passwords in a vault; LDAP/AD or RADIUS auth with MFA via jump host | Prevent | P1 |
| Firmware | BMC firmware patching cadence; signed firmware updates only | Prevent | P1 |
| Hardening | Disable unused services (SSH, SNMP v1/v2c, virtual media, HTTP) | Prevent | P2 |
| Monitoring | Forward BMC syslog, Redfish events and SEL to SIEM | Detect | P2 |
| Response | Firmware reflash and credential rotation runbook | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory all BMCs: DHCP leases with vendor MAC prefixes, server asset records, and an authorized, in-scope discovery of UDP 623 and BMC web ports on all ranges (not just the management network).
- For each BMC record vendor, model, firmware version, network mode (dedicated vs shared NIC), enabled services, and authentication source.
- Confirm none are reachable from the internet (external attack surface scan) or from user and server VLANs.
- Check for default credentials and shared passwords using vendor tools in an authorized audit.

### Phase 2 — Implement

1. **Isolate.** Put every BMC on a dedicated management VLAN/VRF with no default route; allow access only from hardened jump hosts or PAWs, which require MFA.

```text
ip access-list extended OOB-MGMT-IN
 permit tcp 10.99.10.0 0.0.0.15 10.99.0.0 0.0.255.255 eq 443
 permit udp host 10.99.10.20 10.99.0.0 0.0.255.255 eq 623   ! only if IPMI is retained
 permit udp 10.99.0.0 0.0.255.255 host 10.99.10.30 eq 514     ! BMC syslog to collector
 deny   ip any any log
interface Vlan999
 description OOB-BMC
 ip access-group OOB-MGMT-IN out
```

2. **Disable IPMI over LAN** and use Redfish/HTTPS for automation. Dell iDRAC via `racadm`; HPE iLO and others via their Redfish `ManagerNetworkProtocol` resource.

```bash
# Dell iDRAC
racadm set iDRAC.IPMILan.Enable 0
# Generic Redfish (verify the Manager ID on your platform)
curl -sk -u "$BMC_USER:$BMC_PASS" -H 'Content-Type: application/json' \
  -X PATCH "https://$BMC/redfish/v1/Managers/1/NetworkProtocol" \
  -d '{"IPMI":{"ProtocolEnabled":false},"SSH":{"ProtocolEnabled":false}}'
```

3. **If IPMI must remain** (legacy tooling), restrict cipher suites so cipher 0 is not allowed at any privilege level and disable the anonymous/null user (user ID 1 on many platforms), then verify.

```bash
ipmitool lan print 1 | grep -Ei 'cipher|auth type'
ipmitool user list 1                     # confirm no enabled null/anonymous user
ipmitool user disable 1                  # disable null user if present
# Set cipher privilege levels per vendor guidance so suite 0 is "X" (unused)
```

4. **Credentials.** Assign unique random passwords per BMC, stored in a vault with check-out; integrate with LDAP/AD or RADIUS for named administrator accounts and remove or rename default accounts. Never reuse BMC passwords elsewhere.
5. **Firmware.** Add BMC firmware to vulnerability management and patch on a defined cadence; enable vendor signed-firmware enforcement and features such as HPE iLO's firmware verification scans or Dell iDRAC's system lockdown mode in production.
6. **Minimize services.** Disable HTTP (redirect to HTTPS only), SSH unless needed, SNMP v1/v2c (use SNMPv3), virtual media when not in use, and remote KVM for roles that do not need it; install CA-issued TLS certificates.
7. **Logging.** Configure remote syslog and Redfish event subscriptions to the SIEM collector; keep the System Event Log (SEL) collected by your monitoring platform.
8. **Workstations.** Where Intel AMT or similar is provisioned, apply the same isolation, unique credentials and patching, or leave it unprovisioned.

### Phase 3 — Roll out

- **Pilot:** move one rack or cluster's BMCs to the OOB network; confirm provisioning, monitoring and hardware-alerting tools still work via Redfish.
- **Broad:** migrate by data hall or site; replace IPMI-based scripts with Redfish equivalents.
- **Enforce:** firewall denies UDP 623 everywhere except documented exceptions; configuration audits run weekly via Redfish.
- **Compatibility risks:** monitoring and power-management tools that only speak IPMI, hardware alerting via IPMI PET traps, older BMCs lacking Redfish. **Rollback:** re-enable IPMI per host from the jump host; keep physical crash-cart access documented before changing network modes.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| BMC discovery and inventory | Data center operations | M |
| OOB network and ACLs | Network engineering | M |
| IPMI disablement and Redfish migration | Server / platform engineering | M |
| Credential vaulting and directory integration | Identity / PAM team | M |
| BMC firmware patching | Server engineering | M |
| SIEM integration and detections | SOC | S |

## 7. Verification and testing

- Authorized scans from user, server and guest VLANs (and externally) find no responding BMC web, KVM or UDP 623 services.
- Redfish `GET /redfish/v1/Managers/{id}/NetworkProtocol` shows `IPMI.ProtocolEnabled: false` across the fleet; a scheduled script reports drift.
- `ipmitool lan print 1` on retained IPMI hosts shows cipher suite 0 not permitted; no enabled anonymous user.
- Firmware versions match the approved baseline in the asset inventory.
- Login with a vendor default password fails on a sample of devices (authorized audit).

## 8. Detection and monitoring

**Log sources:** BMC syslog (iDRAC Lifecycle Log, iLO Integrated Management Log and Security Log), Redfish event subscriptions, IPMI SEL, OOB network firewall logs, jump host session logs.

**Key signals:**
- BMC logins from sources other than approved jump hosts; failed login bursts.
- Virtual media mounted, boot order changed, power actions outside change windows.
- Firmware update or configuration change events; new local BMC accounts.
- Any UDP 623 traffic crossing zone boundaries.

```spl
index=bmc sourcetype=syslog
  ("login" OR "Virtual Media" OR "firmware" OR "user added" OR "power")
| eval src=coalesce(src_ip, client_ip)
| lookup approved_jump_hosts ip AS src OUTPUT approved
| where isnull(approved) OR match(_raw, "(?i)firmware|Virtual Media|user added")
| stats count values(_raw) AS events BY host src
```

**Expected false positives:** scheduled firmware maintenance, provisioning systems mounting media during builds, hardware vendor support sessions, monitoring tools polling the BMC.

## 9. Incident response playbook

1. **Triage:** determine which BMCs were accessed, from where, and what actions were taken (virtual media, power, firmware, accounts) from BMC logs.
2. **Contain:** block the source at the OOB firewall; disable affected BMC network access or shut the switch port; preserve BMC logs before any reset.
3. **Eradicate:** reflash BMC firmware from a vendor-verified image using a trusted path; run vendor integrity checks; review host UEFI firmware for tampering; remove unknown accounts.
4. **Recover:** rotate all BMC credentials (and any reused elsewhere); validate host OS integrity or reimage hosts whose consoles or media were used; restore network isolation.
5. **Lessons learned:** close the network path that exposed the BMC, retire remaining IPMI use, and add the device class to firmware patch SLAs.

## 10. Implementation checklist

- [ ] All BMCs inventoried with firmware version and network mode
- [ ] BMCs on isolated OOB network, reachable only from MFA-protected jump hosts
- [ ] No BMC reachable from the internet or user VLANs (verified by scan)
- [ ] IPMI over LAN disabled; Redfish/HTTPS used for automation
- [ ] Cipher suite 0 and anonymous users disabled where IPMI is retained
- [ ] Unique vaulted passwords; default accounts removed or renamed
- [ ] Directory or RADIUS authentication for named admins
- [ ] BMC firmware in vulnerability management with patch SLA
- [ ] Unused BMC services (HTTP, SSH, SNMPv2c, virtual media) disabled
- [ ] BMC logs and Redfish events forwarded to SIEM with alerts
- [ ] Firmware reflash and credential rotation runbook tested

## 11. References

- CISA and NSA joint guidance on hardening baseboard management controllers
- US-CERT Alert TA13-207A Risks of Using the Intelligent Platform Management Interface (IPMI)
- NIST National Vulnerability Database: CVE-2013-4786 (IPMI 2.0 RAKP), CVE-2017-12542 (HPE iLO 4)
- DMTF Redfish specification and schema (ManagerNetworkProtocol)
- Dell iDRAC Security Configuration Guide; HPE iLO Security Technology Brief; Supermicro BMC security best practices
- NIST SP 800-193 Platform Firmware Resiliency Guidelines
- CIS Controls v8 — Control 12 Network Infrastructure Management
