# Network device compromise (routers, firewalls)

> **Category:** Network · **Part:** Part II — Common · **Severity:** Critical · **Related:** [SNMP weak community strings](../10-network/16-snmp-weak-community-strings.md), [VPN appliance exploitation](../10-network/18-vpn-appliance-exploitation.md), [Default credentials](../09-authentication-session/12-default-credentials.md), [Man-in-the-middle](../10-network/01-man-in-the-middle.md), [SSH weak configuration](../10-network/21-ssh-weak-configuration.md), [UEFI/BIOS implants and firmware rootkits](../04-firmware-hardware/01-uefi-bios-implants-and-firmware-rootkits.md)
> **Standards:** MITRE ATT&CK T1601.001, T1556.004, T1602.002, T1599 / CWE-1392

## 1. Summary

Routers, switches and firewalls carry and police all traffic, yet they are often managed over legacy protocols, run outdated firmware, and sit outside EDR and vulnerability management. An attacker who controls one can read or redirect traffic, bridge network segments, disable filtering, and persist through modified images or configurations that survive for years. The control that matters most is a protected management plane: devices administered only from a dedicated management network with centralized AAA and MFA, unused services disabled, firmware patched and verified, and configuration changes logged and compared against a known-good baseline.

## 2. How the attack works

Network devices are attractive because they are trusted, always on and rarely inspected. Compromise usually starts at the management plane or through an exposed service.

In depth:
- **Weak or default administrative access.** Default or shared passwords, Telnet or HTTP management, and admin interfaces reachable from user networks or the internet give direct access.
- **Exposed services and vulnerabilities.** Device web UIs and auxiliary services have suffered critical flaws, for example Cisco IOS XE Web UI CVE-2023-20198 (mass-exploited in 2023 to implant tens of thousands of devices) and abuse of the Cisco Smart Install protocol highlighted in the 2018 US/UK joint alert on state-sponsored infrastructure targeting.
- **SNMP and configuration leakage.** Weak SNMP communities or exposed configuration backups reveal password hashes, keys and topology (see the SNMP entry).
- **Image and firmware modification.** Implants such as SYNful Knock (2015) modified router images to add backdoors; others hook authentication so a hidden password always works (ATT&CK T1556.004).
- **Traffic manipulation.** Once in control, attackers add GRE tunnels, policy-based routing, port mirroring or ACL changes to copy or redirect traffic, or to bridge segmented networks (T1599).
- **Edge devices as infrastructure.** End-of-life SOHO and branch routers have been compromised at scale to build covert relay networks used by state actors (for example reporting on Volt Typhoon's "KV" botnet in 2023–2024), and telecom core routers were a focus of 2024 espionage campaigns attributed to Salt Typhoon.

Root causes are flat management access, legacy protocols, slow firmware patching, missing image verification, and no off-box logging or configuration drift detection.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker reaches management plane"] --> B["Default creds, weak SNMP or exposed web UI"]
    B --> C["Admin access or code execution on device"]
    C --> D["Modified config or system image"]
    D --> E["Traffic capture, redirection or segment bridging"]
    D --> F["Long-term persistence"]
    OOB["Dedicated management network and VTY ACLs"] -.blocks.-> A
    SVC["Disable HTTP server, Smart Install, Telnet"] -.blocks.-> B
    AAA["TACACS+ or RADIUS with MFA and per-user accounts"] -.blocks.-> B
    PATCH["Firmware patching and EoL replacement"] -.blocks.-> C
    IMG["Signed images, secure boot, hash verification"] -.blocks.-> F
    DRIFT["Config backup and drift detection"] -.blocks.-> D
    C --> D1["Syslog: login success from new source"]
    D --> D2["Alert on CONFIG_I and archive command logs"]
```

## 4. Threat model

- **Preconditions:** management interfaces (SSH, HTTP/HTTPS, Telnet, SNMP, vendor protocols) are reachable from untrusted networks; credentials are weak, shared or default; firmware has known vulnerabilities; no centralized logging or configuration integrity monitoring.
- **Assets at risk / impact:** confidentiality of all traffic transiting the device, integrity of routing and filtering decisions, segmentation guarantees, VPN keys and certificates, credentials stored in configurations, and availability of the network.
- **Affected environments:** enterprise and branch routers, core and access switches, firewalls and UTMs, wireless controllers, SOHO routers used by remote workers, ISP/telecom equipment, and virtual network appliances in cloud.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Management | Dedicated management network/VRF or out-of-band; VTY and HTTP ACLs | Prevent | P1 |
| Identity | Centralized AAA (TACACS+/RADIUS) with MFA, per-user accounts, command authorization | Prevent | P1 |
| Services | Disable Telnet, HTTP server, Smart Install, unused discovery protocols at edges | Prevent | P1 |
| Firmware | Patch within SLA; replace end-of-life devices | Prevent | P1 |
| Secrets | Strong local hashing (Type 8/9), vaulted break-glass account | Prevent | P2 |
| Integrity | Signed images, secure boot, image hash verification | Detect | P2 |
| Config | Automated config backup with drift detection and alerting | Detect | P1 |
| Logging | Central syslog, AAA accounting, NTP-synchronized timestamps | Detect | P1 |
| Control plane | Control-plane policing and infrastructure ACLs | Prevent | P2 |
| Response | Device compromise playbook with forensic collection and rebuild | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Build a complete inventory of network devices with model, OS version, support status and management addresses; flag end-of-life hardware.
- Compare versions against vendor PSIRT advisories and the CISA KEV catalog.
- From authorized scans, find management services reachable from user VLANs and the internet (SSH, Telnet, HTTP/S, SNMP, TCP 4786 Smart Install).
- Audit configs for local shared accounts, weak password types (Type 0/7, Type 5), absent AAA, `transport input telnet`, `ip http server`, enabled Smart Install, and missing logging.
- Confirm whether configurations are backed up and diffed automatically.

### Phase 2 — Implement

1. **Isolate management.** Put management interfaces in a dedicated VRF or out-of-band network reachable only from hardened jump hosts.
2. **Disable risky services and restrict VTY access** (Cisco IOS/IOS-XE example):

```text
no vstack
no ip http server
no ip http secure-server
no service pad
no cdp run
ip ssh version 2
ip access-list standard MGMT-ONLY
 permit 10.10.50.0 0.0.0.255
 deny   any log
line vty 0 15
 access-class MGMT-ONLY in
 transport input ssh
 exec-timeout 10 0
login block-for 120 attempts 5 within 60
```

   Keep CDP/LLDP only on internal links where operations need it rather than disabling globally if it breaks tooling.
3. **Centralized AAA with accounting and strong local fallback:**

```text
aaa new-model
aaa authentication login default group tacacs+ local
aaa authorization exec default group tacacs+ local
aaa authorization commands 15 default group tacacs+ local
aaa accounting commands 15 default start-stop group tacacs+
username breakglass privilege 15 algorithm-type scrypt secret <VAULTED_SECRET>
enable algorithm-type scrypt secret <VAULTED_SECRET>
```

   Put MFA on the TACACS+/RADIUS server, use per-user named accounts, and keep the break-glass secret in the vault with check-out alerts.
4. **Logging and change archive:**

```text
service timestamps log datetime msec localtime show-timezone
ntp server 10.10.60.20
logging host 10.10.60.10
logging trap informational
archive
 log config
  logging enable
  notify syslog contentType plaintext
  hidekeys
```

5. **Configuration backup and drift detection.** Use a tool such as Oxidized or RANCID (or vendor NMS) to pull configurations to version control and alert on every unexpected diff.
6. **Firmware hygiene.** Download images only from the vendor portal, verify published hashes before installation, enable secure boot / image signing features where supported, and patch within SLA; schedule replacement of EoL devices.
7. **Control-plane protection.** Apply infrastructure ACLs at the edge permitting only required protocols to device addresses, and control-plane policing to rate-limit management and routing traffic.
8. **Firewalls.** Apply the same principles on firewall platforms: admin access via trusted hosts only, SSO/MFA for admins, configuration audit logs off-box, and no management on outside interfaces.

### Phase 3 — Roll out

- **Pilot:** apply the hardening template to a lab and one site; confirm monitoring, AAA failover to local and backup jobs keep working.
- **Broad:** roll out by device class via automation (Ansible, NSO or vendor manager), with pre/post checks and a compliance report.
- **Enforce:** compliance checks in the config pipeline fail on forbidden statements; changes outside approved windows page the network on-call.
- **Compatibility risks:** VTY ACLs or TACACS+ misconfiguration can lock administrators out; disabling HTTP breaks some web-based tools; disabling CDP affects IP phones and discovery. **Rollback:** use `reload in` or `configure replace` with a timed rollback during changes, keep console/out-of-band access, and keep the break-glass local account.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Inventory, EoL and vulnerability review | Network engineering / vulnerability management | M |
| Management network and ACLs | Network architecture | L |
| AAA with MFA and accounting | Network engineering / identity team | M |
| Hardening templates and automation | Network automation | M |
| Config backup and drift alerts | Network operations | S |
| Detection rules | SOC / detection engineering | S |

## 7. Verification and testing

- **Compliance check:** automated audit of all running configs finds no Telnet, HTTP server, Smart Install, Type 0/7 passwords or missing AAA.

```text
show running-config | include ^ip http|transport input|^username|^enable
show vstack config
show ip ssh
show users
show archive log config all
verify /sha512 flash:<image-file>
```

  Compare the `verify` output with the hash published on the vendor download page; on supported platforms also review `show software authenticity running`.
- **Reachability:** from a user VLAN and from the internet (authorized, in scope), SSH, HTTP/S, SNMP and TCP 4786 to device addresses are unreachable.
- **AAA:** a test user without MFA is refused; command accounting records appear on the TACACS+ server.
- **Drift detection:** a harmless test change (interface description) triggers a diff alert within the polling interval.

## 8. Detection and monitoring

**Log sources:** device syslog, TACACS+/RADIUS accounting, config backup diffs, NetFlow from device interfaces, firewall admin audit logs, external attack-surface monitoring. Index and sourcetype names in the query below are placeholders.

**Key signals:**
- `%SYS-5-CONFIG_I` (configuration changed) and `%PARSER-5-CFGLOG_LOGGEDCMD` (archive command log) outside change windows or from unexpected users.
- `%SEC_LOGIN-5-LOGIN_SUCCESS` from addresses outside the management network; repeated `%SEC_LOGIN-4-LOGIN_FAILED`.
- New local users, new tunnels, changed ACLs or routing, packet capture or mirroring commands.
- Device-originated traffic to unusual internet destinations; unexpected reloads or image changes.

```spl
index=network sourcetype=cisco:ios
  ("%SYS-5-CONFIG_I" OR "%PARSER-5-CFGLOG_LOGGEDCMD" OR "%SEC_LOGIN-5-LOGIN_SUCCESS")
| rex "(?:by|User:)\s*(?<admin_user>[\w\.\-]+)"
| rex "Source:\s*(?<admin_src>\d+\.\d+\.\d+\.\d+)"
| where isnull(admin_src) OR NOT cidrmatch("10.10.50.0/24", admin_src)
| stats count values(admin_user) AS users values(admin_src) AS sources BY host
```

**Expected false positives:** automation service accounts, emergency changes, NMS polling-induced logins, and vendor support sessions that should already be scheduled.

## 9. Incident response playbook

1. **Triage:** compare running config with the last known-good backup; review AAA accounting and syslog for the session; check image hashes. Do not reload first: volatile evidence (memory, running processes) is lost on reboot.
2. **Contain:** restrict management access to a single trusted jump host, remove unknown accounts, tunnels and ACL changes, and route around the device if integrity is in doubt.
3. **Collect evidence:** follow the vendor's forensic guidance (for example Cisco's forensic investigation procedures for IOS/IOS-XE) to capture `show tech-support`, running image hashes and, where supported, a memory core.
4. **Eradicate:** reimage from a vendor-verified image, restore a reviewed configuration, and rotate every secret on the device: admin and enable passwords, TACACS+/RADIUS keys, SNMP credentials, routing protocol keys, VPN pre-shared keys and certificates, and SSH host keys.
5. **Recover:** bring the device back under monitoring, verify routing and filtering behavior, and watch closely for re-entry; hunt for traffic that may have been captured or redirected.
6. **Lessons learned:** close the access path used, accelerate EoL replacement, and extend drift detection and management-plane isolation.

## 10. Implementation checklist

- [ ] Complete network device inventory with support status and versions
- [ ] Management plane isolated to a dedicated network or VRF
- [ ] VTY and admin access restricted by ACL to jump hosts
- [ ] Telnet, HTTP server, Smart Install and unused services disabled
- [ ] TACACS+/RADIUS with MFA, per-user accounts and command accounting
- [ ] Local break-glass account with scrypt hashing stored in the vault
- [ ] Firmware patched within SLA and EoL devices scheduled for replacement
- [ ] Image hashes verified and secure boot enabled where supported
- [ ] Automated config backups with drift alerts
- [ ] Central syslog with NTP-synchronized timestamps and archive logging
- [ ] Detections for config changes and logins from non-management sources
- [ ] Compromise playbook with forensic collection and full secret rotation

## 11. References

- NSA Network Infrastructure Security Guide
- CISA guidance: Securing Network Infrastructure Devices
- US-CERT / NCSC joint alert TA18-106A on Russian state-sponsored cyber actors targeting network infrastructure devices
- Cisco Guide to Harden Cisco IOS Devices and Cisco IOS XE Hardening Guide
- Cisco forensic investigation procedures for IOS and IOS XE software
- CIS Benchmarks for Cisco IOS, Juniper Junos and Palo Alto PAN-OS
- NIST SP 800-41 Rev. 1 — Guidelines on Firewalls and Firewall Policy
- MITRE ATT&CK T1601 Modify System Image, T1556.004 Network Device Authentication, T1599 Network Boundary Bridging
