# SNMP weak community strings

> **Category:** Network · **Part:** Part II — Common · **Severity:** High · **Related:** [Default credentials](../09-authentication-session/12-default-credentials.md), [Network device compromise (routers, firewalls)](../10-network/19-network-device-compromise-routers-firewalls.md), [Port scanning / recon](../10-network/06-port-scanning-recon.md), [DNS / NTP amplification](../10-network/10-dns-ntp-amplification.md), [Security misconfiguration](../17-other/08-security-misconfiguration.md)
> **Standards:** CWE-1392 / MITRE ATT&CK T1602.001, T1602.002 / CIS Controls v8 4.7

## 1. Summary

SNMPv1 and SNMPv2c authenticate requests with a "community string" sent in cleartext, and many devices ship with or are left on guessable values such as `public` (read) and `private` (read-write). Anyone who can reach UDP 161 and guess or sniff the string can read routing tables, interface data, ARP caches and sometimes full configurations, and with a read-write string can change device configuration. The control that matters most is moving to SNMPv3 with `authPriv` (authentication and encryption) and restricting which management hosts may talk SNMP at all; where v2c cannot yet be removed, use long random read-only strings bound to an ACL.

## 2. How the attack works

SNMP agents run on routers, switches, firewalls, printers, UPSs, hypervisors and servers. In v1/v2c the only check on a request is whether the community string matches a configured value; there is no per-user identity, no replay protection and no encryption.

In depth:
- **Default and guessable strings.** Vendors historically shipped `public`/`private` enabled, and operators often reuse a short string fleet-wide. Because SNMP is UDP and agents answer quickly, guessing is cheap and rarely logged.
- **Cleartext exposure.** Every v1/v2c packet carries the string in plaintext, so anyone positioned to capture management traffic learns it, including the read-write string.
- **Read access as reconnaissance.** A read-only string exposes the MIB: system description and software version, interface and IP tables, routing and ARP tables, running processes or installed software on servers, and on some platforms configuration data. This maps the network and identifies vulnerable firmware.
- **Write access as control.** A read-write string can change interface state or, on some platforms, trigger a configuration copy to or from a remote server, effectively giving configuration control of the device.
- **Agent vulnerabilities.** SNMP parsers on network devices have had serious memory-corruption bugs reachable once a valid community string is known (for example the 2017 Cisco IOS SNMP advisories later abused by the "Jaguar Tooth" malware reported in 2023).
- **Reflection.** Internet-exposed v2c agents answering `GetBulk` requests can be abused as DDoS amplifiers.

Root causes are unchanged defaults, fleet-wide shared strings, SNMP enabled on interfaces that do not need it, and lack of source filtering.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker reaches UDP 161"] --> B["Guesses or sniffs v1/v2c community"]
    B --> C["Reads MIB: versions, routes, ARP, config"]
    C --> D["Maps network and finds weak devices"]
    B --> E["Read-write string changes config"]
    E --> F["Device control or traffic redirection"]
    ACL["SNMP source ACL and mgmt VRF"] -.blocks.-> A
    EDGE["Block UDP 161/162 at perimeter"] -.blocks.-> A
    V3["SNMPv3 authPriv only"] -.blocks.-> B
    RO["No read-write communities"] -.blocks.-> E
    VIEW["Restricted MIB views"] -.blocks.-> C
    B --> D1["SNMP auth-failure traps and syslog"]
    A --> D2["Flow alert: UDP 161 from non-NMS host"]
```

## 4. Threat model

- **Preconditions:** an SNMP agent is enabled and reachable from the attacker's network position; it accepts v1/v2c with a default, guessable, reused or sniffable community string; no source ACL restricts which hosts may query it.
- **Assets at risk / impact:** confidentiality of network topology, device inventory and software versions; integrity of device configuration if write access exists; availability through config changes or agent crashes; third parties via amplification.
- **Affected environments:** Cisco IOS/IOS-XE/NX-OS, Juniper Junos, Arista EOS, firewalls, wireless controllers, printers and MFPs, UPS/PDU and building systems, Linux `snmpd` (Net-SNMP), the legacy Windows SNMP service, hypervisor hosts, and cloud VMs running monitoring agents.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Protocol | SNMPv3 with `authPriv` (SHA and AES) for all polling | Prevent | P1 |
| Config | Remove `public`/`private` and all read-write communities | Prevent | P1 |
| Network | ACL on the agent permitting only NMS hosts | Prevent | P1 |
| Network | Block UDP 161/162 at the perimeter and between user VLANs and management | Prevent | P1 |
| Config | Disable SNMP on devices and interfaces that are not monitored | Prevent | P2 |
| Config | Restricted MIB views per SNMP group | Prevent | P2 |
| Secrets | Unique per-site credentials stored in a vault, rotated | Prevent | P2 |
| Monitoring | Authentication-failure traps and flow alerts on UDP 161 | Detect | P2 |
| Response | Credential rotation playbook for SNMP secrets | Respond | P3 |

## 6. Implementation plan

### Phase 1 — Assess

- Export the device inventory from the NMS and CMDB; list every system with SNMP enabled and which versions it accepts.
- Pull running configurations (from your config backup system) and search for `snmp-server community`, `rocommunity`, `rwcommunity`, `community` stanzas in Junos, and the Windows registry key `HKLM\SYSTEM\CurrentControlSet\Services\SNMP\Parameters\ValidCommunities`.
- Flag: default strings, strings shared across many devices, any read-write (`RW`, `rwcommunity`) entry, and communities without an attached ACL.
- From an authorized, in-scope scanner host, enumerate which addresses answer on UDP 161, including from user VLANs and the internet edge.
- Confirm which monitoring tools still require v2c and whether they support SNMPv3.

### Phase 2 — Implement

1. **Remove default and write communities.** Delete `public`, `private` and any RW strings; SNMP sets are rarely needed for monitoring.
2. **Configure SNMPv3 `authPriv` with an ACL and a restricted view** (Cisco IOS/IOS-XE example; secrets come from the vault, placeholders shown):

```text
no snmp-server community public
no snmp-server community private
ip access-list standard SNMP-NMS
 permit 10.10.50.10
 permit 10.10.50.11
 deny   any log
snmp-server view NMS-VIEW iso included
snmp-server view NMS-VIEW snmpUsmMIB excluded
snmp-server view NMS-VIEW snmpVacmMIB excluded
snmp-server group NMS-GRP v3 priv read NMS-VIEW access SNMP-NMS
snmp-server user nms-poller NMS-GRP v3 auth sha <AUTH_SECRET> priv aes 256 <PRIV_SECRET>
snmp-server enable traps snmp authentication
snmp-server host 10.10.50.10 version 3 priv nms-poller
```

3. **Linux Net-SNMP agent.** Bind to the management address, drop v1/v2c lines, require `priv` for the v3 user, and limit the view:

```text
# /etc/snmp/snmpd.conf
agentaddress udp:10.10.50.5:161
view   systemonly included .1.3.6.1.2.1.1
view   systemonly included .1.3.6.1.2.1.2
view   systemonly included .1.3.6.1.2.1.25.1
rouser -s usm nmsPoller priv -V systemonly
# No rocommunity / rwcommunity lines
```

   Create the USM user with `net-snmp-create-v3-user` (with `snmpd` stopped), choosing SHA and AES, and restrict UDP 161 to NMS hosts with the host firewall.
4. **Windows.** The Windows SNMP service is deprecated; remove the feature where possible. If retained, set `PermittedManagers` to the NMS hosts only and replace community entries in `ValidCommunities` with a random read-only value (value `4` = READ ONLY).
5. **Perimeter and segmentation.** Deny UDP 161/162 inbound at the internet edge, and allow SNMP only from the NMS subnet to the management network.

```text
# Juniper Junos example: drop v2c, define a v3 user, limit clients
delete snmp community public
set snmp v3 usm local-engine user nms-poller authentication-sha authentication-key <AUTH_SECRET>
set snmp v3 usm local-engine user nms-poller privacy-aes128 privacy-key <PRIV_SECRET>
set snmp client-list NMS 10.10.50.0/24
```

   Delete every legacy `community` stanza, bind the v3 user to a VACM group and view, and apply the client list as your Junos release documents.
6. **Interim v2c (only where v3 is impossible).** Use a unique random read-only string of 20+ characters per site, attached to an ACL and a restricted view, with a dated exception and migration plan.
7. **Store and rotate** SNMP secrets in the secrets vault and push them via configuration management, never by hand.

### Phase 3 — Roll out

- **Pilot:** convert one site or device class and confirm the NMS polls successfully over v3 and receives traps.
- **Broad:** push the template through configuration management device class by device class; track a compliance report of devices still accepting v1/v2c.
- **Enforce:** add a config-compliance rule that fails on any `community` statement or RW access, and block SNMP from non-NMS sources at the network layer.
- **Compatibility risks:** older NMS products, printers and UPS cards may lack SNMPv3 or support only weak algorithms; engine ID changes on device replacement can break v3 polling. **Rollback:** keep the previous config snippet in the change ticket; re-adding a restricted read-only string is a short, low-risk revert.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| SNMP inventory and config audit | Network engineering | M |
| SNMPv3 templates and NMS reconfiguration | Network engineering / monitoring team | M |
| Perimeter and management ACLs | Network security | S |
| Server and printer SNMP cleanup | Infrastructure / endpoint team | M |
| Config compliance rules | Network automation | S |
| Detection rules | SOC / detection engineering | S |

## 7. Verification and testing

- **Config compliance:** the config backup system reports zero devices containing `community` statements or RW access; every device has an SNMP ACL.
- **Negative test from an unauthorized host** (authorized, in scope): v2c requests with common strings receive no response.

```bash
# Run from a non-NMS host; every command should time out
snmpget -v2c -c public  -t 2 -r 0 10.0.0.1 sysDescr.0
snmpget -v2c -c private -t 2 -r 0 10.0.0.1 sysDescr.0
# Run from the NMS; must succeed with authPriv
snmpget -v3 -l authPriv -u nms-poller -a SHA -A "$AUTH" -x AES -X "$PRIV" \
  10.0.0.1 sysDescr.0
```

- **Device checks:** `show snmp community` returns nothing; `show snmp user` lists only v3 users with privacy enabled; `show snmp group` shows `priv` security level and the ACL.
- **Edge test:** an external attack-surface scan finds no hosts answering on UDP 161.

## 8. Detection and monitoring

**Log sources:** device syslog and SNMP authentication-failure traps, Zeek `snmp.log`, NetFlow/IPFIX, firewall logs, NMS audit logs. Index and sourcetype names in the query below are placeholders.

**Key signals:**
- SNMP authentication-failure traps or syslog messages from devices (many failures from one source indicates guessing).
- UDP 161 traffic from any source outside the NMS subnet.
- Any SNMP `set` request, or v1/v2c traffic after migration.
- Large `GetBulk` volumes to internet-facing addresses (reflection abuse).

```spl
index=zeek sourcetype="zeek:snmp"
| where NOT cidrmatch("10.10.50.0/24", 'id.orig_h')
| stats count sum(set_requests) AS sets values(version) AS versions
        values(community) AS communities BY id.orig_h id.resp_h
| sort - count
```

**Expected false positives:** new or misconfigured monitoring tools, vendor support appliances, asset-discovery scanners, and authorized vulnerability scans.

## 9. Incident response playbook

1. **Triage:** identify the source host, target devices, SNMP version and whether any `set` requests or config-copy operations succeeded (device logs, config diff).
2. **Contain:** block the source at the network layer; tighten the SNMP ACL; disable SNMP on affected devices if monitoring can tolerate it.
3. **Eradicate:** rotate all SNMP secrets that may have been exposed (assume any v2c string seen on the wire is known); remove RW access; compare running configs with the last known-good backup.
4. **Recover:** restore any changed configuration from backup; re-enable monitoring with SNMPv3; review whether exposed version data reveals vulnerable devices needing urgent patches.
5. **Lessons learned:** accelerate v2c retirement, add compliance rules, and extend flow monitoring of the management network.

## 10. Implementation checklist

- [ ] Inventory of all SNMP-enabled devices and accepted versions
- [ ] `public`, `private` and all read-write communities removed
- [ ] SNMPv3 `authPriv` users with SHA and AES on all monitored devices
- [ ] SNMP ACL permitting only NMS hosts on every agent
- [ ] Restricted MIB views per group
- [ ] UDP 161/162 blocked at the internet edge and from user VLANs
- [ ] Windows SNMP service removed or restricted via `PermittedManagers`
- [ ] SNMP secrets stored in the vault and deployed by automation
- [ ] Config-compliance rule failing on any `community` statement
- [ ] Authentication-failure traps and flow alerts for non-NMS SNMP traffic
- [ ] Documented exceptions with migration dates for v2c-only devices

## 11. References

- IETF RFC 3414 — User-based Security Model (USM) for SNMPv3
- IETF RFC 3415 — View-based Access Control Model (VACM) for SNMP
- IETF RFC 3826 — AES Cipher Algorithm in the SNMP User-based Security Model
- CIS Benchmarks for Cisco IOS, Juniper Junos and network devices (SNMP sections)
- Cisco Guide to Harden Cisco IOS Devices
- NSA Network Infrastructure Security Guide
- CISA / NCSC joint advisories on state actors targeting network infrastructure (2018 TA18-106A, 2023 Jaguar Tooth)
- Net-SNMP `snmpd.conf` manual page
