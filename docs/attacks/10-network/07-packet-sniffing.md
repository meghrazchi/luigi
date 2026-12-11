# Packet sniffing

> **Category:** Network · **Part:** Part II — Common · **Severity:** Medium · **Related:** [Man-in-the-middle](../10-network/01-man-in-the-middle.md), [ARP spoofing](../10-network/02-arp-spoofing.md), [MAC flooding / CAM table overflow](../06-protocol-link-layer/02-mac-flooding-cam-table-overflow.md), [Weak cipher / crypto](../15-cryptography-data/01-weak-cipher-crypto.md), [WPA/WPA2 handshake cracking](../13-wireless/03-wpa-wpa2-handshake-cracking.md), [Session hijacking](../09-authentication-session/04-session-hijacking.md)
> **Standards:** CWE-319 / MITRE ATT&CK T1040 / CAPEC-158 / OWASP Top 10 A02:2021 Cryptographic Failures

## 1. Summary

Packet sniffing is passive capture of network traffic on a shared, flooded, wireless or tapped segment to read unencrypted data and credentials. It is silent, leaves almost no trace and becomes trivial once an attacker controls any host on the right segment. The most important control is to encrypt everything in transit (TLS, SSH, SNMPv3, VPN) and retire plaintext protocols, backed by 802.1X and port security so attackers cannot easily join the network or turn switches into hubs.

## 2. How the attack works

Traffic on a shared or mirrored segment is captured to read unencrypted data and credentials.

On a flooded switch, wireless network, or a tapped link, plaintext protocols (HTTP, FTP, Telnet, unauthenticated SNMP) leak credentials and data directly to a passive listener. CAM-table flooding (MAC flooding) can make a switch fail open and broadcast unicast frames to all ports; misconfigured SPAN sessions, compromised hosts with promiscuous interfaces, and open or weak Wi-Fi provide other vantage points. Even when payloads are encrypted, metadata (DNS queries, SNI, flow patterns) may still be visible. Sniffing is commonly combined with ARP spoofing to capture switched traffic not otherwise visible.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A1["Attacker gains vantage point: port, Wi-Fi, tap, compromised host"] --> A2["Switch flooded or traffic mirrored"]
    A2 --> A3["Interface in promiscuous mode captures frames"]
    A3 --> A4["Plaintext credentials and data extracted"]
    C1["802.1X EAP-TLS and WPA3-Enterprise"] -.blocks.-> A1
    C2["Port security prevents CAM flooding"] -.blocks.-> A2
    C3["SSH, HTTPS, SNMPv3 authPriv, LDAPS, SMB encryption"] -.blocks.-> A4
    C4["IPsec or WireGuard for sensitive segments"] -.blocks.-> A4
    D1["Detect: Zeek cleartext auth, MACFLAP, PSECURE_VIOLATION, promiscuous mode logs"] -.detects.-> A3
```

## 4. Threat model

- **Preconditions:** Attacker has a vantage point on the path (physical port, Wi-Fi association, tap, SPAN access, compromised host) and protocols in use are unencrypted or weakly encrypted.
- **Assets at risk / impact:** Credentials for network devices and applications, session cookies, sensitive data in transit, SNMP community strings, network topology knowledge.
- **Affected environments:** Legacy network management (Telnet, SNMPv1/v2c, HTTP admin UIs), FTP file transfers, internal HTTP services, LDAP simple binds, OT/ICS protocols, open or PSK Wi-Fi, cloud traffic mirroring if misused.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Protocol | Replace Telnet, FTP, HTTP admin, SNMPv1/v2c, plain LDAP | Prevent | P1 |
| Transport | TLS everywhere, IPsec or WireGuard on sensitive segments | Prevent | P1 |
| File sharing | SMB encryption on sensitive shares | Prevent | P2 |
| Access | 802.1X (EAP-TLS) on wired ports | Prevent | P2 |
| Wireless | WPA3-Enterprise or WPA2-Enterprise with PMF | Prevent | P1 |
| Switch | Port security against CAM flooding | Prevent | P2 |
| Governance | Restrict SPAN/TAP and cloud traffic-mirroring configuration | Prevent | P3 |
| Monitoring | Cleartext credential and promiscuous-mode detection | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Use Zeek `conn.log`, `ftp.log`, `http.log` and NetFlow to inventory plaintext protocols in use (ports 21, 23, 80 to admin interfaces, 161/162 v1/v2c, 389 simple binds).
- Audit network devices: `show running-config | include transport input|snmp-server community|ip http server`.
- Review Wi-Fi SSIDs for open or PSK security; review which switches lack 802.1X and port security.
- List who can configure SPAN/RSPAN sessions and cloud traffic mirroring.

### Phase 2 — Implement

1. Replace plaintext protocols: Telnet→SSH (`transport input ssh`), FTP→SFTP, HTTP admin→HTTPS (`no ip http server`, `ip http secure-server`), SNMPv1/v2c→SNMPv3 `authPriv`, LDAP→LDAPS/LDAP signing; require SMB encryption for sensitive shares.
2. Enforce 802.1X port authentication (RADIUS-backed, EAP-TLS) on wired access ports, enable port security to prevent CAM-table flooding, and disable HTTP management:

```text
aaa new-model
aaa authentication dot1x default group radius
dot1x system-auth-control
interface GigabitEthernet1/0/10
 switchport mode access
 switchport port-security
 switchport port-security maximum 3
 authentication port-control auto
 dot1x pae authenticator
no ip http server
snmp-server group NETOPS v3 priv
line vty 0 15
 transport input ssh
```

3. Windows: require SMB encryption on sensitive shares or the whole server:

```powershell
# per share
Set-SmbShare -Name "Finance" -EncryptData $true -Force
# or server-wide
Set-SmbServerConfiguration -EncryptData $true -RejectUnencryptedAccess $true -Force
```

4. Linux services: disable plaintext daemons and enforce SSH:

```bash
systemctl disable --now telnet.socket vsftpd 2>/dev/null
# /etc/ssh/sshd_config.d/10-hardening.conf
echo "PasswordAuthentication no" >  /etc/ssh/sshd_config.d/10-hardening.conf
echo "PermitRootLogin no"       >> /etc/ssh/sshd_config.d/10-hardening.conf
systemctl reload sshd
```

5. Wi-Fi: WPA3-Enterprise (or WPA2-Enterprise with Protected Management Frames required); eliminate open SSIDs except isolated guest networks with client isolation.
6. Encrypt sensitive internal segments with TLS everywhere, IPsec, or WireGuard (for example site-to-site tunnels for replication and backup traffic).
7. Restrict SPAN/TAP configuration rights via AAA command authorization and audit cloud traffic-mirroring API calls (AWS `CreateTrafficMirrorSession`).

### Phase 3 — Roll out

- **Pilot:** Enable 802.1X in monitor/open mode (`authentication open`) on a floor to find devices without supplicants; migrate a few device classes off Telnet/SNMPv2c.
- **Broad:** Move to closed mode with MAB fallback for printers and IoT; migrate remaining management protocols.
- **Enforce:** Remove plaintext listeners; config-compliance checks fail on `transport input telnet` or SNMP communities.
- **Compatibility risks:** Old devices without SSH/SNMPv3, monitoring tools limited to SNMPv2c, clients that do not support SMB 3 encryption, supplicant gaps. **Rollback:** revert per-port to monitor mode; keep an out-of-band management path during protocol migration.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Plaintext protocol inventory | Network / security engineering | S |
| Management-plane protocol migration | Network engineering | M |
| 802.1X wired rollout | Network engineering with endpoint team | L |
| Wi-Fi enterprise security | Wireless team | M |
| SMB encryption and LDAPS | Windows / identity team | M |

## 7. Verification and testing

- `show authentication sessions` / `show dot1x all` confirm 802.1X is enforcing.
- An authorized scan shows no listeners on 21/23/80-admin or SNMP v1/v2c.
- `show snmp group` shows only v3 `priv` groups; `show running-config | include transport input` shows only `ssh`.
- `Get-SmbServerConfiguration | Select EncryptData, RejectUnencryptedAccess` returns True.
- Zeek over a week shows zero `ftp.log` / Telnet entries and no HTTP basic auth to internal admin interfaces.

## 8. Detection and monitoring

- **Log sources:** Zeek (`conn.log`, `ftp.log`, `http.log`, `notice.log`), switch syslog, host kernel logs, EDR, cloud trail logs.
- **Key signals:** Cleartext credential use (FTP/HTTP basic auth, Telnet sessions in `conn.log`), switch `%SW_MATM-4-MACFLAP_NOTIF` and `%PORT_SECURITY-2-PSECURE_VIOLATION`, kernel messages like "device eth0 entered promiscuous mode", new SPAN sessions or traffic-mirror sessions.
- **Example detection (SPL on Linux kernel logs, promiscuous mode):**

```text
index=linux sourcetype=syslog "entered promiscuous mode"
| rex "device (?<iface>\S+) entered promiscuous mode"
| lookup approved_capture_hosts host OUTPUT approved
| where isnull(approved)
| stats count earliest(_time) as first by host iface
```

- **Expected false positives:** Hosts running IDS sensors, container networking and bridges (veth/bridge interfaces enter promiscuous mode), network engineers' troubleshooting captures.

## 9. Incident response playbook

1. **Triage:** Determine the vantage point (host, port, AP) and which plaintext flows were exposed during the window.
2. **Contain:** Isolate the capturing host or port; remove unauthorized SPAN or mirror sessions; disconnect rogue devices.
3. **Eradicate:** Remove capture tools and malware; disable the plaintext protocols that were exposed.
4. **Recover:** Rotate all credentials and SNMP community strings that crossed the segment in cleartext; reissue session tokens.
5. **Lessons learned:** Accelerate protocol migration, extend 802.1X, and restrict who can configure mirroring.

## 10. Implementation checklist

- [ ] Plaintext protocol inventory complete
- [ ] Telnet replaced with SSH on all devices (`transport input ssh`)
- [ ] HTTP management disabled, HTTPS management only
- [ ] SNMPv1/v2c removed, SNMPv3 authPriv in use
- [ ] FTP replaced with SFTP; LDAP replaced with LDAPS or signed binds
- [ ] SMB encryption on sensitive shares
- [ ] 802.1X enforcing on wired access ports
- [ ] WPA3-Enterprise or WPA2-Enterprise with PMF on Wi-Fi
- [ ] Port security configured on access ports
- [ ] Alerts for cleartext credentials, MAC flaps and promiscuous mode
- [ ] SPAN/traffic-mirror configuration rights restricted and audited

## 11. References

- NIST SP 800-52 Rev. 2 (TLS), NIST SP 800-77 Rev. 1 (IPsec VPNs), NIST SP 800-153 (Securing WLANs)
- CIS Cisco IOS Benchmark (management plane: SSH, SNMPv3, HTTP server)
- Cisco IOS configuration guides: IEEE 802.1X Port-Based Authentication; Port Security
- Microsoft documentation: SMB security enhancements (SMB encryption)
- Wi-Fi Alliance WPA3 Specification
- OWASP Transport Layer Security Cheat Sheet
- MITRE ATT&CK T1040 Network Sniffing
