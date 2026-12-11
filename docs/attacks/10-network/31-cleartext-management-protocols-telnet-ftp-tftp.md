# Cleartext management protocols (Telnet, FTP, TFTP)

> **Category:** Network · **Part:** Part II — Common · **Severity:** High · **Related:** [Packet sniffing](../10-network/07-packet-sniffing.md), [Network device compromise (routers, firewalls)](../10-network/19-network-device-compromise-routers-firewalls.md), [SNMP weak community strings](../10-network/16-snmp-weak-community-strings.md), [Default credentials](../09-authentication-session/12-default-credentials.md), [Serial/UART console access](../07-embedded-iot-radio/01-serial-uart-console-access.md), [Bootloader attacks: defeating Secure Boot](../04-firmware-hardware/02-bootloader-attacks-defeating-secure-boot.md)
> **Standards:** CWE-319 / CWE-306 / MITRE ATT&CK T1040, T1105, T1602.002 / CIS Controls v8 4.6

## 1. Summary

Telnet, FTP and TFTP are decades-old protocols that send everything, including credentials, in cleartext, and TFTP has no authentication at all. They persist in network gear, printers, embedded and OT devices, PXE boot infrastructure, and "temporary" file-transfer setups, where they leak passwords and device configurations and let anyone who can reach a TFTP server read or overwrite files. This entry covers the protocols as services to retire or contain; passive capture itself is covered in [Packet sniffing](../10-network/07-packet-sniffing.md). The control that matters most is replacing them with SSH, SFTP/SCP and HTTPS, and where a device cannot be upgraded, confining the protocol to an isolated management segment that only named hosts can reach.

## 2. How the attack works

- **Telnet (TCP 23).** Interactive remote login with no encryption. Usernames, passwords and every command typed travel in plaintext. Telnet listeners on routers, switches, printers, UPS cards, IoT and OT devices are also frequent targets for default-credential login; large IoT botnets such as Mirai spread primarily by logging into exposed Telnet with factory passwords.
- **FTP (TCP 21, plus data channels).** Authenticates with plaintext `USER`/`PASS` commands and transfers files unencrypted. Anonymous FTP is still enabled by default in some appliances and old servers, exposing files and sometimes allowing uploads. FTP's separate data connections also complicate firewalling, so administrators often open wide port ranges.
- **TFTP (UDP 69).** A minimal file-transfer protocol with no authentication or access control beyond filesystem permissions and filename knowledge. It is widely used to back up network device configurations, load firmware, and boot machines over the network (PXE). Anyone who can reach a TFTP server and guess a filename can download files such as router configs, which often contain password hashes, weak reversible password encodings, SNMP communities and VPN keys. If the server permits writes, an attacker can replace boot images or configs that devices later load.
- **Why it persists.** Embedded firmware that only supports Telnet, legacy scripts that push configs by TFTP, vendor runbooks, and PXE boot pipelines keep these protocols alive long after policy says they are banned.

Real-world impact ranges from IoT botnet recruitment via Telnet, to configuration theft from TFTP servers holding network device backups, to supply of tampered boot images through writable TFTP/PXE servers.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker reaches management or server segment"] --> B["Finds Telnet, FTP or TFTP service"]
    B --> C1["Logs in with default creds or captures plaintext creds"]
    B --> C2["Downloads device configs from TFTP"]
    B --> C3["Overwrites boot image or config on writable TFTP"]
    C1 --> D["Device or server takeover"]
    C2 --> D
    C3 --> E["Malicious image loaded at next boot"]
    MGMT["Isolated management VLAN with ACLs"] -.blocks.-> A
    REPL["SSH, SFTP, SCP, HTTPS replacements"] -.blocks.-> B
    CRED["Unique creds and AAA, no defaults"] -.blocks.-> C1
    RO["TFTP read-only, chrooted, allowlisted clients"] -.blocks.-> C3
    SIGN["Signed images and Secure Boot or HTTPS boot"] -.blocks.-> E
    B --> DET["Detect: flows on 21, 23, 69 outside allowlist"]
```

## 4. Threat model

- **Preconditions:** a Telnet, FTP or TFTP service is enabled and reachable from a network the attacker can access; for credential theft, the attacker has a sniffing vantage point or the device uses default credentials; for TFTP tampering, the server is writable or file names are predictable.
- **Assets at risk / impact:** administrative credentials, device configurations (with embedded secrets), firmware and boot image integrity, files on FTP servers, and the devices themselves.
- **Affected environments:** routers, switches, firewalls, wireless controllers, printers and MFPs, UPS/PDU management cards, IP cameras, OT/ICS devices, PXE boot servers, legacy file-exchange servers, and appliances with vendor-enabled FTP.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Service | Disable Telnet; SSH only on all devices that support it | Prevent | P1 |
| Service | Replace FTP with SFTP or FTPS; disable anonymous FTP | Prevent | P1 |
| Service | Move config backups and image transfers from TFTP to SCP/SFTP/HTTPS | Prevent | P1 |
| Network | Management VLAN; ACLs allowing 21/23/69 only from named hosts | Prevent | P1 |
| Server | TFTP servers read-only, chrooted, no file creation | Prevent | P1 |
| Boot | UEFI Secure Boot with signed boot images; prefer UEFI HTTPS boot | Prevent | P2 |
| Identity | Change default credentials; AAA for any remaining legacy access | Prevent | P1 |
| Monitoring | Alert on 21/23/69 flows outside the allowlist | Detect | P2 |
| Governance | Exception register with compensating controls and end dates | Respond | P3 |

## 6. Implementation plan

### Phase 1 — Assess

- Run an authorized, in-scope service inventory for TCP 21, TCP 23 and UDP 69 across all internal ranges, including OT and facilities networks.
- Query Zeek/NetFlow for actual use: which clients talk to which servers on these ports, and how often.
- Audit device configs: `show running-config | include transport input|tftp|ftp|archive` on network gear; look for backup jobs or scripts that reference `tftp://` or `ftp://` URLs.
- Find TFTP servers and check whether they allow writes and what files they host (device configs, firmware, PXE images).
- Record devices that cannot support SSH/SFTP and their replacement dates.

### Phase 2 — Implement

1. **Network devices: SSH and SCP only.** Disable Telnet on VTY lines and console servers, and move config archiving to SCP or HTTPS. Management access is covered more broadly in [Network device compromise](../10-network/19-network-device-compromise-routers-firewalls.md).

```text
ip ssh version 2
ip scp server enable
line vty 0 15
 transport input ssh
 transport output ssh
 access-class MGMT-ONLY in
archive
 path scp://backup-svc@10.10.0.20/configs/$h-$t
 write-memory
no service config
```

2. **Linux: remove plaintext daemons.**

```bash
systemctl disable --now telnet.socket 2>/dev/null
systemctl disable --now vsftpd 2>/dev/null
dnf remove -y telnet-server tftp-server 2>/dev/null || apt-get purge -y telnetd tftpd-hpa
# Offer SFTP instead (OpenSSH internal-sftp, chrooted per group)
cat >/etc/ssh/sshd_config.d/30-sftp.conf <<'EOF'
Subsystem sftp internal-sftp
Match Group sftp-only
    ChrootDirectory /srv/sftp/%u
    ForceCommand internal-sftp
    AllowTcpForwarding no
EOF
systemctl reload sshd
```

3. **If FTP must remain temporarily, require TLS and no anonymous access** (vsftpd example).

```text
anonymous_enable=NO
local_enable=YES
ssl_enable=YES
force_local_logins_ssl=YES
force_local_data_ssl=YES
ssl_tlsv1_2=YES
pasv_min_port=50000
pasv_max_port=50100
```

4. **Contain unavoidable TFTP (PXE, legacy firmware loads).** Run tftp-hpa in secure (chroot) mode without file creation, on a dedicated provisioning VLAN, with files owned by root and not writable by the daemon user.

```text
# /etc/default/tftpd-hpa
TFTP_USERNAME="tftp"
TFTP_DIRECTORY="/srv/tftp"
TFTP_ADDRESS="10.20.0.5:69"
TFTP_OPTIONS="--secure"
# Do not add --create; keep /srv/tftp root-owned and read-only to tftp
```

5. **ACL the remaining legacy ports.** Only named management hosts may reach 21/23/69; deny from user, guest and server zones.

```text
ip access-list extended LEGACY-MGMT
 permit tcp host 10.10.0.10 any eq 23
 permit udp 10.20.0.0 0.0.0.255 host 10.20.0.5 eq 69
 deny   tcp any any eq 23 log
 deny   tcp any any eq 21 log
 deny   udp any any eq 69 log
 permit ip any any
```

6. **Protect boot integrity.** Enable UEFI Secure Boot so tampered PXE images fail signature checks, and migrate provisioning to UEFI HTTP(S) boot where hardware supports it. Never store config backups on the PXE TFTP server.
7. **Windows:** ensure the optional Telnet Server and IIS FTP features are not installed (`Get-WindowsFeature Telnet*,Web-Ftp*` on Server) and the Telnet client is absent from standard images.
8. **Exceptions:** for devices that cannot be upgraded, record owner, compensating ACLs, unique credentials, and a replacement date.

### Phase 3 — Roll out

- **Pilot:** convert one site's network devices to SSH and SCP archiving; confirm monitoring and backup tooling still work.
- **Broad:** push device templates fleet-wide; migrate file-exchange partners from FTP to SFTP with a dual-running window.
- **Enforce:** compliance checks fail on `transport input telnet`, anonymous FTP or writable TFTP; ACLs deny the legacy ports by default.
- **Compatibility risks:** old devices without SSH, automation scripts expecting Telnet, partners without SFTP clients, PXE firmware lacking HTTP boot. **Rollback:** keep console or out-of-band access before disabling Telnet; maintain the old FTP endpoint read-only during partner migration.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Legacy protocol inventory | Network security | S |
| Network device SSH/SCP migration | Network engineering | M |
| FTP to SFTP migration with partners | Infrastructure / integration team | M |
| TFTP and PXE hardening | Platform / provisioning team | M |
| Legacy device exception register | IT asset management | S |
| Detections | SOC | S |

## 7. Verification and testing

- Authorized rescans show no listeners on TCP 23 or 21 outside the exception register, and UDP 69 only on approved provisioning servers.
- `show running-config | include transport input` returns only `transport input ssh`; `show ip ssh` reports version 2.
- An attempted write to the TFTP server from an allowlisted client fails; a read from a non-allowlisted subnet is dropped by ACL.
- A deliberately unsigned boot image is rejected by a Secure Boot test machine.
- Config backups appear in the SCP/SFTP repository on schedule with no TFTP traffic in Zeek `conn.log`.

## 8. Detection and monitoring

**Log sources:** Zeek `conn.log`, `ftp.log`; firewall and ACL deny logs; NetFlow; TFTP server logs (syslog with verbose mode); device AAA logs.

**Key signals:**
- Any TCP 23 session, or FTP `USER`/`PASS` seen in `ftp.log`, outside documented exceptions.
- UDP 69 traffic to hosts that are not provisioning servers, or TFTP write requests.
- ACL hits on the `LEGACY-MGMT` deny entries; new Telnet listeners on devices after firmware updates.

```kql
// Placeholder table: NetworkFlows (Zeek conn.log ingested)
NetworkFlows
| where (Proto == "tcp" and DestPort in (21, 23)) or (Proto == "udp" and DestPort == 69)
| where DestIP !in (dynamic(["10.20.0.5"]))   // approved provisioning server
| summarize Sessions = count(), FirstSeen = min(TimeGenerated) by SrcIP, DestIP, DestPort
| order by Sessions desc
```

**Expected false positives:** documented legacy devices in the exception register, PXE boot during imaging windows, vulnerability scanners, network engineers using console servers.

## 9. Incident response playbook

1. **Triage:** identify the service, who connected and what was transferred (TFTP file names, FTP commands, Telnet session sources).
2. **Contain:** block the protocol at the ACL, disable the listener, and isolate any device logged into via Telnet by an unknown source.
3. **Eradicate:** compare device configs and images with known-good backups; reimage PXE content from a trusted source; remove unauthorized files.
4. **Recover:** rotate every credential, SNMP community and key contained in exposed configs or seen in plaintext; reflash devices whose images may have been replaced.
5. **Lessons learned:** move the affected workflow to SSH/SFTP/SCP and close the exception, or tighten compensating ACLs.

## 10. Implementation checklist

- [ ] Inventory of all Telnet, FTP and TFTP listeners and their users
- [ ] Telnet disabled; `transport input ssh` on all network devices
- [ ] Config archiving moved to SCP/SFTP/HTTPS
- [ ] FTP replaced with SFTP; anonymous FTP disabled everywhere
- [ ] Remaining FTP enforces TLS for login and data
- [ ] TFTP servers chrooted, read-only, on provisioning VLAN only
- [ ] Secure Boot enforced for PXE-booted systems
- [ ] ACLs restrict 21/23/69 to named management hosts
- [ ] Default credentials changed on all legacy devices
- [ ] Alerts on legacy-protocol flows outside the allowlist
- [ ] Exception register with owners and replacement dates

## 11. References

- CIS Controls v8 — Safeguard 4.6 Securely Manage Enterprise Assets and Software (use of secure management protocols)
- CIS Cisco IOS Benchmark — management plane (SSH, VTY transport)
- NIST SP 800-53 Rev. 5 — SC-8 Transmission Confidentiality and Integrity, CM-7 Least Functionality
- RFC 1350 The TFTP Protocol (Revision 2); RFC 959 File Transfer Protocol; RFC 4217 Securing FTP with TLS
- tftp-hpa and vsftpd manual pages (secure mode, TLS options)
- UEFI Specification — HTTP Boot and Secure Boot
- CISA and NSA network infrastructure hardening guidance (secure management protocols)
