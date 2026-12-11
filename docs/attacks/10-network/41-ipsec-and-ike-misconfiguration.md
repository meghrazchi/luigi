# IPsec and IKE misconfiguration

> **Category:** Network · **Part:** Part II — Common · **Severity:** High · **Related:** [VPN appliance exploitation](../10-network/18-vpn-appliance-exploitation.md), [VPN split tunneling and remote access risks](../10-network/40-vpn-split-tunneling-and-remote-access-risks.md), [Weak cipher / crypto](../15-cryptography-data/01-weak-cipher-crypto.md), [Hash cracking](../15-cryptography-data/04-hash-cracking.md), [Key management failures](../15-cryptography-data/10-key-management-failures.md), [Overlay network and tunnel injection (GRE, VXLAN)](../10-network/28-overlay-network-and-tunnel-injection-gre-vxlan.md)
> **Standards:** CWE-326 / CWE-327 / CWE-521 / MITRE ATT&CK T1600.001, T1133, T1557

## 1. Summary

IPsec site-to-site and remote-access tunnels protect traffic between offices, data centers, clouds and partners, but their security depends entirely on how IKE (the key exchange) and ESP (the data protection) are configured. Legacy settings that are still common, such as IKEv1 aggressive mode with pre-shared keys, weak Diffie-Hellman groups, DES/3DES and MD5/SHA-1, reused or wildcard pre-shared keys and missing perfect forward secrecy, allow offline key cracking, peer impersonation and long-term decryption. The control that matters most is a single, enforced crypto profile: IKEv2 only, certificate-based peer authentication with strict identity checks, AES-GCM with strong DH groups and PFS, and IKE reachable only from known peers.

## 2. How the attack works

IPsec has two layers: IKE (Internet Key Exchange, UDP 500, and UDP 4500 with NAT traversal) authenticates the peers and negotiates keys; ESP (IP protocol 50) encrypts the traffic. Weaknesses are almost always configuration choices rather than protocol breaks.

In depth:
- **IKEv1 aggressive mode with PSK.** Aggressive mode sends the responder's authentication hash, derived from the pre-shared key, before the peer is authenticated. Anyone who can talk to the gateway can obtain that value and attempt to guess the PSK offline; short or human-chosen PSKs fall quickly.
- **Weak or reused PSKs.** One PSK shared across many branches or partners, wildcard PSKs that accept any peer address, and PSKs stored in plaintext configs or tickets mean one leak exposes many tunnels and lets an attacker impersonate a peer.
- **Weak algorithms.** DES/3DES, MD5 or SHA-1 integrity, and DH groups 1, 2 and 5 provide inadequate security margins; attackers who record traffic today may decrypt it later if the key exchange is weak. Adversaries with device access have also been known to weaken crypto settings deliberately (ATT&CK T1600.001).
- **No PFS and long lifetimes.** Without perfect forward secrecy, child SA keys derive from the same IKE secret; with long lifetimes a single compromise exposes large volumes of traffic.
- **Loose peer identity checks.** Certificate authentication that accepts any certificate from a trusted CA, without matching the expected peer identity, lets any holder of a certificate from that CA impersonate a peer.
- **Overly broad traffic selectors and policies.** Tunnels negotiated with `any`/`0.0.0.0/0` selectors, or permissive filtering on traffic arriving through the tunnel, give a compromised partner or branch full reach into the network.
- **IKE exposed to the internet.** IKE daemons have had serious pre-authentication flaws (for example IKEv1 memory disclosure in Cisco devices, and RSA-encryption-based IKEv1 authentication modes vulnerable to Bleichenbacher-style attacks disclosed in 2018). Accepting IKE from anywhere enlarges that attack surface and invites resource-exhaustion attempts.
- **Legacy remote access.** IKEv1 with XAuth and group PSKs for remote users makes the group secret effectively public among all users.

It matters because IPsec tunnels are trusted paths: traffic from them often bypasses inspection and lands directly in internal networks.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker reaches gateway on UDP 500 or 4500"] --> B["Gateway offers IKEv1 aggressive mode or weak proposals"]
    B --> C["PSK-derived value obtained for offline guessing"]
    C --> D["Weak or shared PSK recovered"]
    D --> E["Attacker impersonates peer or decrypts recorded traffic"]
    E --> F["Trusted tunnel into internal network"]
    P1["IKE limited to known peer addresses"] -.blocks.-> A
    P2["IKEv2 only with AES-GCM, strong DH groups and PFS"] -.blocks.-> B
    P3["Certificate auth with strict peer identity"] -.blocks.-> C
    P4["Unique long random PSKs per peer in a vault"] -.blocks.-> D
    P5["Narrow traffic selectors and filtering on tunnel traffic"] -.blocks.-> F
    D1["Detect: IKE from unknown sources and failed negotiations"] -.detects.-> A
    D2["Detect: SA with weak proposal or config drift"] -.detects.-> B
```

## 4. Threat model

- **Preconditions:** a gateway accepts IKE from arbitrary sources or from a compromised peer; legacy proposals or aggressive mode are enabled; PSKs are short, shared or exposed; peer identity is not strictly validated.
- **Assets at risk / impact:** confidentiality and integrity of inter-site, cloud and partner traffic; impersonation of a branch or partner to gain a trusted tunnel; long-term decryption of recorded traffic; lateral access from partner tunnels.
- **Affected environments:** firewalls and routers terminating site-to-site VPNs (Cisco IOS/ASA/FTD, Palo Alto, Fortinet, Juniper, Check Point), Linux strongSwan and Libreswan gateways, Windows RRAS and Always On VPN device tunnels, cloud VPN gateways connecting to on-premises devices, and partner/B2B tunnels.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Protocol | IKEv2 only; disable IKEv1 and aggressive mode | Prevent | P1 |
| Crypto | AES-GCM-256 (or AES-256 with SHA-256+), DH group 19/20/21 (min 14), PFS on child SAs | Prevent | P1 |
| Authentication | Certificate-based peer auth with explicit expected identity | Prevent | P1 |
| Authentication | Where PSK unavoidable: unique, random, 32+ character PSK per peer, stored in a vault | Prevent | P1 |
| Exposure | IKE/NAT-T accepted only from known peer IPs (control-plane ACL) | Prevent | P1 |
| Policy | Narrow traffic selectors; firewall policy applied to decrypted tunnel traffic | Prevent | P1 |
| Lifetimes | IKE SA ≤ 24 h, child SA ≤ 8 h or byte-based rekey | Prevent | P2 |
| Patch | IKE daemon and firmware patched per vendor advisories | Prevent | P1 |
| Config mgmt | Standard crypto profile in templates; drift detection | Detect | P2 |
| Monitoring | Logs of IKE negotiations, failures and established proposals | Detect | P2 |
| Response | PSK/certificate rotation runbook per tunnel | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory every IPsec tunnel: endpoints, owner, partner or internal, IKE version, authentication method, proposals, PFS, lifetimes and traffic selectors.
- Pull currently negotiated SAs from devices (`show crypto ikev2 sa detail`, `show crypto isakmp sa detail`, `swanctl --list-sas`) to see what is actually used, not just configured.
- Flag IKEv1, aggressive mode, DES/3DES, MD5/SHA-1, DH groups 1/2/5, missing PFS, wildcard or shared PSKs, and `any` selectors.
- Check whether IKE (UDP 500/4500) is reachable from the internet beyond known peers, using an authorized external scan of your own gateways.
- Locate where PSKs and private keys are stored and who can read them.

### Phase 2 — Implement

1. **Define a standard crypto profile** aligned with NIST SP 800-77 Rev. 1, RFC 8247 (IKEv2 algorithms) and RFC 8221 (ESP algorithms), and publish it to partners.
2. **Cisco IOS XE IKEv2 example** with certificate authentication and PFS:

```text
crypto ikev2 proposal P-STRONG
 encryption aes-gcm-256
 prf sha384
 group 20
crypto ikev2 policy POL-STRONG
 proposal P-STRONG
crypto ikev2 profile PROF-BRANCH12
 match identity remote fqdn branch12.vpn.example.com
 identity local fqdn hq.vpn.example.com
 authentication remote rsa-sig
 authentication local rsa-sig
 pki trustpoint CORP-VPN-CA
 lifetime 28800
crypto ipsec transform-set TS-GCM esp-gcm 256
 mode tunnel
crypto ipsec profile IPSEC-BRANCH12
 set transform-set TS-GCM
 set pfs group20
 set ikev2-profile PROF-BRANCH12
```

3. **strongSwan (`swanctl.conf`) example** with strict identities and narrow selectors:

```text
connections {
  hq-branch12 {
    version = 2
    proposals = aes256gcm16-prfsha384-ecp384
    remote_addrs = 198.51.100.12
    local {
      auth = pubkey
      certs = hq.pem
      id = hq.vpn.example.com
    }
    remote {
      auth = pubkey
      id = branch12.vpn.example.com
    }
    children {
      net {
        local_ts  = 10.10.0.0/16
        remote_ts = 10.112.0.0/24
        esp_proposals = aes256gcm16-ecp384
        rekey_time = 8h
      }
    }
  }
}
```

4. **Disable IKEv1 and aggressive mode** on every gateway; where a partner still requires IKEv1, isolate that tunnel, use main mode with a unique random PSK and strong proposals, and set a migration deadline.
5. **Replace PSKs with certificates** from an internal CA dedicated to VPN gateways; where PSKs remain, generate them randomly (at least 32 characters) per peer, store them in a secrets vault, and never send them by email or ticket.
6. **Restrict IKE exposure.** Apply a control-plane or interface ACL so UDP 500/4500 and ESP are accepted only from known peer addresses; remote-access gateways that must accept IKE from anywhere should use IKEv2 with EAP or certificates, and rate-limit negotiations.
7. **Filter tunnel traffic.** Treat decrypted traffic from partner and branch tunnels as a separate firewall zone with least-privilege rules; avoid `any` selectors.
8. **Patch and monitor.** Track vendor advisories for IKE daemons; forward IKE logs (negotiation, failures, chosen proposals) to the SIEM.

### Phase 3 — Roll out

- **Pilot:** migrate internal branch tunnels first, one at a time, using the standard profile; keep the old tunnel definition ready for fallback.
- **Broad:** migrate cloud VPN connections (matching the cloud provider's supported proposals) and remaining internal tunnels; then partner tunnels with agreed change windows.
- **Enforce:** remove legacy proposals from global defaults so new tunnels cannot negotiate them; IKEv1 disabled everywhere except time-boxed, documented exceptions.
- **Compatibility risks:** older devices and some partner equipment lack IKEv2, AES-GCM or ECP groups; proposal mismatches cause silent tunnel failures; certificate expiry can take down tunnels. **Rollback:** keep previous proposals as a secondary entry during the migration window only, monitor SA establishment, and alert on certificate expiry 30 days ahead.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Tunnel inventory and SA audit | Network engineering | M |
| Standard crypto profile definition | Security architecture / cryptography owner | S |
| VPN PKI and certificate lifecycle | PKI team | M |
| Tunnel migration to IKEv2 and certificates | Network engineering | L |
| Partner coordination and exceptions | Third-party risk / network engineering | M |
| IKE exposure ACLs and monitoring | Network security / SOC | S |

## 7. Verification and testing

- **Negotiated SAs:** `show crypto ikev2 sa detail` or `swanctl --list-sas` shows IKEv2, AES-GCM-256, the expected DH group and PFS for every tunnel; no `isakmp` (IKEv1) SAs remain except documented exceptions.
- **Proposal audit:** an authorized, in-scope scan of your own gateways with an IKE-aware scanner confirms that IKEv1, aggressive mode and weak transforms are rejected.
- **Exposure:** from an authorized external host not in the peer list, IKE packets to the gateway receive no response.
- **Identity checks:** in a lab, a peer presenting a valid certificate from the same CA but a different identity is rejected.
- **Config compliance:** automated checks on exported configs (for example a CI job parsing device configs) fail on `aggressive`, `des`, `3des`, `md5`, `sha1` integrity or `group 2`/`group 5`.

```bash
# Simple config lint over exported device configs (adjust patterns per vendor)
grep -nE -i 'aggressive|esp-3des|esp-des|esp-md5|md5|group (1|2|5)( |$)|crypto isakmp key .* address 0\.0\.0\.0' \
  configs/*.cfg && { echo "Weak IPsec settings found"; exit 1; } || echo "OK"
```

## 8. Detection and monitoring

**Log sources:** gateway IKE/IPsec logs (Cisco syslog, PAN-OS system logs for IKE, FortiGate VPN event logs, strongSwan charon logs), firewall logs for UDP 500/4500 and ESP, NetFlow, configuration management drift reports.

**Key signals:**
- IKE packets from sources that are not configured peers, especially bursts across many gateways (scanning).
- Repeated IKE authentication failures for a peer (PSK guessing, misconfiguration or impersonation attempts).
- SAs established with legacy proposals or without PFS after the migration.
- Configuration changes that add weak proposals, enable aggressive mode or add wildcard PSKs.
- A tunnel suddenly established from a new peer address for an existing identity.

```spl
index=network (sourcetype=cisco:asa OR sourcetype=cisco:ios OR sourcetype=fortigate_event) (dest_port=500 OR dest_port=4500)
| lookup vpn_known_peers peer_ip AS src_ip OUTPUT tunnel_name
| where isnull(tunnel_name)
| stats count AS packets dc(dest_ip) AS gateways min(_time) AS first max(_time) AS last BY src_ip
| where packets > 10
| convert ctime(first) ctime(last)
```

`vpn_known_peers` is a placeholder lookup of approved peer IPs.

**Expected false positives:** remote-access gateways that legitimately accept IKE from any user, partners changing their public IP, cloud VPN endpoints with rotating addresses, and internet-wide research scanners.

## 9. Incident response playbook

1. **Triage:** determine which tunnel or gateway is affected, whether a negotiation succeeded with an unexpected peer, and which proposals and identities were used.
2. **Contain:** clear the suspicious SAs, block the source address, and temporarily disable the tunnel if peer impersonation is suspected.
3. **Scope:** review traffic from the tunnel's decrypted zone during the suspicious window; check whether the PSK or private key may have been exposed (config backups, tickets, device compromise).
4. **Eradicate:** rotate the PSK or revoke and reissue certificates for both peers; remove any weak proposals or unauthorized config changes; patch the gateway if a vulnerability was involved.
5. **Recover:** re-establish the tunnel with the standard profile and verify SA parameters and traffic selectors.
6. **Lessons learned:** migrate remaining PSK tunnels to certificates, tighten IKE peer ACLs, and add drift detection for crypto settings.

## 10. Implementation checklist

- [ ] Tunnel inventory with owner, peer, IKE version, auth method and proposals
- [ ] Standard crypto profile published (IKEv2, AES-GCM, DH 19/20/21, PFS)
- [ ] IKEv1 and aggressive mode disabled; exceptions documented with deadlines
- [ ] Certificate-based peer authentication with strict identity matching
- [ ] Remaining PSKs unique, random, 32+ characters, stored in a vault
- [ ] No wildcard PSKs or `0.0.0.0` peer definitions
- [ ] UDP 500/4500 and ESP accepted only from known peers where possible
- [ ] Narrow traffic selectors and firewall policy on tunnel traffic
- [ ] SA lifetimes and rekey intervals set per profile
- [ ] Config lint in CI fails on weak transforms
- [ ] IKE logs in SIEM with alerts on unknown peers and auth failures
- [ ] Certificate expiry monitoring for VPN gateways

## 11. References

- NIST SP 800-77 Rev. 1, Guide to IPsec VPNs
- NSA Cybersecurity Information Sheet: Configuring IPsec Virtual Private Networks
- CISA / NSA Cybersecurity Information Sheet: Selecting and Hardening Remote Access VPN Solutions
- IETF RFC 7296 (IKEv2), RFC 8247 (Algorithm Implementation Requirements for IKEv2), RFC 8221 (Cryptographic Algorithm Implementation Requirements for ESP and AH)
- NIST SP 800-57 Part 1 Rev. 5, Recommendation for Key Management
- Felsch et al., "The Dangers of Key Reuse: Practical Attacks on IPsec IKE" (USENIX Security 2018)
- strongSwan documentation: swanctl.conf; Cisco IOS XE FlexVPN and IKEv2 configuration guide
- MITRE ATT&CK T1600.001 Weaken Encryption: Reduce Key Space; T1133 External Remote Services
