# Captive portal bypass

> **Category:** Wireless · **Part:** Part II — Common · **Severity:** Medium · **Related:** [DNS tunneling](../10-network/04-dns-tunneling.md), [Session hijacking](../09-authentication-session/04-session-hijacking.md), [IPv6 attacks on IPv4-only networks](../10-network/22-ipv6-attacks-on-ipv4-only-networks.md), [Karma and probe-request attacks](../13-wireless/09-karma-and-probe-request-attacks.md), [VLAN hopping](../10-network/13-vlan-hopping.md)
> **Standards:** CWE-290 (Authentication Bypass by Spoofing) / CWE-288 (Authentication Bypass Using an Alternate Path or Channel) / MITRE ATT&CK T1572 (Protocol Tunneling) / T1071.004 (Application Layer Protocol: DNS)

## 1. Summary

Captive portals gate guest and hotspot Wi-Fi behind a sign-in, payment or terms page, but they usually identify the client only by MAC and IP address and often leave some traffic open before sign-in. Bypass techniques reuse the identity of an already authenticated client, tunnel traffic through allowed protocols such as DNS, or slip past filters that only cover IPv4 or specific ports. The impact ranges from free access and lost revenue to anonymous misuse of your internet connection and, where guest networks are poorly segmented, access to internal systems. The control that matters most is a default-deny pre-authentication policy enforced on every protocol and address family, with the guest network fully isolated from internal networks.

## 2. How the attack works

A captive portal sits on the gateway of an open (or shared-key) SSID. Unauthenticated clients are redirected to the portal; after sign-in, the gateway adds the client's MAC and/or IP address to an allow list. Bypasses exploit the gap between "a device signed in" and "this packet belongs to that device".

- **MAC/IP impersonation.** Because the allow list is keyed on MAC and IP, a device that copies the addresses of an authenticated client can share or take over its session. On open SSIDs there is no per-client encryption key binding traffic to the device that signed in.
- **Protocol tunneling.** Many portals let DNS (and sometimes ICMP) through before sign-in so that redirection works. Arbitrary data can be encoded in DNS queries to an external resolver or domain, turning port 53 into a full tunnel.
- **Incomplete filtering.** Rules that cover IPv4 but not IPv6, TCP but not UDP, or only ports 80/443 leave paths open. Allow-listed "walled garden" domains (payment providers, identity providers, CDNs) can be abused if they front arbitrary content.
- **Portal application flaws.** The portal is a web app: weak session handling, predictable vouchers, injection flaws, or client-side-only checks can grant access.
- **Pre-auth exposure of internal services.** Guest networks that are not isolated may expose the gateway's management interface or internal hosts before sign-in.

**Why it matters.** Beyond freeloading, an attacker gains anonymous internet access attributed to your organization (abuse complaints, legal exposure), can reach other guests where client isolation is missing, and can pivot inward if guest and corporate networks are not separated. For hotels, airports and retail it is also direct revenue and compliance risk.

**Modern standards.** RFC 8910 (DHCP/RA captive-portal option) and RFC 8908 (Captive Portal API) improve client detection of portals, and WPA3 Enhanced Open (OWE) gives each guest an individually encrypted link, which makes impersonating another client's session much harder.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Unauthenticated client on guest SSID"] --> B1["Copies MAC and IP of signed-in client"]
    A --> B2["Tunnels data over pre-auth DNS or ICMP"]
    A --> B3["Uses unfiltered IPv6 or ports"]
    A --> B4["Exploits portal web app flaw"]
    B1 --> C["Internet access without sign-in"]
    B2 --> C
    B3 --> C
    B4 --> C
    C --> D["Anonymous abuse or pivot to internal network"]
    OWE["Enhanced Open OWE per-client encryption"] -.blocks.-> B1
    DNS["Pre-auth DNS only to portal resolver, tunneling filter"] -.blocks.-> B2
    DD["Default-deny pre-auth for IPv4 and IPv6, all protocols"] -.blocks.-> B3
    APP["Portal secure coding and WAF"] -.blocks.-> B4
    ISO["Guest VLAN isolation and client isolation"] -.blocks.-> D
    B1 --> DET1["Alert: same MAC on two ports or duplicate IP"]
    B2 --> DET2["Alert: high-entropy DNS from unauthenticated clients"]
```

## 4. Threat model

- **Preconditions:** a guest or hotspot network gated by a captive portal; enforcement keyed only on MAC/IP; any pre-authentication traffic allowed beyond what the portal strictly needs; attacker within radio range.
- **Assets at risk / impact:** service revenue and fair-use limits; the organization's public IP reputation; other guests' devices; internal networks and the gateway itself if segmentation is weak; legal exposure for traffic sent through the connection.
- **Affected environments:** hotels, airports, retail, hospitals, campuses, conference venues, corporate guest Wi-Fi, in-flight and transit Wi-Fi; portal products on controllers, firewalls and open-source gateways.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Network | Default-deny pre-auth firewall for IPv4 and IPv6, all protocols | Prevent | P1 |
| Network | Pre-auth DNS only to the portal's resolver; block external DNS, DoT and DoH endpoints | Prevent | P1 |
| Network | Guest VLAN isolated from internal networks; no management interfaces reachable | Prevent | P1 |
| Wireless | Client isolation (`ap_isolate=1` or controller equivalent) | Prevent | P1 |
| Wireless | WPA3 Enhanced Open (OWE) or Passpoint instead of plain open SSID | Prevent | P2 |
| Session | Session timeouts, idle timeouts, re-authentication and device limits per account | Prevent | P2 |
| Application | Portal secure development, random vouchers, rate limiting, WAF | Prevent | P2 |
| Standards | RFC 8910 / RFC 8908 portal signaling | Prevent | P3 |
| Monitoring | Duplicate MAC/IP, DNS tunneling and traffic-volume anomaly alerts | Detect | P2 |
| Response | Session revocation and abuse runbook | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Document the portal architecture: SSIDs, gateway, enforcement point, allow-list key (MAC, IP, both) and walled-garden entries.
- Dump the pre-authentication rule set and check each allowed flow against what the portal needs (DHCP, DNS to the portal resolver, HTTP/HTTPS to the portal host).
- Confirm whether IPv6 is enabled on the guest VLAN and whether pre-auth rules cover it.
- Verify the guest VLAN cannot reach internal subnets, the gateway management plane or other guests.

### Phase 2 — Implement

1. **Default-deny pre-auth policy** for both address families, with only DHCP, the portal resolver and the portal allowed:

```nft
# /etc/nftables.d/guest-preauth.nft (excerpt) - guest interface wlan-guest
table inet guest {
  set authed_v4 { type ipv4_addr . ether_addr; timeout 8h; }
  set authed_v6 { type ipv6_addr . ether_addr; timeout 8h; }
  chain forward {
    type filter hook forward priority 0; policy drop;
    iifname "wlan-guest" ip saddr . ether saddr @authed_v4 accept
    iifname "wlan-guest" ip6 saddr . ether saddr @authed_v6 accept
    iifname "wlan-guest" ip daddr 10.0.0.0/8 drop
  }
  chain input {
    type filter hook input priority 0; policy drop;
    iifname "wlan-guest" udp dport { 67, 547 } accept
    iifname "wlan-guest" meta l4proto { tcp, udp } th dport 53 accept   # local portal resolver only
    iifname "wlan-guest" tcp dport { 80, 443 } accept                   # portal web server
    ct state established,related accept
  }
}
```

2. **Control DNS before sign-in.** Answer pre-auth queries only from the local resolver, return the portal address or NXDOMAIN for external names, enforce query length and rate limits, and block known DoH/DoT endpoints for unauthenticated clients.
3. **Isolate clients and segments.** Enable client isolation on the SSID and keep the guest VLAN routed only to the internet.

```ini
# /etc/hostapd/hostapd-guest.conf (excerpt) - Enhanced Open with isolation
ssid=Example-Guest
wpa=2
wpa_key_mgmt=OWE
rsn_pairwise=CCMP
ieee80211w=2
ap_isolate=1
```

4. **Harden sessions.** Bind authorization to MAC and IP together, expire sessions on DHCP lease release or idle timeout, limit concurrent devices per voucher or account, and require re-authentication daily.
5. **Advertise the portal correctly** with the RFC 8910 DHCP option 114 / RA option and an RFC 8908 API endpoint so clients show the sign-in reliably instead of users working around it.
6. **Secure the portal app.** Generate vouchers from a CSPRNG, rate-limit sign-in and voucher checks, validate all input server-side and place the portal behind a WAF; do not expose admin pages on the guest VLAN.

### Phase 3 — Roll out

- **Pilot:** apply the new rule set and DNS policy at one site; monitor sign-in success, portal detection on iOS/Android/Windows/macOS and helpdesk tickets.
- **Broad:** roll to all sites through the controller or configuration management.
- **Enforce:** OWE or OWE transition mode on guest SSIDs; regular rule-set reviews.
- **Compatibility risks:** strict DNS policy can break captive-portal detection on some OS versions; OWE is unsupported on older clients (use OWE transition mode); client isolation breaks casting/printing for guests. **Rollback:** keep the previous rule set as a versioned file and the SSID profile export.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Pre-auth firewall and DNS policy | Network security | M |
| Guest VLAN and client isolation | Network engineering | S |
| OWE / Passpoint rollout | Wireless engineering | M |
| Portal application hardening | Application owner / vendor | M |
| Monitoring and abuse runbook | SOC | S |

## 7. Verification and testing

- **Rule review:** `nft list table inet guest` (or the firewall/controller export) shows default drop and no broad pre-auth allows; IPv6 rules mirror IPv4.
- **Pre-auth test:** from an unauthenticated lab client, confirm that only DHCP, local DNS and the portal are reachable, that external resolvers and IPv6 internet are unreachable, and that internal subnets time out.
- **Session test:** after sign-out or idle timeout, the client is removed from the allow set (`nft list set inet guest authed_v4`).
- **Isolation test:** two guest clients cannot reach each other.
- **Assessment:** an authorized, in-scope penetration test of the portal and guest network before major changes and annually.

## 8. Detection and monitoring

**Log sources:** gateway/firewall logs, DNS resolver query logs, DHCP logs, portal authentication logs, controller client tables.

**Key signals:**
- One MAC address seen with two IPs or on two APs at once; duplicate IP conflicts in DHCP.
- Unauthenticated clients sending many long, high-entropy DNS queries or many queries to a single domain.
- Large traffic volumes from clients with no matching portal sign-in record.

```spl
index=dns sourcetype=guest_resolver client_state="unauthenticated"
| eval qlen=len(query)
| stats count avg(qlen) AS avg_len dc(query) AS uniq BY src_ip, src_mac
| where count > 200 AND avg_len > 50
```

*(Index, sourcetype and fields are placeholders; map them to your resolver and portal logs.)*

**Expected false positives:** OS connectivity checks and portal detection probes, devices with MAC randomization reconnecting, CDN-heavy domains with long hostnames.

## 9. Incident response playbook

1. **Triage:** confirm the alert, map MAC/IP to sessions and APs, and decide whether it is freeloading, tunneling or an attempt to reach internal networks.
2. **Contain:** revoke the affected sessions, block the MAC/IP pair, and if internal access was attempted, tighten the guest ACL immediately.
3. **Scope:** review firewall logs for flows to internal ranges or the gateway management plane, and DNS logs for tunnel domains.
4. **Eradicate:** close the rule gap that allowed the bypass (IPv6, DNS, walled-garden entry, portal bug) and patch the portal.
5. **Recover:** re-issue vouchers if they were guessed or shared; notify abuse contacts if external complaints were received.
6. **Lessons learned:** add the bypass path to the pre-auth test suite and schedule periodic rule reviews.

## 10. Implementation checklist

- [ ] Pre-auth policy default-deny for IPv4 and IPv6
- [ ] Only DHCP, local DNS and portal allowed before sign-in
- [ ] External DNS, DoT and known DoH endpoints blocked pre-auth
- [ ] Guest VLAN cannot reach internal networks or management interfaces
- [ ] Client isolation enabled on guest SSIDs
- [ ] OWE or OWE transition mode on guest SSIDs where supported
- [ ] Sessions bound to MAC and IP with idle and absolute timeouts
- [ ] Per-account device limits and random vouchers
- [ ] RFC 8910 / RFC 8908 portal signaling configured
- [ ] Portal behind WAF and included in security testing
- [ ] Alerts for duplicate MAC/IP and DNS tunneling from unauthenticated clients
- [ ] Abuse and session-revocation runbook documented

## 11. References

- RFC 8910 — Captive-Portal Identification in DHCP and Router Advertisements
- RFC 8908 — Captive Portal API
- RFC 8952 — Captive Portal Architecture
- RFC 8110 — Opportunistic Wireless Encryption
- Wi-Fi Alliance Wi-Fi CERTIFIED Enhanced Open and Passpoint documentation
- NIST SP 800-153 — Guidelines for Securing Wireless Local Area Networks
- OWASP Application Security Verification Standard (for the portal application)
- MITRE ATT&CK T1572 — Protocol Tunneling
