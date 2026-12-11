# Encrypted DNS (DoH) bypass of DNS security controls

> **Category:** Network · **Part:** Part II — Common · **Severity:** Medium · **Related:** [DNS tunneling](../10-network/04-dns-tunneling.md), [DNS cache poisoning](../10-network/03-dns-cache-poisoning.md), [Botnet / C2](../11-malware-endpoint/07-botnet-c2.md), [Data exfiltration](../15-cryptography-data/07-data-exfiltration.md), [QUIC and HTTP-3 visibility gaps](../10-network/39-quic-and-http-3-visibility-gaps.md), [Network visibility and east-west monitoring gaps](../10-network/46-network-visibility-and-east-west-monitoring-gaps.md)
> **Standards:** MITRE ATT&CK T1572, T1071.001, T1071.004, T1562 / CWE-693

## 1. Summary

Enterprises rely on their own recursive resolvers for protective DNS: blocking malicious domains, logging every lookup with client attribution, and feeding detections such as [DNS tunneling](../10-network/04-dns-tunneling.md) analytics. DNS over HTTPS (DoH), DNS over TLS (DoT) and DNS over QUIC (DoQ) are good privacy technologies, but when browsers, operating systems or malware send encrypted DNS directly to an outside resolver, those controls are silently skipped. The control that matters most is to adopt encrypted DNS on the enterprise's own terms: run an internal encrypted-capable resolver, point every managed client at it by policy, and block or alert on encrypted DNS to any other resolver.

## 2. How the attack works

DoH (RFC 8484) carries DNS messages inside ordinary HTTPS on TCP 443 (or HTTP/3 over UDP 443); DoT (RFC 7858) uses a dedicated port, TCP 853; DoQ (RFC 9250) uses QUIC on UDP 853. DoT and DoQ are easy to spot and block by port. DoH is deliberately indistinguishable from web traffic, so port-based egress rules do not catch it.

Ways encrypted DNS bypasses enterprise controls:
- **Browser-level resolvers.** Firefox's Trusted Recursive Resolver mode and Chrome/Edge "secure DNS" let the browser resolve names itself. Chrome's automatic mode upgrades only when the system resolver has a known DoH equivalent, while Firefox can switch to an outside provider in some regions; users can also choose a provider manually.
- **Operating system encrypted DNS.** Windows 11 and Windows Server 2022+, macOS/iOS encrypted DNS profiles, and Android Private DNS (DoT) can send all lookups to a configured outside resolver, which overrides the DHCP-assigned enterprise resolver.
- **Relay and privacy services.** Apple iCloud Private Relay and consumer VPN or privacy apps route DNS and traffic through third-party infrastructure.
- **Malware using DoH.** Several malware families have used public DoH resolvers to look up command-and-control domains or carry data in DNS records, so lookups never appear in enterprise resolver logs and DNS firewall blocks never apply. Because the traffic goes to a large, reputable provider over HTTPS, it blends with normal browsing.
- **Self-hosted DoH endpoints.** An attacker can run a DoH server on any HTTPS host, so blocking a list of well-known providers is never complete.

Why it matters: protective DNS is one of the cheapest and most effective controls an organization has, and it is also a primary source of investigation data. Uncontrolled encrypted DNS removes both, and it does so without any error or alert. The tunneling-specific analytics and the basic DoH browser policy are covered in [DNS tunneling](../10-network/04-dns-tunneling.md); this page covers the full enterprise encrypted-DNS strategy.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Browser, OS or malware enables encrypted DNS"] --> B["Lookup sent to outside DoH or DoT resolver"]
    B --> C["Enterprise resolver never sees the query"]
    C --> D["Protective DNS blocks and logging skipped"]
    D --> E["Malicious domain resolved and C2 or exfiltration proceeds"]
    P1["Internal resolver offers DoH and DoT"] -.blocks.-> A
    P2["Browser and OS policy pins encrypted DNS to internal resolver"] -.blocks.-> A
    P3["Block TCP and UDP 853 outbound except resolvers"] -.blocks.-> B
    P4["Block DoH category and known resolver endpoints at proxy or NGFW"] -.blocks.-> B
    P5["Canary domain and Private Relay opt-out answers"] -.blocks.-> A
    D1["Detect: non-browser processes to DoH resolver IPs"] -.detects.-> B
    D2["Detect: hosts with traffic but no internal DNS queries"] -.detects.-> C
```

## 4. Threat model

- **Preconditions:** clients or malware are able to reach an outside resolver on 443 or 853; no enterprise policy pins encrypted DNS to the internal resolver; the web gateway does not categorize or decrypt DoH traffic.
- **Assets at risk / impact:** loss of protective DNS filtering and DNS logging, enabling malware C2, phishing domain access and exfiltration that would otherwise be blocked or detected; weakened incident investigations; inconsistent split-horizon resolution of internal names.
- **Affected environments:** Windows 10/11 and Windows Server 2022+, macOS and iOS, Android, Chromium browsers and Firefox, Linux with systemd-resolved, developer tools and runtimes with built-in DoH, and unmanaged BYOD on corporate networks.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Resolver | Internal resolver supports DoH/DoT with protective DNS and logging | Prevent | P1 |
| Endpoint | Browser policy: DoH off or templated to internal resolver | Prevent | P1 |
| Endpoint | OS policy: Windows DoH setting, Apple DNS settings payload, Android private DNS via EMM | Prevent | P1 |
| Egress | Outbound TCP/UDP 853 allowed only from designated resolvers | Prevent | P1 |
| Web gateway | Block DoH application/category and known public resolver endpoints | Prevent | P2 |
| DNS | Answer NXDOMAIN for `use-application-dns.net`, `mask.icloud.com` and `mask-h2.icloud.com` | Prevent | P2 |
| Egress | Default-deny server egress so servers cannot reach outside resolvers at all | Prevent | P2 |
| Endpoint telemetry | EDR network events attributing 443 connections to known resolver IPs | Detect | P1 |
| Analytics | Hosts with web traffic but no internal DNS activity | Detect | P2 |
| Response | Host isolation and domain-block runbook for DoH-based C2 | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- List the enterprise resolvers and whether they can serve DoH/DoT to clients (for example BIND 9.18+, Unbound, Windows DNS where supported, or a protective DNS service with a private DoH endpoint).
- Inventory encrypted-DNS settings per platform: browser policies, Windows DoH configuration (`Get-DnsClientDohServerAddress`), MDM profiles on Apple devices, Android private DNS mode.
- From firewall and proxy logs, measure traffic on TCP/UDP 853 and HTTPS to well-known public resolver hostnames and IPs; break it down by process using EDR telemetry.
- Find hosts that generate web traffic but few or no queries to internal resolvers; they are likely resolving elsewhere.

### Phase 2 — Implement

1. **Offer encrypted DNS internally.** Enable DoH and DoT on the internal resolver so clients can encrypt to it without losing protective DNS (BIND 9.18+ example):

```text
tls corp-tls {
    cert-file "/etc/bind/tls/resolver.crt";
    key-file  "/etc/bind/tls/resolver.key";
};
http corp-doh { endpoints { "/dns-query"; }; };
options {
    listen-on port 853 tls corp-tls { 10.0.0.53; };
    listen-on port 443 tls corp-tls http corp-doh { 10.0.0.53; };
    response-policy { zone "rpz.corp"; };
};
```

2. **Pin browsers to the internal resolver.** Chrome/Edge: `DnsOverHttpsMode` = `secure` with `DnsOverHttpsTemplates`, or `off` if internal DoH is not available. Firefox `DNSOverHTTPS` policy locked:

```json
{
  "policies": {
    "DNSOverHTTPS": {
      "Enabled": true,
      "ProviderURL": "https://resolver.corp.example.com/dns-query",
      "Locked": true,
      "Fallback": false
    }
  }
}
```

3. **Configure Windows encrypted DNS.** Register the internal resolver's DoH template and use the Group Policy setting `Computer Configuration > Administrative Templates > Network > DNS Client > Configure DNS over HTTPS (DoH) name resolution` (Allow or Require) so clients encrypt only to the enterprise resolver.

```powershell
Add-DnsClientDohServerAddress -ServerAddress 10.0.0.53 `
  -DohTemplate "https://resolver.corp.example.com/dns-query" `
  -AllowFallbackToUdp $false -AutoUpgrade $true
Get-DnsClientDohServerAddress | Where-Object ServerAddress -eq "10.0.0.53"
```

4. **Apple and Android.** Deploy an MDM DNS settings payload (`com.apple.dnsSettings.managed`) pointing to the internal DoH/DoT server; manage Android private DNS mode through the EMM so users cannot point it at a public provider.
5. **Signal opt-outs via DNS.** On internal resolvers answer NXDOMAIN for Firefox's canary `use-application-dns.net` and for Apple's `mask.icloud.com` and `mask-h2.icloud.com` so Private Relay is disabled on the corporate network (RPZ example):

```text
use-application-dns.net   CNAME .
mask.icloud.com           CNAME .
mask-h2.icloud.com        CNAME .
```

6. **Block outside encrypted DNS.** Allow TCP/UDP 853 only from resolvers; on the web gateway or NGFW, block the DoH application/category and a maintained list of public DoH hostnames. Do not rely on lists alone; combine with endpoint policy and detection.
7. **Restrict server egress.** Servers should reach only the internal resolver for DNS and an allowlist of destinations for everything else, which defeats DoH-based C2 from server workloads.

### Phase 3 — Roll out

- **Pilot:** enable internal DoH/DoT and push browser and Windows policies to IT devices; verify split-horizon internal names still resolve and protective DNS blocks still trigger.
- **Broad:** expand by device group; turn on canary and Private Relay NXDOMAIN answers; enable 853 blocking in log mode, then block.
- **Enforce:** block the DoH category at the gateway; alert on any managed device resolving through an outside provider.
- **Compatibility risks:** developer tools and some applications hard-code public DoH; Private Relay users lose that feature on the corporate network; internal DoH certificates must be trusted by all clients. **Rollback:** revert gateway blocks to alert-only and set browser policy back to `automatic`; keep the internal DoH endpoint running.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Internal DoH/DoT resolver and certificates | DNS / infrastructure team | M |
| Browser and Windows DoH policies | Endpoint engineering | S |
| Apple and Android MDM DNS payloads | Mobile device management team | S |
| Gateway DoH blocking and 853 egress rules | Network security | S |
| Server egress allowlisting | Network security / platform teams | L |
| DoH detection rules | SOC / detection engineering | S |

## 7. Verification and testing

- **Browsers:** `chrome://policy` / `edge://policy` show `DnsOverHttpsMode` and `DnsOverHttpsTemplates`; Firefox `about:policies` shows `DNSOverHTTPS` locked to the internal URL.
- **Windows:** `Get-DnsClientDohServerAddress` lists only the internal resolver; a query for a domain on the RPZ block list is blocked when resolved from a managed client.
- **Canary and relay:** `Resolve-DnsName use-application-dns.net` and `mask.icloud.com` return NXDOMAIN from internal resolvers.
- **Egress:** an authorized test from a client to a public resolver on TCP 853 is blocked and logged; an HTTPS DoH request to a well-known public provider is blocked or categorized by the gateway.
- **Logging:** test lookups from managed devices appear in the internal resolver logs with the client IP.

## 8. Detection and monitoring

**Log sources:** EDR network connection events (Defender `DeviceNetworkEvents`, Sysmon Event ID 3), web gateway and NGFW application logs (DoH application or category), firewall logs for 853, internal resolver query logs, Zeek `ssl.log` server names.

**Key signals:**
- Non-browser processes (scripting engines, unsigned binaries, Office) making HTTPS connections to known public DoH resolver IPs or hostnames.
- Any TCP/UDP 853 attempts from clients.
- Hosts with sustained outbound HTTPS but near-zero queries to internal resolvers.
- Browser policy state on managed devices drifting from the baseline.

```kusto
// Placeholder list: maintain from your gateway's DoH category or a curated feed
let DohResolverIPs = dynamic(["1.1.1.1","1.0.0.1","8.8.8.8","8.8.4.4","9.9.9.9","149.112.112.112"]);
let Browsers = dynamic(["chrome.exe","msedge.exe","firefox.exe"]);
DeviceNetworkEvents
| where Timestamp > ago(1d)
| where RemoteIP in (DohResolverIPs) and RemotePort in (443, 853)
| where InitiatingProcessFileName !in~ (Browsers)
| summarize conns = count(), first = min(Timestamp)
    by DeviceName, InitiatingProcessFileName, InitiatingProcessFolderPath, RemoteIP, RemotePort
| order by conns desc
```

**Expected false positives:** network diagnostics tools, VPN clients that test connectivity against public resolvers, developer runtimes with built-in DoH, and security products using public resolvers for reputation. Allowlist by signed process and path, not by IP.

## 9. Incident response playbook

1. **Triage:** identify the device, process and resolver used; check the process signature, parent and persistence; determine whether the lookups targeted known-bad domains.
2. **Contain:** isolate the host through EDR if the process is unknown or malicious; block the resolver endpoint at the gateway for that segment.
3. **Scope:** search EDR telemetry for the same process hash or resolver endpoint on other hosts; review proxy logs for destinations contacted after DoH lookups.
4. **Eradicate:** remove the malware or unapproved software; reapply browser and OS DNS policies that were changed.
5. **Recover:** confirm the host resolves only through internal resolvers and protective DNS blocks apply.
6. **Lessons learned:** add the endpoint to the DoH block list, tighten egress for the affected segment, and extend policy coverage to the platform that was missed.

## 10. Implementation checklist

- [ ] Internal resolver serves DoH and DoT with protective DNS and query logging
- [ ] Chrome/Edge `DnsOverHttpsMode` and `DnsOverHttpsTemplates` deployed
- [ ] Firefox `DNSOverHTTPS` policy locked to the internal resolver
- [ ] Windows DoH server address and Group Policy configured
- [ ] Apple DNS settings payload and Android private DNS managed via MDM/EMM
- [ ] NXDOMAIN for `use-application-dns.net`, `mask.icloud.com`, `mask-h2.icloud.com`
- [ ] Outbound TCP/UDP 853 allowed only from designated resolvers
- [ ] DoH application/category blocked at the gateway
- [ ] Server egress restricted to internal resolvers and allowlisted destinations
- [ ] Detection for non-browser processes contacting DoH resolvers
- [ ] Analytic for hosts with traffic but no internal DNS activity

## 11. References

- NSA Cybersecurity Information Sheet: Adopting Encrypted DNS in Enterprise Environments
- CISA / NSA guidance: Selecting a Protective DNS Service
- IETF RFC 8484 (DNS Queries over HTTPS), RFC 7858 (DNS over TLS), RFC 9250 (DNS over Dedicated QUIC Connections), RFC 9462 (Discovery of Designated Resolvers)
- Chrome Enterprise policy list (DnsOverHttpsMode, DnsOverHttpsTemplates); Mozilla Firefox enterprise policies (DNSOverHTTPS); Mozilla documentation on the canary domain
- Microsoft documentation: DNS over HTTPS in Windows; DnsClient PowerShell module (Add-DnsClientDohServerAddress)
- Apple Platform Deployment: DNS Settings payload; Prepare your network for iCloud Private Relay
- ISC BIND 9 Administrator Reference Manual: DNS over TLS and DNS over HTTPS; Response Policy Zones
- NIST SP 800-81-2, Secure Domain Name System (DNS) Deployment Guide
