# Exposed VNC and remote support tools

> **Category:** Network · **Part:** Part II — Common · **Severity:** High · **Related:** [Exposed RDP](../10-network/17-exposed-rdp.md), [Exposed IPMI and BMC interfaces](../10-network/32-exposed-ipmi-and-bmc-interfaces.md), [Remote access trojan (RAT)](../11-malware-endpoint/14-remote-access-trojan-rat.md), [Callback phishing](../12-social-engineering/13-callback-phishing.md), [Third-party remote access abuse](../22-ot-ics-scada/07-third-party-remote-access-abuse.md), [Managed service provider (MSP) compromise](../23-supply-chain-cicd/10-managed-service-provider-msp-compromise.md)
> **Standards:** CWE-306, CWE-521 / MITRE ATT&CK T1021.005, T1219, T1133 / CIS Controls v8 2.5, 4.8

## 1. Summary

VNC servers and commercial remote support / remote monitoring and management (RMM) tools give full interactive control of a machine, and both are routinely exposed: VNC listeners left open to the internet, often with weak or no authentication, and unapproved remote support agents installed by users, vendors or attackers that tunnel out through the vendor's cloud and bypass the perimeter entirely. RDP exposure is covered separately in [Exposed RDP](../10-network/17-exposed-rdp.md); this document covers the distinct problems of VNC and third-party remote access software. The control that matters most is a single approved remote access tool, governed with SSO and MFA, with every other tool blocked by application control and network policy.

## 2. How the attack works

There are two distinct exposure patterns.

**Exposed VNC (RFB protocol).**
- VNC servers listen on TCP 5900 and up (5800 for legacy Java web viewers). They are installed on Linux desktops, macOS (Screen Sharing), embedded HMIs, kiosks, digital signage and lab equipment, and frequently forwarded through routers.
- Classic VNC password authentication uses only the first eight characters of the password and has no username, no lockout and no MFA; some servers are configured with no authentication at all. Internet-wide scan data has repeatedly shown large numbers of VNC servers, including on industrial HMIs, accepting connections without a password.
- Traffic in older configurations is unencrypted, exposing keystrokes and screen content to anyone on path.

**Remote support and RMM tools.**
- Products such as TeamViewer, AnyDesk, ConnectWise ScreenConnect, Splashtop and many RMM agents connect outbound to vendor relay infrastructure, so they work through firewalls and NAT without any inbound rule. Any one of them installed anywhere is effectively an external remote access path.
- Attackers use them in several ways: callback-phishing and tech-support scams that persuade users to install a tool; post-compromise installation of a legitimate RMM agent for persistence that blends in with IT activity; theft of credentials for a vendor or MSP console that already manages many endpoints; and exploitation of self-hosted remote support servers (for example the 2024 ScreenConnect authentication bypass, CVE-2024-1709).
- CISA, NSA and partners have warned that legitimate RMM software is a favoured initial-access and persistence tool for ransomware operators precisely because it is signed, trusted and often allowlisted.

Root causes: no inventory of remote access tools, users with local admin rights, no application control, permissive egress, vendor consoles protected by passwords only, and VNC enabled by default on appliances and images.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A1["Internet scan finds VNC on 5900"] --> B1["Weak or no VNC password"]
    B1 --> C["Interactive control of host"]
    A2["User lured to install support tool"] --> C
    A3["Stolen vendor or RMM console login"] --> C
    A4["Attacker installs RMM agent for persistence"] --> C
    C --> D["Data theft, lateral movement, ransomware"]
    N1["No inbound VNC, localhost bind plus SSH or ZTNA"] -.blocks.-> A1
    N2["Strong auth with TLS: system accounts, not VNC passwords"] -.blocks.-> B1
    N3["Application control allows only approved tool"] -.blocks.-> A2
    N4["DNS and proxy block unapproved vendor relays"] -.blocks.-> A4
    N5["SSO plus MFA on support console"] -.blocks.-> A3
    A4 --> D1["Detect: unapproved RMM process or relay domain"]
    A1 --> D2["Detect: inbound 5900 in flow logs"]
```

## 4. Threat model

- **Preconditions:** a VNC listener reachable from untrusted networks with weak or no authentication; or users or attackers able to install and run unapproved remote access software with unrestricted outbound access; or a support/RMM console protected only by a password.
- **Assets at risk / impact:** full interactive control of the host; credentials typed or stored on it; for RMM consoles, simultaneous control of every managed endpoint; ransomware deployment at scale; for HMIs, physical process manipulation.
- **Affected environments:** Linux and macOS desktops, embedded and OT devices with VNC, Windows estates where users can install software, MSP-managed environments, self-hosted remote support servers.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Governance | One approved remote support tool, documented use cases and owners | Prevent | P1 |
| Endpoint | Application control (WDAC/AppLocker, macOS management) blocking unapproved remote tools | Prevent | P1 |
| Network | No inbound 5800/5900-range from the internet; VNC bound to localhost and tunnelled | Prevent | P1 |
| Network | DNS/proxy block of unapproved remote support vendor domains | Prevent | P2 |
| Identity | SSO with MFA on the remote support / RMM console, named accounts only | Prevent | P1 |
| Product | Session approval prompts, session recording, unattended access only for managed servers | Prevent/Detect | P2 |
| Host | VNC with TLS and system-account auth; Screen Sharing VNC-password mode off | Prevent | P2 |
| Patch | Self-hosted support servers patched within critical SLA | Prevent | P1 |
| Endpoint | Remove local admin rights | Prevent | P2 |
| Monitoring | Alerts on unapproved RMM processes, relay connections and inbound VNC | Detect | P1 |
| Response | Playbook for removing rogue agents and revoking console sessions | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Run an authorized external scan of public ranges for TCP 5800 and 5900–5910; review internet scan databases for your ranges.
- Use EDR/software inventory to list every installed remote access product and VNC server package, by host and by business owner.
- Query DNS and proxy logs for connections to remote support vendor domains to find tools that inventory missed (portable executables are common).
- Review the approved tool's console: who has accounts, MFA status, unattended-access deployments, API keys and integrations.

### Phase 2 — Implement

1. **Choose and govern one tool.** Select a single remote support product; enforce SSO with MFA on its console, disable local accounts, enable session recording and require end-user approval for attended sessions.
2. **Block the rest at the endpoint.** Use WDAC or AppLocker publisher rules to deny unapproved remote access software (including portable versions), and remove local admin rights so users cannot install agents.
3. **Block the rest on the network.** Add unapproved vendor relay domains to DNS filtering and the web proxy; keep an exception list for the approved vendor only.
4. **Close inbound VNC.** Remove port forwards and security-group rules; on hosts, restrict the firewall.

```powershell
# Windows hosts running a VNC server: allow only the jump subnet
New-NetFirewallRule -DisplayName "VNC from jump subnet" -Direction Inbound `
  -Protocol TCP -LocalPort 5900-5910 -RemoteAddress 10.10.40.0/24 -Action Allow
New-NetFirewallRule -DisplayName "Block VNC other sources" -Direction Inbound `
  -Protocol TCP -LocalPort 5900-5910 -Action Block
```

5. **Harden VNC where it must exist.** Bind to localhost and reach it through SSH port forwarding or ZTNA; use TLS-protected, account-based security types rather than the classic VNC password. TigerVNC example (mandatory server config):

```ini
# /etc/tigervnc/vncserver-config-mandatory
localhost
SecurityTypes=X509Plain,TLSPlain
PlainUsers=svc-vnc-operator
```

   On macOS, disable "VNC viewers may control screen with password" under Screen Sharing settings and restrict access to named users; on embedded and OT devices, change any default VNC password and place them behind the OT remote access gateway.
6. **Patch self-hosted servers.** Track remote support server software in the critical patch SLA and keep it off the internet where the product allows a relay or gateway model.
7. **Vendor access.** Vendors use the approved tool or ZTNA with named accounts, time-boxed access and session recording, not their own tool installed on your hosts.

### Phase 3 — Roll out

- **Pilot:** start application control in audit mode for two weeks; review hits to find legitimate business use of other tools and migrate those teams.
- **Broad:** enforce DNS blocks, then application control in enforce mode by department; close inbound VNC rules site by site.
- **Enforce:** new remote access tools only through architecture review; weekly report of blocked executions and relay lookups.
- **Compatibility risks:** vendors that insist on their own tool, lab or OT devices that only support classic VNC, help desk workflows that rely on unattended access. **Rollback:** switch the application control policy to audit mode; time-boxed, source-restricted exceptions recorded in the change system.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Remote access tool inventory and standard | IT operations / security architecture | M |
| Application control policies | Endpoint engineering | L |
| DNS and proxy blocks | Network security | S |
| VNC hardening and inbound clean-up | Linux / OT / network teams | M |
| Console SSO, MFA and session recording | IT service desk / identity team | S |
| Detection rules | SOC / detection engineering | S |

## 7. Verification and testing

- **External:** an authorized scan shows no host answering on 5800 or 5900–5910 from the internet.
- **Host:** on hardened Linux hosts, `ss -ltnp | grep -E ':59[0-9]{2}'` shows the listener bound to `127.0.0.1` only.
- **Application control:** on a test endpoint in enforce mode, launching a portable unapproved remote support executable is blocked and logged (Event ID 8004 for AppLocker EXE/DLL blocks, or the WDAC block events 3077/8029 depending on policy type).
- **Network:** DNS resolution of a blocked vendor relay domain returns the sinkhole answer from a test client.
- **Console:** a login with only a password is refused; a test attended session prompts the end user and appears in the recording archive.

## 8. Detection and monitoring

**Log sources:** EDR process and network events, Sysmon (Event IDs 1, 3, 22), AppLocker/WDAC logs, DNS resolver and proxy logs, perimeter flow logs, remote support console audit logs.

**Key signals:**
- Execution or installation of a remote access product that is not the approved tool, especially shortly after a phone call, email or browser download.
- New service installation for an RMM agent on a server.
- DNS lookups for remote support relay domains from hosts without the approved tool.
- Inbound connections to 5900-range ports from the internet; repeated VNC authentication failures in server logs.
- Approved-tool console: new unattended-access deployment, new admin, or session to many hosts in a short period.

```yaml
title: Unapproved Remote Support Tool Execution
status: experimental
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith:
      - '\AnyDesk.exe'
      - '\TeamViewer.exe'
      - '\ScreenConnect.ClientService.exe'
      - '\Splashtop Streamer\SRServer.exe'
      - '\winvnc.exe'
      - '\tvnserver.exe'
  filter_approved:
    Image|startswith: 'C:\Program Files\ApprovedSupportTool\'  # placeholder path
  condition: selection and not filter_approved
level: high
tags:
  - attack.command-and-control
  - attack.t1219
```

**Expected false positives:** vendors and contractors performing legitimate support with their own tool, users joining a customer's support session, IT staff testing tools. Remove the approved tool's binary from the list.

## 9. Incident response playbook

1. **Triage:** identify the tool, how it was installed (user download, script, service), the remote party ID or console account, and session times from the vendor's logs if available.
2. **Contain:** isolate the host with EDR; block the tool's relay domains and the specific remote ID where the vendor supports it; for a compromised console, disable the account, revoke sessions and API keys, and pause unattended access.
3. **Scope:** search all endpoints for the same tool, installer hash and remote IDs; for console compromise, list every host accessed and every script pushed.
4. **Eradicate:** uninstall rogue agents, remove persistence, reset credentials used on affected hosts, patch the support server if a vulnerability was exploited.
5. **Recover:** rebuild hosts where the attacker had administrative control; restore access through the approved tool only.
6. **Lessons learned:** close the gap that allowed installation (local admin, missing application control rule, vendor exception) and brief the help desk and users if a social engineering lure was involved.

## 10. Implementation checklist

- [ ] Single approved remote support tool documented with owners
- [ ] Support/RMM console uses SSO with MFA and named accounts
- [ ] Session approval and recording enabled
- [ ] Application control blocks unapproved remote access software
- [ ] Local admin rights removed from standard users
- [ ] DNS and proxy block unapproved vendor relay domains
- [ ] No inbound VNC from the internet; external scan verified
- [ ] VNC bound to localhost and tunnelled, with TLS and account-based auth
- [ ] macOS Screen Sharing VNC-password mode disabled
- [ ] Self-hosted support servers patched within critical SLA
- [ ] Detection for unapproved RMM processes and relay lookups
- [ ] Incident playbook covers rogue agents and console compromise

## 11. References

- CISA, NSA, FBI, MS-ISAC and INCD — Guide to Securing Remote Access Software
- CISA, NSA and MS-ISAC advisory AA23-025A — Protecting Against Malicious Use of Remote Monitoring and Management Software
- ConnectWise security bulletin for ScreenConnect CVE-2024-1709 and CVE-2024-1708
- Microsoft documentation: Windows Defender Application Control and AppLocker
- TigerVNC documentation: Xvnc security types and server configuration
- NIST SP 800-46 Rev. 2 — Guide to Enterprise Telework, Remote Access, and BYOD Security
- MITRE ATT&CK T1021.005 Remote Services: VNC and T1219 Remote Access Tools
