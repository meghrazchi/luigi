# Network pivoting and port forwarding through compromised hosts

> **Category:** Network · **Part:** Part II — Common · **Severity:** High · **Related:** [Flat networks and segmentation bypass](../10-network/35-flat-networks-and-segmentation-bypass.md), [SSH weak configuration](../10-network/21-ssh-weak-configuration.md), [ICMP and HTTP covert channels](../10-network/29-icmp-and-http-covert-channels.md), [Network visibility and east-west monitoring gaps](../10-network/46-network-visibility-and-east-west-monitoring-gaps.md), [IT-to-OT lateral movement](../22-ot-ics-scada/04-it-to-ot-lateral-movement.md), [Botnet / C2](../11-malware-endpoint/07-botnet-c2.md)
> **Standards:** MITRE ATT&CK T1090.001 (Internal Proxy), T1572 (Protocol Tunneling), T1021 (Remote Services), T1570 (Lateral Tool Transfer) / NIST SP 800-207

## 1. Summary

Pivoting is the use of an already-compromised host as a relay so an attacker can reach systems that are not directly reachable from where they started, for example from an internet-facing web server into a database subnet, or from a dual-homed jump host into a management network. It turns one foothold into network-wide reach and makes the attacker's traffic look like it originates from a trusted internal machine. The control that matters most is restricting what each host is allowed to talk to (egress and east-west allowlisting), so a compromised host has nowhere useful to forward traffic, backed by disabling forwarding features nobody needs and alerting on hosts that suddenly start relaying connections.

## 2. How the attack works

Network controls usually decide trust by source address and zone. Once an attacker controls a host inside a trusted zone, that host's address becomes the attacker's address, and every system that trusts the host is now within reach. Pivoting is how attackers exploit that trust; it is a technique used after initial access, not a vulnerability in itself.

In depth (conceptual):
- **Relay through a foothold.** The compromised host accepts connections from the attacker (or makes outbound connections to the attacker's infrastructure) and forwards traffic onward to internal targets. To internal systems, the connection appears to come from the compromised host.
- **Built-in forwarding features.** Many legitimate features can relay traffic: SSH local, remote and dynamic forwarding, Windows port proxy rules, IP routing enabled on a multi-homed server, VPN clients, remote-support tools, and reverse proxies. Abusing a built-in feature avoids dropping new tools on the host ("living off the land").
- **Reverse (outbound-initiated) relays.** Because inbound connections are usually blocked, attackers often make the compromised host connect outward to a server they control and carry relayed traffic back over that connection, frequently disguised as HTTPS, DNS or another allowed protocol (see covert channels).
- **Multi-hop chains.** Attackers chain pivots across several hosts and zones, for example DMZ web server, then an internal jump server, then a domain controller or OT gateway. Dual-homed hosts (two network interfaces in different zones) are especially valuable because they bridge segments by design.
- **Why it matters.** Pivoting defeats perimeter-only designs, makes segmentation only as strong as its weakest dual-homed or over-permitted host, and hides the true origin of activity during investigation. It appears in most ransomware and espionage intrusions between initial access and impact.

Root causes are broad east-west and egress permissions, dual-homed servers, forwarding features enabled by default (SSH `AllowTcpForwarding yes`), and little visibility into host-to-host traffic.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker gains foothold on exposed host"] --> B["Foothold opens relay: built-in forwarding or outbound tunnel"]
    B --> C["Relayed traffic reaches internal segment"]
    C --> D["Access to databases, admin interfaces, DCs"]
    D --> E["Further hops through additional hosts"]
    EG["Egress allowlist and proxy-only outbound"] -.blocks.-> B
    FW["Disable SSH forwarding, portproxy, IP routing on servers"] -.blocks.-> B
    SEG["Per-host east-west allowlists and microsegmentation"] -.blocks.-> C
    DH["Eliminate dual-homed hosts"] -.blocks.-> E
    MFA["MFA and tiering on admin interfaces"] -.blocks.-> D
    B --> DET1["Detect: new listener or portproxy registry change"]
    C --> DET2["Detect: host fan-out to new internal peers"]
```

## 4. Threat model

- **Preconditions:** the attacker controls at least one host (web server, workstation, VPN-connected laptop, container); that host can reach other segments or the internet more broadly than its role requires; forwarding features are available on the host.
- **Assets at risk / impact:** systems that rely on network location as a trust signal (databases, management interfaces, BMCs, domain controllers, OT networks); loss of attribution because activity appears to come from trusted internal hosts; persistence via long-lived relays.
- **Affected environments:** DMZ and internet-facing servers, jump hosts and bastions, dual-homed servers (backup, monitoring, OT gateways), developer workstations with SSH access to many systems, Kubernetes nodes and pods, cloud VMs with permissive security groups and peered VPCs.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Network | Default-deny egress; outbound only via authenticated proxy | Prevent | P1 |
| Network | East-west allowlists per role (host firewall or microsegmentation) | Prevent | P1 |
| Architecture | Remove dual-homed hosts; route cross-zone traffic through firewalls | Prevent | P1 |
| Host | SSH `AllowTcpForwarding no`, `PermitTunnel no`, `GatewayPorts no` where not required | Prevent | P1 |
| Host | Disable IP forwarding on servers; restrict Windows port proxy use | Prevent | P2 |
| Identity | MFA and admin tiering so a relayed connection still needs strong auth | Prevent | P2 |
| Monitoring | Alert on port proxy changes, new listeners, IP forwarding enabled | Detect | P1 |
| Monitoring | Flow analytics for new host-to-host fan-out and long-lived outbound sessions | Detect | P2 |
| Response | Isolate pivot host and trace each hop | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Identify dual-homed hosts: CMDB plus agent inventory of hosts with interfaces in more than one zone or VPC.
- Collect SSH daemon settings across the fleet (`sshd -T | grep -Ei 'allowtcpforwarding|permittunnel|gatewayports|allowagentforwarding'`).
- Check Linux `net.ipv4.ip_forward` and `net.ipv6.conf.all.forwarding` on servers that are not routers, container hosts or VPN gateways.
- On Windows, inventory existing port proxy rules (`netsh interface portproxy show all`) and the `RemoteAccess` service state.
- Measure actual egress: which server subnets can reach the internet directly rather than via proxy; review firewall rules with `any` destinations from DMZ or server zones.
- Baseline east-west flows with NetFlow/Zeek to learn which host pairs legitimately talk.

### Phase 2 — Implement

1. **Default-deny egress for servers.** Servers reach only named update, API and logging destinations; user traffic leaves through an authenticated proxy. Block direct outbound DNS except from resolvers.
2. **Disable SSH forwarding where it is not part of the host's role.** Allow it only on designated bastions, scoped to specific destinations.

```text
# /etc/ssh/sshd_config.d/20-no-forwarding.conf
AllowTcpForwarding no
AllowStreamLocalForwarding no
GatewayPorts no
PermitTunnel no
AllowAgentForwarding no
X11Forwarding no

# Bastion exception: forwarding only to named targets
Match Group bastion-users
    AllowTcpForwarding local
    PermitOpen db01.internal:5432 app01.internal:22
```

3. **Turn off IP forwarding on servers that are not routers.**

```bash
cat >/etc/sysctl.d/90-no-forwarding.conf <<'EOF'
net.ipv4.ip_forward = 0
net.ipv6.conf.all.forwarding = 0
EOF
sysctl --system
```

4. **Restrict Windows relay features.** Keep the Routing and Remote Access service disabled on non-gateway servers and monitor the port proxy configuration key. The `iphlpsvc` (IP Helper) service hosts port proxy rules; disable it only after confirming no IPv6 transition or application dependency.

```powershell
Set-Service -Name RemoteAccess -StartupType Disabled
Stop-Service -Name RemoteAccess -Force -ErrorAction SilentlyContinue
# Report any existing port proxy rules for review
Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services\PortProxy' -Recurse -ErrorAction SilentlyContinue |
  ForEach-Object { Get-ItemProperty $_.PSPath }
```

5. **East-west allowlisting.** Enforce per-role rules with host firewalls (Windows Defender Firewall via GPO, nftables) or a microsegmentation platform, so a web server can reach only its app tier and an app server only its database. See [Flat networks and segmentation bypass](../10-network/35-flat-networks-and-segmentation-bypass.md) for the zone model.
6. **Eliminate dual-homed hosts.** Replace them with firewall-routed paths, or where unavoidable (OT historians, backup servers) apply strict host firewalls and treat them as Tier 0/1 assets.
7. **Cloud and Kubernetes.** Use security groups referencing other security groups rather than CIDRs, avoid broad VPC peering, and apply Kubernetes `NetworkPolicy` default-deny so a compromised pod cannot reach the rest of the cluster.

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-all
  namespace: payments
spec:
  podSelector: {}
  policyTypes: ["Ingress", "Egress"]
```

8. **Strong authentication on internal admin interfaces,** so relayed access to SSH, RDP, BMCs or databases still requires MFA or certificate-based credentials.

### Phase 3 — Roll out

- **Pilot:** apply SSH and sysctl baselines to a DMZ server group; run egress rules in log-only mode for two weeks to catch undocumented dependencies.
- **Broad:** extend to all server tiers via configuration management (Ansible, GPO, Intune); enable east-west rules per application as flows are mapped.
- **Enforce:** compliance checks fail on `AllowTcpForwarding yes` outside bastions and on `ip_forward=1` outside approved roles; egress default-deny in blocking mode.
- **Compatibility risks:** developer workflows relying on SSH forwarding, container hosts and VPN gateways that need IP forwarding, applications with undocumented outbound calls. **Rollback:** configuration-managed drop-in files can be removed per host group; egress rules have a documented temporary-exception process with expiry.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Dual-homed host inventory and remediation | Network architecture | M |
| SSH and sysctl baselines | Linux platform team | S |
| Windows relay-feature hardening and monitoring | Windows platform team | S |
| Egress default-deny and proxy | Network security | L |
| East-west allowlists / microsegmentation | Network security with app owners | L |
| Pivot detections | SOC / detection engineering | M |

## 7. Verification and testing

- `sshd -T` on each non-bastion host reports `allowtcpforwarding no`, `permittunnel no`, `gatewayports no`; a CI or compliance scan (OpenSCAP, Ansible check mode) enforces it.
- `sysctl net.ipv4.ip_forward` returns `0` on server roles that are not routers.
- `netsh interface portproxy show all` returns no entries outside approved hosts.
- Authorized, in-scope reachability tests from a test host in each zone confirm it cannot reach non-allowlisted destinations or the internet directly.
- Purple-team exercise (authorized, in scope): the red team attempts a relay from a designated DMZ test host; confirm egress rules block it and the SOC receives the expected alerts.

## 8. Detection and monitoring

**Log sources:** Sysmon (Event ID 1 process creation, 3 network connection, 13 registry value set), Windows Security 4688 and Windows Filtering Platform 5156, Linux auditd, EDR telemetry, Zeek `conn.log`, firewall and proxy logs, VPC flow logs.

**Key signals:**
- Changes under `HKLM\SYSTEM\CurrentControlSet\Services\PortProxy\` (port proxy rule created).
- A server starting to listen on a new port, or accepting inbound connections and immediately opening outbound ones to different internal hosts.
- `ip_forward` changed to 1 on a non-router (auditd watch on `/proc/sys/net/ipv4/ip_forward` or sysctl changes).
- Long-lived outbound sessions from servers to rare external destinations; internal host fan-out to peers it has never contacted.

```yaml
title: Windows port proxy rule created
id: 6f3c1c7e-1a52-4f0e-9a51-0c6f0d9b2a30
status: experimental
logsource:
  product: windows
  category: registry_set
detection:
  selection:
    TargetObject|contains: '\Services\PortProxy\v4tov4\'
  condition: selection
falsepositives:
  - Approved IPv6 transition or legacy application relays on documented hosts
level: high
```

**Expected false positives:** approved bastions and jump hosts, container hosts and Kubernetes nodes (forwarding by design), VPN gateways, administrators using SSH forwarding on bastions, load balancers and reverse proxies.

## 9. Incident response playbook

1. **Triage:** confirm the relay (which process listens or forwards, which internal destinations it reached); determine whether the host is the first hop or one in a chain.
2. **Contain:** network-isolate the pivot host via EDR or switch port/security group, while preserving memory and disk evidence; block the external endpoint at the egress firewall and proxy.
3. **Scope:** use flow logs to trace every internal destination contacted through the relay and every upstream host that connected to it; repeat for each hop.
4. **Eradicate:** remove port proxy rules, forwarding configuration and attacker tooling; patch the initial-access vector; reset credentials used on or through the pivot host.
5. **Recover:** rebuild compromised hosts from known-good images; reapply forwarding and egress baselines before reconnecting.
6. **Lessons learned:** close the east-west or egress paths the attacker used, remove the dual-homed design if involved, and add detections for the specific relay method observed.

## 10. Implementation checklist

- [ ] Dual-homed hosts inventoried and removed or hardened
- [ ] SSH forwarding disabled outside designated bastions; bastions use `PermitOpen`
- [ ] IP forwarding disabled on non-router servers
- [ ] RemoteAccess service disabled on non-gateway Windows servers
- [ ] Port proxy registry changes alerting in SIEM
- [ ] Server egress default-deny; user egress via authenticated proxy
- [ ] East-west allowlists enforced per application tier
- [ ] Kubernetes namespaces have default-deny NetworkPolicy
- [ ] Internal admin interfaces require MFA or certificate auth
- [ ] Flow-based alerts for new host fan-out and long-lived outbound sessions
- [ ] Purple-team relay test completed and detections validated
- [ ] IR playbook covers multi-hop tracing with flow logs

## 11. References

- MITRE ATT&CK T1090 Proxy (T1090.001 Internal Proxy), T1572 Protocol Tunneling, T1021 Remote Services
- MITRE ATT&CK Mitigation M1030 Network Segmentation and M1037 Filter Network Traffic
- NIST SP 800-207 Zero Trust Architecture
- NIST SP 800-41 Rev. 1 Guidelines on Firewalls and Firewall Policy
- OpenSSH `sshd_config` manual (AllowTcpForwarding, PermitOpen, PermitTunnel, GatewayPorts)
- CIS Benchmarks for Linux distributions (network parameters, SSH server configuration)
- Microsoft documentation: Netsh interface portproxy commands; Windows Defender Firewall with Advanced Security
- Kubernetes documentation: Network Policies
