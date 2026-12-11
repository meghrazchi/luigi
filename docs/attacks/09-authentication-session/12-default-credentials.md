# Default credentials

> **Category:** Authentication & session · **Part:** Part II — Common · **Severity:** Critical · **Related:** [Password brute force](../09-authentication-session/02-password-brute-force.md), [Hardcoded secrets](../15-cryptography-data/02-hardcoded-secrets.md), [Botnet / C2](../11-malware-endpoint/07-botnet-c2.md), [Kubernetes misconfiguration](../14-cloud-container/06-kubernetes-misconfiguration.md), [Port scanning / recon](../10-network/06-port-scanning-recon.md)
> **Standards:** CWE-1392 / CWE-798 / MITRE ATT&CK T1078.001 / CAPEC-70 / OWASP Top 10 2021 A07 Identification and Authentication Failures

## 1. Summary

Devices and applications often ship with well-known default logins that are never changed. Internet-wide scanners and botnets find them within minutes of exposure, granting immediate administrative access — a major driver of IoT compromise and of breaches through admin panels and databases. The most important control is to provision with no shared defaults: unique per-device credentials or a forced change on first setup, verified by continuous credentialed scanning.

## 2. How the attack works

Devices and applications ship with well-known default logins that are never changed. Routers, cameras, databases, and admin panels with factory credentials are trivially found by scanners and botnets, which try published vendor username/password pairs against exposed management interfaces (web consoles, SSH/Telnet, database listeners, management APIs). Successful logins grant instant administrative access, which is then used to recruit devices into botnets, deploy cryptominers or ransomware, or pivot into internal networks.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A1["Internet-wide scan finds management interface"] --> A2["Identify vendor and product"]
    A2 --> A3["Try published default username and password"]
    A3 --> A4["Administrative access"]
    A4 --> A5["Botnet enrollment, data theft or pivot"]
    C1["Management interfaces on dedicated VLAN or VPN only"] -.blocks.-> A1
    C2["Unique per-device credentials or forced change on first boot"] -.blocks.-> A3
    C3["Vendor accounts removed or renamed and services hardened"] -.blocks.-> A3
    C4["MFA or AAA via TACACS+ or RADIUS for admin access"] -.blocks.-> A4
    D1["Detect: credentialed default-credential scans"] -.monitors.-> A3
    D2["Detect: logins with vendor account names in syslog or AAA"] -.monitors.-> A4
```

## 4. Threat model

- **Preconditions:** A device or application still configured with vendor defaults; its management interface reachable by the attacker.
- **Assets at risk / impact:** Full control of the device or application; network position for lateral movement; data in databases and dashboards; participation in DDoS botnets.
- **Affected environments:** Network gear, IoT/OT devices, cameras, printers, databases (MySQL, PostgreSQL, MongoDB), CI/CD and monitoring tools (Jenkins, Grafana), app servers (Tomcat manager), cloud marketplace images.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Provisioning | Unique per-device credentials or forced change on first boot | Prevent | P1 |
| Provisioning | Secrets generated at deploy time into a vault | Prevent | P1 |
| Configuration | Remove/rename vendor accounts; harden services per CIS Benchmarks | Prevent | P1 |
| Network | Management interfaces on management VLAN/VPN, never Internet-facing | Prevent | P1 |
| Identity | Central AAA (TACACS+/RADIUS) with MFA for network admin | Prevent | P2 |
| Assurance | Scheduled credentialed scans with default-credential checks | Detect | P1 |
| Monitoring | Alerts on vendor account logins | Detect | P2 |
| Procurement | Require ETSI EN 303 645 / UK PSTI compliance for IoT purchases | Prevent | P3 |
| Process | Isolate and rebuild compromised devices | Respond | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Build or update the asset inventory (network discovery, CMDB, cloud asset inventory).
- Run authorized, in-scope credentialed scans with default-credential plugins (Tenable, Qualys, OpenVAS/Greenbone).
- Identify management interfaces reachable from the Internet or user VLANs.
- Review golden images and IaC templates for hardcoded or default admin passwords.

### Phase 2 — Implement

1. **No shared defaults.** Build images and provisioning so there are no shared defaults: unique per-device credentials or forced change on first boot (ETSI EN 303 645 provision 5.1, UK PSTI), cloud-init/Ansible generating secrets into a vault.

```yaml
# Ansible: generate a unique admin password per host and store it in the vault
- name: Generate unique Grafana admin password
  ansible.builtin.set_fact:
    grafana_admin_pw: "{{ lookup('ansible.builtin.password', '/dev/null length=32 chars=ascii_letters,digits') }}"
- name: Store in HashiCorp Vault
  community.hashi_vault.vault_write:
    path: "secret/data/grafana/{{ inventory_hostname }}"
    data: { data: { admin_password: "{{ grafana_admin_pw }}" } }
  no_log: true
```

2. **Harden services.** Remove or rename vendor accounts: run `mysql_secure_installation`, use `scram-sha-256` in PostgreSQL `pg_hba.conf`, remove Tomcat manager sample users, set Grafana/Jenkins admin passwords at deploy time.

```text
# pg_hba.conf (excerpt) - no trust or md5 entries
hostssl  all  all  10.10.0.0/16  scram-sha-256
```

3. **Network devices.** Replace factory/default logins and use SSH only.

```text
! Cisco IOS: replace factory/default logins
enable algorithm-type scrypt secret <unique-secret>
username netadmin privilege 15 algorithm-type scrypt secret <unique-secret>
no username cisco
line vty 0 4
 login local
 transport input ssh
```

4. **Isolate management.** Keep management interfaces on a dedicated management VLAN/VPN, never Internet-facing; apply ACLs restricting management access to jump hosts.
5. **Scan continuously.** Schedule authenticated vulnerability scans with default-credential checks against the full asset inventory; follow CIS Benchmarks for each platform.
6. **CI guardrails.** Scan IaC and images for default passwords (secret scanning, policy-as-code rules rejecting known defaults).

### Phase 3 — Roll out

- **Pilot:** Apply unique-credential provisioning to one device class and one application stack.
- **Broad:** Rotate credentials fleet-wide via config management; move management interfaces behind VPN.
- **Enforce:** Scan failures for default credentials become P1 tickets with SLA; procurement requires no-default-password devices.
- **Compatibility risks:** Monitoring/backup integrations using the old default account; devices that cannot change accounts (compensate with isolation); lost access if the new secret is not stored (vault first, then change).
- **Rollback:** Retrieve previous secret from vault history; console access for network devices.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Asset inventory and scans | Vulnerability management | M |
| Image/IaC hardening | Platform engineering | M |
| Network device credential rotation | Network team | M |
| Management network isolation | Network / infrastructure | L |
| Detections | SOC | S |

## 7. Verification and testing

- Run an authorized credentialed scan with default-credential plugins; zero findings is the target.
- Config audit (e.g. `show running-config | include username`) confirms no vendor-default accounts remain.
- `grep -vE '^\s*#' pg_hba.conf | grep -E 'trust|md5'` returns nothing.
- External attack-surface scan (authorized) shows no management ports exposed to the Internet.
- CI test fails a build if an image contains a known default credential string.

## 8. Detection and monitoring

**Log sources:** device syslog, AAA (TACACS+/RADIUS) logs, application auth logs, IDS/IPS, vulnerability scanner results.

**Key signals:** successful logins using vendor account names (`admin`, `root`, `cisco`, `ubnt`) in device syslog/AAA logs; IDS signatures for default-credential login attempts against your management interfaces; new default-credential scan findings.

```spl
index=network (sourcetype=cisco:ios OR sourcetype=tacacs OR sourcetype=radius) action=success
| search user IN ("admin", "root", "cisco", "ubnt", "administrator", "default")
| stats count, values(src_ip) AS sources BY host, user
```

**Expected false positives:** devices where the admin account was renamed to its own name but has a unique password (document as exceptions); break-glass local accounts during outages.

## 9. Incident response playbook

1. **Triage:** Identify the device or app, the account used, the source, and the actions performed after login.
2. **Contain:** Remove external exposure (ACL/firewall), change the credential, isolate the device.
3. **Eradicate:** Rebuild or factory-reset and reprovision compromised devices with current firmware; remove added accounts, cron jobs, or implants.
4. **Recover:** Restore configuration from known-good backups; validate monitoring.
5. **Lessons learned:** Find why the device escaped provisioning or scanning; fix inventory gaps.

## 10. Implementation checklist

- [ ] Asset inventory covering network, IoT, apps and cloud images
- [ ] Provisioning generates unique credentials into a vault
- [ ] Forced credential change on first boot where generation not possible
- [ ] Vendor default accounts removed or renamed
- [ ] Databases hardened (`mysql_secure_installation`, `scram-sha-256`)
- [ ] Tomcat manager samples removed; Grafana/Jenkins admin set at deploy
- [ ] Management interfaces only on management VLAN/VPN
- [ ] Central AAA with MFA for network admin
- [ ] Scheduled credentialed default-credential scans
- [ ] CI/IaC check for default passwords
- [ ] Alerts on vendor-account logins
- [ ] Procurement requirement for no universal default passwords

## 11. References

- ETSI EN 303 645 Cyber Security for Consumer Internet of Things (provision 5.1)
- UK Product Security and Telecommunications Infrastructure (PSTI) regime
- CIS Benchmarks for Cisco IOS, PostgreSQL, MySQL, Apache Tomcat
- CISA Secure by Design guidance — eliminating default passwords
- NIST SP 800-53 IA-5 Authenticator Management
- MITRE ATT&CK T1078.001 Default Accounts
