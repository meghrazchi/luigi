# SSH weak configuration

> **Category:** Network · **Part:** Part II — Common · **Severity:** High · **Related:** [Password brute force](../09-authentication-session/02-password-brute-force.md), [Default credentials](../09-authentication-session/12-default-credentials.md), [Weak cipher / crypto](../15-cryptography-data/01-weak-cipher-crypto.md), [Exposed RDP](../10-network/17-exposed-rdp.md), [Key management failures](../15-cryptography-data/10-key-management-failures.md), [Security misconfiguration](../17-other/08-security-misconfiguration.md)
> **Standards:** CWE-287 / CWE-326 / MITRE ATT&CK T1021.004, T1110

## 1. Summary

SSH is the primary administrative channel for Linux, Unix and network devices, so a weakly configured SSH server is a direct path to privileged access. Password authentication, direct root login, legacy algorithms, unrestricted forwarding and unmanaged keys turn SSH from a secure channel into an easy target for brute force, credential reuse and lateral movement. The control that matters most is disabling password authentication in favor of keys or SSH certificates (ideally with MFA or hardware-backed keys), combined with restricting who can reach and log in to the service.

## 2. How the attack works

SSH itself is cryptographically strong when configured well. Weakness comes from defaults kept for compatibility, configuration drift, and unmanaged credentials.

In depth:
- **Password authentication exposed.** Internet- or network-reachable SSH with passwords enabled attracts constant automated guessing, password spraying and credential-stuffing. Default or reused passwords on appliances and IoT devices are a common entry point.
- **Root login allowed.** `PermitRootLogin yes` gives a guessed or stolen password immediate full control and removes per-user accountability.
- **Legacy algorithms.** Old key exchange (for example `diffie-hellman-group1-sha1`), CBC-mode ciphers, `hmac-md5`/`hmac-sha1` MACs and DSA or short RSA host keys weaken confidentiality and integrity and fail compliance. Prefix-truncation research (Terrapin, CVE-2023-48795) showed that some cipher/MAC combinations need patched implementations with strict key exchange.
- **Unmanaged authorized keys.** Keys that never expire, are shared between people, sit in `authorized_keys` of departed staff, or have no passphrase let a single stolen key grant long-term access across many hosts.
- **Forwarding and agent abuse.** Unrestricted TCP forwarding turns an SSH foothold into a pivot or tunnel; agent forwarding to an untrusted host lets that host use the forwarded agent while the session is open.
- **Host key trust failures.** Clients that accept unknown or changed host keys without verification are open to interception.

Why it matters: SSH compromise usually means privileged shell access on servers, hypervisors, network gear or CI runners, and SSH is a favorite lateral-movement channel because it blends into normal admin activity.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker reaches SSH port"] --> B["Password guessing or stolen key"]
    B --> C["Authenticated session"]
    C --> D["Root or sudo access"]
    D --> E["Forwarding and pivot to other hosts"]
    N["Network allowlist or bastion"] -.blocks.-> A
    K["Keys or certificates only, no passwords"] -.blocks.-> B
    M["MFA or FIDO2 hardware keys"] -.blocks.-> B
    R["PermitRootLogin no and AllowGroups"] -.blocks.-> D
    F["AllowTcpForwarding no"] -.blocks.-> E
    B --> D1["Failed auth spike alert"]
    C --> D2["Login from unusual source alert"]
```

## 4. Threat model

- **Preconditions:** SSH reachable by the attacker; password or keyboard-interactive authentication enabled, or a usable private key obtained; weak or default credentials; permissive server options.
- **Assets at risk / impact:** full host compromise, secrets on the host, lateral movement across hosts sharing keys, tampering with network devices, persistence via added keys.
- **Affected environments:** Linux/Unix servers (OpenSSH), cloud VMs, network devices and appliances, embedded/IoT devices, Git and SFTP servers, CI runners and bastion hosts.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Authentication | `PasswordAuthentication no`, `KbdInteractiveAuthentication no` | Prevent | P1 |
| Authentication | SSH certificates or centrally managed keys; FIDO2 (`sk-`) keys for admins | Prevent | P1 |
| Authorization | `PermitRootLogin no`, `AllowGroups`, sudo with logging | Prevent | P1 |
| Network | Restrict port 22 to bastion/VPN/management networks | Prevent | P1 |
| Crypto | Modern `KexAlgorithms`, `Ciphers`, `MACs`, Ed25519 host keys | Prevent | P2 |
| Session | Disable forwarding and X11 unless required; `MaxAuthTries`, `LoginGraceTime` | Prevent | P2 |
| Patching | Current OpenSSH with strict KEX (Terrapin fix) | Prevent | P2 |
| Hygiene | `authorized_keys` inventory and removal on offboarding | Prevent | P2 |
| Monitoring | Auth failure, success-after-failure, new-key alerts | Detect | P1 |
| Response | Key revocation (KRL) and credential reset playbook | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory every host and device listening on SSH (asset inventory, authorized internal scanning) and note which are internet-reachable.
- Collect effective server configuration with `sshd -T` from configuration management rather than reading files, since `Include` and `Match` blocks change effective values.
- Run an authorized SSH configuration audit (for example `ssh-audit`) to list offered algorithms and host keys.
- Inventory `authorized_keys` files and their owners; identify keys without an owner, shared keys and keys of departed staff.
- Identify devices still using default or local passwords (appliances, network gear).

### Phase 2 — Implement

1. **Baseline `sshd_config` drop-in.** Deploy via configuration management to `/etc/ssh/sshd_config.d/` (included first-match on modern distributions; confirm order).

```text
# /etc/ssh/sshd_config.d/10-hardening.conf
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
PermitRootLogin no
PermitEmptyPasswords no
AllowGroups ssh-users ssh-admins
MaxAuthTries 3
LoginGraceTime 30
ClientAliveInterval 300
ClientAliveCountMax 2
X11Forwarding no
AllowTcpForwarding no
AllowAgentForwarding no
PermitTunnel no
LogLevel VERBOSE
```

2. **Modern algorithms.** Restrict to current algorithms supported by your OpenSSH version; keep `sntrup761x25519-sha512@openssh.com` or `mlkem768x25519-sha256` only where the build supports them.

```text
KexAlgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org
Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes128-ctr
MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com
HostKeyAlgorithms ssh-ed25519,rsa-sha2-512,rsa-sha2-256
HostKey /etc/ssh/ssh_host_ed25519_key
HostKey /etc/ssh/ssh_host_rsa_key
```

3. **Patch for strict KEX.** Upgrade to OpenSSH 9.6 or later (or the distribution's backported fix) on servers and clients to mitigate CVE-2023-48795; where patching is delayed, remove `chacha20-poly1305@openssh.com` and `-etm` MACs as an interim measure.
4. **SSH certificates.** Use an SSH CA so users get short-lived certificates instead of static keys; revoke with a key revocation list.

```text
TrustedUserCAKeys /etc/ssh/trusted_user_ca.pub
RevokedKeys /etc/ssh/revoked_keys
AuthorizedPrincipalsFile /etc/ssh/auth_principals/%u
```

5. **Hardware-backed keys for admins.** Issue `ed25519-sk` keys on FIDO2 tokens; optionally require MFA with `AuthenticationMethods publickey,keyboard-interactive` backed by a PAM MFA module.
6. **Narrow exceptions with `Match`.** Allow forwarding only for a specific service account or bastion group rather than globally.
7. **Network restriction.** Allow port 22 only from bastion, VPN or management subnets (security groups, host firewall); never expose management SSH directly to the internet unless it is a hardened bastion.
8. **Rate limiting.** Use fail2ban, sshguard or cloud-native controls to slow guessing on any exposed endpoint.
9. **Network devices.** Enforce SSH v2 only, local fallback accounts with vaulted passwords, and AAA (TACACS+/RADIUS) for named admins.
10. **Key hygiene.** Remove orphaned `authorized_keys`, enforce `AuthorizedKeysFile` in root-owned locations for managed hosts, and tie key issuance to the identity lifecycle.

### Phase 3 — Roll out

- **Pilot:** apply the baseline to non-production and bastion hosts; confirm automation accounts, SFTP and Git workflows still work.
- **Broad:** roll out by environment via configuration management, with `sshd -t` validation before reload.
- **Enforce:** compliance scans fail hosts that allow passwords, root login or legacy algorithms.
- **Compatibility risks:** old clients, network gear and backup tools may not support modern algorithms; jobs relying on password login or forwarding break. **Rollback:** keep an open session and console/out-of-band access during changes; reload (not restart) `sshd` so existing sessions survive; revert the drop-in file.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| SSH exposure and config audit | Infrastructure / security engineering | S |
| Baseline config via config management | Platform / SRE | M |
| SSH CA and certificate issuance | Identity / platform team | L |
| Network restriction and bastion | Network / cloud team | M |
| `authorized_keys` cleanup | System owners | M |
| Detections and dashboards | SOC / detection engineering | S |

## 7. Verification and testing

- **Effective config:** `sshd -T` shows the hardened values on every host; compliance tooling (CIS Benchmark checks, OpenSCAP) passes the SSH section.

```bash
sudo sshd -T | grep -Ei '^(passwordauthentication|kbdinteractiveauthentication|permitrootlogin|allowtcpforwarding|x11forwarding|maxauthtries) '
sudo sshd -T | grep -Ei '^(kexalgorithms|ciphers|macs) '
ssh -V
```

- **Negative tests:** from a test client, attempts to authenticate with a password or as root are refused; a connection offering only legacy algorithms fails negotiation.
- **Authorized audit:** a scheduled `ssh-audit` run against in-scope hosts reports no legacy algorithms and confirms strict KEX support.
- **CI policy test:** a configuration-management test (for example InSpec or Testinfra) asserts the hardened values before a change merges.

## 8. Detection and monitoring

**Log sources:** `/var/log/auth.log` or `/var/log/secure`, systemd journal for `sshd`, auditd, bastion session logs, network device AAA logs, cloud flow logs.

**Key signals:**
- High counts of `Failed password` or `Invalid user` from one source, or few attempts across many hosts (spraying).
- `Accepted password` on hosts where password authentication should be disabled (configuration drift).
- Successful login after many failures; root logins; logins from new countries or non-bastion sources.
- Changes to `authorized_keys` or `sshd_config` outside configuration management.

```spl
index=linux sourcetype=linux_secure process=sshd
| eval outcome=case(searchmatch("Failed password") OR searchmatch("Invalid user"),"fail",searchmatch("Accepted"),"success")
| stats count(eval(outcome="fail")) AS fails count(eval(outcome="success")) AS ok dc(host) AS hosts BY src_ip
| where fails > 20 AND ok > 0
```

An auditd watch (`-w /etc/ssh/sshd_config -p wa -k sshd_config`) and file monitoring on `authorized_keys` cover tampering.

**Expected false positives:** vulnerability scanners, automation with stale credentials, users mistyping passphrases, and monitoring probes.

## 9. Incident response playbook

1. **Triage:** confirm whether a suspicious login succeeded, which account and key or password was used, and from where.
2. **Contain:** block the source, disable the account or remove the key, add the key to the revocation list, and isolate the host if commands ran.
3. **Scope:** review shell history, auditd and bastion recordings; search other hosts for the same key fingerprint and the same source IP.
4. **Eradicate:** remove unauthorized `authorized_keys`, users, cron jobs and changed configs; rebuild hosts where root was obtained.
5. **Recover:** rotate host keys if they were exposed, reissue user keys or certificates, and re-apply the hardened baseline.
6. **Lessons learned:** close the exposure (password auth, open port, orphaned key) and add drift detection for it.

## 10. Implementation checklist

- [ ] All SSH endpoints inventoried with exposure noted
- [ ] Password and keyboard-interactive authentication disabled
- [ ] `PermitRootLogin no` and `AllowGroups` set
- [ ] Modern KEX, cipher, MAC and host key algorithms only
- [ ] OpenSSH patched for strict KEX (CVE-2023-48795)
- [ ] SSH certificates or centrally managed keys; FIDO2 keys for admins
- [ ] Forwarding, agent forwarding and X11 disabled by default
- [ ] Port 22 restricted to bastion/VPN/management networks
- [ ] `authorized_keys` inventory and offboarding removal
- [ ] Compliance scan fails on drift
- [ ] Alerts on brute force, password logins and key file changes
- [ ] Playbook covers key revocation and host key rotation

## 11. References

- OpenSSH manual pages: sshd_config(5), ssh-keygen(1) (certificates and KRLs)
- CIS Benchmarks for Linux distributions — SSH Server configuration section
- NIST IR 7966 — Security of Interactive and Automated Access Management Using Secure Shell (SSH)
- Mozilla OpenSSH security guidelines
- BSI TR-02102-4 — Cryptographic Mechanisms: Use of Secure Shell (SSH)
- CVE-2023-48795 (Terrapin) vendor advisories
- MITRE ATT&CK T1021.004 Remote Services: SSH
