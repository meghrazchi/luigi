# Defensive Principles, Quick Map and Checklist

Cross-cutting guidance that applies across many attack plans. Use it to prioritize controls
before diving into individual plans.

[← Documentation home](../README.md) · [Attack plan catalog](../attacks/README.md) · [Program implementation & defense plan](../program/implementation-and-defense-plan.md)

**Contents:** [Cross-cutting defensive principles](#cross-cutting-defensive-principles) · [Layer-to-threat quick map](#layer-to-threat-quick-map) · [Defender's checklist](#defenders-checklist) · [Common-attack defensive themes](#common-attack-defensive-themes)

---

## Cross-cutting defensive principles

The individual mitigations in the [attack plans](../attacks/README.md) rest on a handful of principles that apply across every
layer.

```mermaid
flowchart TD
  T["Attacker"] --> L1["Network: TLS, segmentation, DHCP snooping, 802.1X"]
  L1 --> L2["Host: sandboxing, seccomp, least privilege"]
  L2 --> L3["Compiler/link: stack canary, NX, Full RELRO, CFI, PIE"]
  L3 --> L4["Runtime: ASLR/KASLR, shadow stack, hardened allocator"]
  L4 --> L5["Hardware: IOMMU, Secure Boot, TPM/enclave, ECC/TRR"]
  L5 --> Z["Protected assets and secrets"]

  Z -.->|"patch latency is the real risk"| P["Keep firmware, kernel, drivers current"]
```

- **Memory safety at the source.** The largest class of low-level attacks comes from
  memory-unsafe code. Writing new components in memory-safe languages, or using safe
  abstractions in C/C++, removes whole categories of bugs rather than mitigating them one at
  a time.
- **Defense in depth.** Combine ASLR, NX/DEP, canaries, CFI, and hardware enforcement. Each
  defense is bypassable alone; together they force an attacker to chain several independent
  bugs.
- **Least privilege and isolation.** Sandboxing, seccomp, IOMMU, virtualization-based
  security, and network segmentation all limit what a successful exploit can reach. Assume any
  one component can be compromised and contain the blast radius.
- **Patch quickly.** Many of these attacks rely on known, fixed vulnerabilities. The practical
  risk is largely a function of patch latency — for firmware and kernels as much as
  applications.
- **Authenticate and encrypt everything untrusted.** Protocol- and bus-level attacks mostly
  exploit implicit trust. End-to-end authentication and encryption make interception and
  injection far less useful.
- **Protect secrets in hardware.** TPMs, secure enclaves, and secure elements keep keys out of
  attacker-readable memory and flash, defeating cold-boot, firmware-dump, and many physical
  attacks.
- **Control physical access and the supply chain.** Firmware, debug-port, glitching, DMA, and
  evil-maid attacks usually need physical or supply-chain access. Physical security and
  verified provenance are genuine technical controls, not afterthoughts.
- **Test continuously.** Fuzzing, sanitizer builds (ASan/UBSan/MSan), static analysis, and
  authorized penetration testing find these bugs before adversaries do. Build them into CI,
  not just annual reviews.

### Layer-to-threat quick map

| Defensive layer | Primarily blunts |
| --- | --- |
| TLS / SSH / IPsec | ARP spoofing, TCP hijacking, packet injection, ICMP redirect |
| Switch hardening (DAI, DHCP snooping, port security, RA Guard) | ARP poisoning, MAC flooding, rogue DHCP, VLAN hopping, IPv6 RA spoofing |
| DNSSEC + encrypted DNS | DNS cache poisoning |
| NX + ASLR + canary + CFI + RELRO | Stack/heap overflow, ROP, ret2libc, GOT overwrite, pivoting, SROP |
| Shadow stack + hardened heap + sanitizers | ROP/JOP, use-after-free, type confusion, uninitialized-memory leaks |
| IOMMU + Kernel DMA Protection | DMA attacks, BadUSB (network-adapter variants) |
| Secure Boot + measured boot + TPM | Firmware implants, bootkits, SMM implants, cold boot, evil maid |
| Fuse-locked JTAG/UART, flash readout protection | Debug-port access, firmware dumping |
| Constant-time crypto + core isolation | Cache timing, port contention, TLBleed, Hertzbleed, branch leaks |
| Side-channel-resistant hardware (masking, shielding) | Power/EM analysis, glitching |
| ECC + TRR, no cross-tenant DRAM | Rowhammer |
| Microcode + speculation barriers | Spectre / Meltdown, LVI, and successors |
| WPA3 + 802.11w + 802.1X | Wi-Fi deauth, evil twin, KRACK |
| Rolling codes + distance bounding | RF replay, NFC/RFID relay |
| Least privilege (seccomp, caps, unprivileged containers/eBPF) | eBPF abuse, SUID/sudo misconfig, container escape |

---

## Defender's checklist

- [ ] Compiler/link hardening on: stack protector, full RELRO, PIE, NX, CFI
- [ ] ASLR/KASLR enabled and high-entropy across OS and kernel
- [ ] Sanitizers (ASan/UBSan/MSan) + fuzzing + static analysis in CI; authorized pen tests scheduled
- [ ] Microcode, firmware, kernel, and driver patches current; vulnerable-driver blocklist on
- [ ] Secure Boot + measured boot with a hardware root of trust; SMRAM locked
- [ ] IOMMU / Kernel DMA Protection enabled; unused DMA ports disabled; USB device allowlisting
- [ ] Debug interfaces (JTAG/SWD/UART) disabled or locked in production; flash readout protection on
- [ ] Keys held in TPM / secure element; memory and storage encrypted; pre-boot PIN set
- [ ] Switch hardening: DHCP snooping, Dynamic ARP Inspection, port security, 802.1X, RA Guard, DTP off
- [ ] DNSSEC and/or encrypted DNS; end-to-end TLS/SSH; no reliance on link-layer trust
- [ ] WPA3 + 802.11w on wireless; rogue-AP monitoring
- [ ] Sandboxing, seccomp, dropped capabilities, unprivileged containers/eBPF, network segmentation
- [ ] Constant-time, side-channel-resistant crypto; SMT disabled for sensitive workloads

**Implementation quick-start:**

1. **Build flags** — compile with `-O2 -D_FORTIFY_SOURCE=3 -fstack-protector-strong -fstack-clash-protection -fcf-protection=full -fPIE -pie -Wl,-z,relro,-z,now -Wl,-z,noexecstack`; gate CI on `checksec --file=<binary>`.
2. **Kernel sysctls** — `kernel.randomize_va_space=2`, `kernel.kptr_restrict=2`, `kernel.dmesg_restrict=1`, `kernel.unprivileged_bpf_disabled=1`, `net.ipv4.conf.all.rp_filter=1`, `net.ipv4.conf.all.accept_redirects=0`.
3. **Firmware** — enable UEFI Secure Boot, TPM 2.0, VT-d/AMD-Vi (IOMMU) and Kernel DMA Protection; verify with `mokutil --sb-state` or `msinfo32`.
4. **Disk encryption** — BitLocker with TPM+PIN (GPO "Require additional authentication at startup") or LUKS2 with TPM-sealed keys plus a PIN.
5. **Patch pipeline** — automate microcode/firmware updates (`fwupdmgr`, vendor tools), enable the Microsoft Vulnerable Driver Blocklist, and check CPUs with `spectre-meltdown-checker`.
6. **Switch baseline** — DHCP snooping, DAI, port security, `switchport nonegotiate`, and RA Guard on every access port; audit with `show ip dhcp snooping` and `show ip arp inspection`.
7. **DNS** — validating resolver (Unbound/BIND `dnssec-validation auto`), clients forced to it over DoT/DoH; test that `dnssec-failed.org` returns SERVFAIL.
8. **Wireless** — WPA3-Enterprise with EAP-TLS, PMF required, and client server-certificate pinning; WIPS enabled.
9. **Testing in CI** — ASan/UBSan builds, libFuzzer/AFL++ fuzzing, and CodeQL/Semgrep static analysis on every merge.
10. **Workload isolation** — Kubernetes Pod Security Admission `restricted`, with `runAsNonRoot: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`, and `seccompProfile.type: RuntimeDefault`.

---

## Common-attack defensive themes

Across the common attacks (Part II of the catalog), a small number of controls stop or blunt the majority. Map
your program to these first.

```mermaid
flowchart TD
  CORE["Core controls"]
  CORE --> ID["Identity: phishing-resistant MFA, least privilege, strong auth"]
  CORE --> PA["Patch & reduce attack surface"]
  CORE --> IN["Validate input / encode output at every sink"]
  CORE --> EN["Encrypt + authenticate in transit and at rest"]
  CORE --> SE["Segment networks, cloud, and identities"]
  CORE --> MO["Monitor, log, rate-limit, and detect anomalies"]
  CORE --> BK["Tested, offline, immutable backups"]
  CORE --> AW["User awareness + verification workflows"]
```

| Theme | Attacks it most directly blunts |
| --- | --- |
| Phishing-resistant MFA + least privilege | Credential stuffing, spraying, phishing, BEC, account takeover, lateral movement |
| Patch + reduce attack surface | Worms, RCE, privilege escalation, exposed services, known-CVE exploitation |
| Input validation + output encoding + parameterized queries | SQLi, XSS, command injection, SSTI, path traversal, deserialization |
| Encrypt + authenticate everywhere (TLS, signing) | MitM, sniffing, SSL strip, TLS downgrade, replay, session hijacking |
| Segmentation (network, cloud IAM, containers) | Lateral movement, ransomware spread, container/K8s pivot, blast-radius control |
| Monitoring + rate limiting + anomaly detection | Brute force, enumeration, DDoS, exfiltration, C2 beaconing |
| Tested offline backups | Ransomware, destructive attacks, logic bombs |
| Awareness + verification workflows | Phishing family, vishing, pretexting, BEC, tailgating |
| Email authentication (SPF/DKIM/DMARC) | Email spoofing, phishing, BEC |
| Secrets management + dependency hygiene | Exposed secrets, hardcoded keys, supply-chain and typosquatting attacks |

---

*Defensive-security guidance. Perform any offensive testing only against systems you own or are authorized in writing to test.*
