# Platform coverage by category

[← Engineering docs](README.md) · Decision: [ADR-0028](../adr/0028-target-platform-coverage.md)

How each attack category can be verified. This shapes the order of scenario authoring after the AI MVP, in roadmap Phase 10. AI and LLM (category 21) comes first as the MVP ([ADR-0044](../adr/0044-mvp-ai-security-testing.md)).

| Mode | Meaning |
| --- | --- |
| **Sandbox** | Linux microVM targets built by Luigi |
| **Stand-in** | Open-source emulator in the sandbox (labeled "verified on stand-in") |
| **Live (read-only)** | Only configuration and state reads against real, in-scope systems |
| **Live (reversible)** | Benign changes on real systems, removed by verified rollback |
| **Windows (deferred)** | Needs Windows guests (QEMU + licenses), not built yet |
| **Out of scope** | Stays a manual checklist |

| # | Category | Sandbox / stand-in | Live | Deferred / out of scope |
| --- | --- | --- | --- | --- |
| 01 | Memory corruption | Sandbox: hardening flags, ASLR, allocator settings on Linux | Read-only: binary hardening of deployed services | Windows: CFG/ACG settings |
| 02 | Exploitation techniques | Sandbox: kernel and compiler mitigations | Read-only | Windows: exploit-protection policies |
| 03 | CPU side channels | Sandbox: guest mitigation reporting (partial) | Read-only: host mitigation status | — |
| 04 | Firmware / hardware | — | Read-only: Secure Boot, TPM, IOMMU state | Out of scope: physical attacks |
| 05 | OS / kernel | Sandbox (Linux) | Read-only + reversible | Windows: kernel and LSA settings |
| 06 | Protocol / link layer | Sandbox: isolated bridge | Read-only: switch configuration | — |
| 07 | Embedded / IoT / radio | Stand-in: firmware config fixtures | Read-only: device config APIs | Out of scope: radio |
| 08 | Web application | Sandbox: fixture apps | Reversible: probes against own apps | — |
| 09 | Authentication & session | Stand-in: Keycloak, PAM | Read-only + reversible (test accounts) | — |
| 10 | Network | Sandbox | Read-only: firewall and router config | — |
| 11 | Malware & endpoint | Sandbox: EICAR, Linux EDR hooks | Reversible: EICAR drop + removal | Windows: Defender/EDR |
| 12 | Social engineering | — | Read-only: SPF/DKIM/DMARC, mail gateway config | Out of scope: phishing people |
| 13 | Wireless | — | Read-only: controller config | Out of scope: RF |
| 14 | Cloud & container | Stand-in: LocalStack, Azurite, MinIO | Read-only (cloud rules apply) | — |
| 15 | Cryptography & data | Sandbox | Read-only: TLS and key config | — |
| 16 | Denial of service | Sandbox **only** | Never live | — |
| 17 | Other common | Sandbox | Read-only + reversible | — |
| 18 | Active Directory & identity | Stand-in: Samba AD (partial) | Read-only: LDAP and IdP config | Windows: full AD DS, GPO |
| 19 | API security | Sandbox: fixture APIs | Reversible: probes against own APIs | — |
| 20 | Mobile | — | Read-only: MDM policy | Deferred: Android emulator; iOS needs macOS |
| 21 | AI, ML & LLM | Sandbox: local model fixtures | Reversible: probes against own LLM endpoints | — |
| 22 | OT, ICS & SCADA | Stand-in: OpenPLC, Modbus simulators | Read-only **passive** only, never active on OT | — |
| 23 | Supply chain & CI/CD | Stand-in: Gitea, local registry | Read-only: branch protection, CI settings | — |
| 24 | Browser & client-side | Sandbox: headless Chromium | Reversible: header and CSP checks on own sites | — |
| 25 | DNS, domains & certificates | Sandbox: local DNS | Read-only: own domains' records, CT logs | — |
| 26 | Virtualization | — (nested virtualization is limited) | Read-only: hypervisor config | — |
| 27 | Physical security | — | — | Out of scope: checklist only |
| 28 | SaaS & collaboration | — | Read-only via admin APIs (cloud rules apply) | — |
| 29 | Business logic & fraud | Sandbox: fixture apps | Reversible: own test tenants | — |
| 30 | Privacy & data protection | Sandbox | Read-only | — |
| 31 | Blockchain & Web3 | Stand-in: local devnet (e.g. Anvil) | Read-only: own contract config | — |
| 32 | Kubernetes | Stand-in: kind/k3s | Read-only: cluster config | — |
