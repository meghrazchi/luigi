# Attack Plan Catalog

One detailed, standalone defensive implementation plan per attack, grouped by category. Each plan has an attack-and-defense diagram, the controls to deploy with exact settings and code, rollout steps, verification, detection logic, an incident-response playbook and a checklist.

> **Authorized use only.** These documents are for defensive security. Any offensive testing they mention is performed only against systems you own or are authorized in writing to test.

[← Documentation home](../README.md) · [Defensive principles & checklist](../guides/defensive-principles.md) · [Program implementation & defense plan](../program/implementation-and-defense-plan.md) · [Plan template](../templates/attack-plan-template.md)

**511 attack plans in 32 categories.** By severity: Critical 95, High 328, Medium 86, Low 2.

## Category map

```mermaid
flowchart LR
  R["Defense plans"]
  R --> P1["Part I: Low-level"]
  R --> P2["Part II: Common"]
  R --> P3["Part III: Specialized domains"]
  P1 --> C01["Memory corruption (14)"]
  P1 --> C02["Exploitation techniques that bypass mitigations (8)"]
  P1 --> C03["CPU / microarchitectural side channels (7)"]
  P1 --> C04["Firmware / hardware (10)"]
  P1 --> C05["Operating system / kernel (14)"]
  P1 --> C06["Protocol / link layer (9)"]
  P1 --> C07["Embedded / IoT / radio (8)"]
  P2 --> C08["Web application (36)"]
  P2 --> C09["Authentication and session (24)"]
  P2 --> C10["Network (46)"]
  P2 --> C11["Malware and endpoint (20)"]
  P2 --> C12["Social engineering (16)"]
  P2 --> C13["Wireless (12)"]
  P2 --> C14["Cloud and container (42)"]
  P2 --> C15["Cryptography and data (14)"]
  P2 --> C16["Denial of service and abuse (12)"]
  P2 --> C17["Other common (11)"]
  P3 --> C18["Active Directory and identity infrastructure (14)"]
  P3 --> C19["API security (17)"]
  P3 --> C20["Mobile applications (10)"]
  P3 --> C21["AI, ML and LLM systems (53)"]
  P3 --> C22["OT, ICS and SCADA (9)"]
  P3 --> C23["Software supply chain and CI/CD (17)"]
  P3 --> C24["Browser and client-side (8)"]
  P3 --> C25["DNS, domains and certificates (8)"]
  P3 --> C26["Virtualization and hypervisor (7)"]
  P3 --> C27["Physical security (8)"]
  P3 --> C28["SaaS and collaboration platforms (8)"]
  P3 --> C29["Business logic and fraud (8)"]
  P3 --> C30["Privacy and data protection (7)"]
  P3 --> C31["Blockchain and Web3 (7)"]
  P3 --> C32["Kubernetes and container orchestration (27)"]
```

## Part I — Low-level attacks

| # | Category | Attacks | Critical | High |
| --- | --- | --- | --- | --- |
| 01 | [Memory corruption](01-memory-corruption/README.md) | 14 | 4 | 8 |
| 02 | [Exploitation techniques that bypass mitigations](02-exploitation-techniques/README.md) | 8 | 3 | 5 |
| 03 | [CPU / microarchitectural side channels](03-cpu-side-channels/README.md) | 7 | 0 | 2 |
| 04 | [Firmware / hardware](04-firmware-hardware/README.md) | 10 | 3 | 7 |
| 05 | [Operating system / kernel](05-os-kernel/README.md) | 14 | 2 | 11 |
| 06 | [Protocol / link layer](06-protocol-link-layer/README.md) | 9 | 0 | 4 |
| 07 | [Embedded / IoT / radio](07-embedded-iot-radio/README.md) | 8 | 0 | 7 |

## Part II — Common attacks

| # | Category | Attacks | Critical | High |
| --- | --- | --- | --- | --- |
| 08 | [Web application](08-web-application/README.md) | 36 | 8 | 20 |
| 09 | [Authentication & session](09-authentication-session/README.md) | 24 | 7 | 13 |
| 10 | [Network](10-network/README.md) | 46 | 5 | 31 |
| 11 | [Malware & endpoint](11-malware-endpoint/README.md) | 20 | 4 | 14 |
| 12 | [Social engineering](12-social-engineering/README.md) | 16 | 2 | 9 |
| 13 | [Wireless](13-wireless/README.md) | 12 | 0 | 8 |
| 14 | [Cloud & container](14-cloud-container/README.md) | 42 | 9 | 33 |
| 15 | [Cryptography & data](15-cryptography-data/README.md) | 14 | 2 | 10 |
| 16 | [Denial of service & abuse](16-denial-of-service/README.md) | 12 | 0 | 4 |
| 17 | [Other common](17-other/README.md) | 11 | 0 | 11 |

## Part III — Specialized domains

| # | Category | Attacks | Critical | High |
| --- | --- | --- | --- | --- |
| 18 | [Active Directory & identity infrastructure](18-active-directory-identity/README.md) | 14 | 8 | 6 |
| 19 | [API security](19-api-security/README.md) | 17 | 2 | 13 |
| 20 | [Mobile applications](20-mobile/README.md) | 10 | 0 | 8 |
| 21 | [AI, ML & LLM systems](21-ai-ml-llm/README.md) | 53 | 2 | 41 |
| 22 | [OT, ICS & SCADA](22-ot-ics-scada/README.md) | 9 | 7 | 2 |
| 23 | [Software supply chain & CI/CD](23-supply-chain-cicd/README.md) | 17 | 7 | 9 |
| 24 | [Browser & client-side](24-browser-client-side/README.md) | 8 | 2 | 4 |
| 25 | [DNS, domains & certificates](25-dns-domain/README.md) | 8 | 1 | 6 |
| 26 | [Virtualization & hypervisor](26-virtualization/README.md) | 7 | 3 | 3 |
| 27 | [Physical security](27-physical-security/README.md) | 8 | 0 | 5 |
| 28 | [SaaS & collaboration platforms](28-saas-collaboration/README.md) | 8 | 1 | 6 |
| 29 | [Business logic & fraud](29-business-logic-fraud/README.md) | 8 | 0 | 5 |
| 30 | [Privacy & data protection](30-privacy-data/README.md) | 7 | 1 | 3 |
| 31 | [Blockchain & Web3](31-blockchain-web3/README.md) | 7 | 5 | 2 |
| 32 | [Kubernetes & container orchestration](32-kubernetes/README.md) | 27 | 7 | 18 |

## All plans

### 01. Memory corruption

- [Stack buffer overflow](01-memory-corruption/01-stack-buffer-overflow.md) — Critical
- [Heap overflow](01-memory-corruption/02-heap-overflow.md) — Critical
- [Use-after-free (UAF)](01-memory-corruption/03-use-after-free-uaf.md) — Critical
- [Double free](01-memory-corruption/04-double-free.md) — High
- [Format string](01-memory-corruption/05-format-string.md) — High
- [Integer overflow / underflow](01-memory-corruption/06-integer-overflow-underflow.md) — High
- [Off-by-one / null-byte overflow](01-memory-corruption/07-off-by-one-null-byte-overflow.md) — High
- [Type confusion](01-memory-corruption/08-type-confusion.md) — Critical
- [Out-of-bounds read](01-memory-corruption/09-out-of-bounds-read.md) — High
- [Uninitialized memory use](01-memory-corruption/10-uninitialized-memory-use.md) — High
- [Null pointer dereference](01-memory-corruption/11-null-pointer-dereference.md) — Medium
- [Stack clash](01-memory-corruption/12-stack-clash.md) — High
- [Memory leak and resource leak](01-memory-corruption/13-memory-leak-and-resource-leak.md) — Medium
- [Heap spraying](01-memory-corruption/14-heap-spraying.md) — High

### 02. Exploitation techniques that bypass mitigations

- [Return-oriented programming (ROP) and jump-oriented programming (JOP)](02-exploitation-techniques/01-return-oriented-programming-rop-and-jump-oriented-programmin.md) — Critical
- [ret2libc](02-exploitation-techniques/02-ret2libc.md) — Critical
- [Defeating ASLR with info leaks](02-exploitation-techniques/03-defeating-aslr-with-info-leaks.md) — Critical
- [Stack canary bypass](02-exploitation-techniques/04-stack-canary-bypass.md) — High
- [GOT / PLT overwrite](02-exploitation-techniques/05-got-plt-overwrite.md) — High
- [Heap grooming / feng shui](02-exploitation-techniques/06-heap-grooming-feng-shui.md) — High
- [Stack pivoting](02-exploitation-techniques/07-stack-pivoting.md) — High
- [Sigreturn-oriented programming (SROP)](02-exploitation-techniques/08-sigreturn-oriented-programming-srop.md) — High

### 03. CPU / microarchitectural side channels

- [Spectre / Meltdown](03-cpu-side-channels/01-spectre-meltdown.md) — High
- [Rowhammer](03-cpu-side-channels/02-rowhammer.md) — High
- [Cache timing attacks (Flush+Reload, Prime+Probe)](03-cpu-side-channels/03-cache-timing-attacks-flush-reload-prime-probe.md) — Medium
- [Branch prediction / port contention channels](03-cpu-side-channels/04-branch-prediction-port-contention-channels.md) — Medium
- [Hertzbleed (frequency side channel)](03-cpu-side-channels/05-hertzbleed-frequency-side-channel.md) — Medium
- [TLBleed](03-cpu-side-channels/06-tlbleed.md) — Medium
- [Load Value Injection (LVI)](03-cpu-side-channels/07-load-value-injection-lvi.md) — Medium

### 04. Firmware / hardware

- [UEFI / BIOS implants and firmware rootkits](04-firmware-hardware/01-uefi-bios-implants-and-firmware-rootkits.md) — Critical
- [Bootloader attacks (defeating secure boot)](04-firmware-hardware/02-bootloader-attacks-defeating-secure-boot.md) — Critical
- [JTAG / SWD debug port access](04-firmware-hardware/03-jtag-swd-debug-port-access.md) — High
- [Chip glitching / fault injection](04-firmware-hardware/04-chip-glitching-fault-injection.md) — High
- [DMA attacks](04-firmware-hardware/05-dma-attacks.md) — High
- [Cold boot attacks](04-firmware-hardware/06-cold-boot-attacks.md) — High
- [System Management Mode (SMM) attacks](04-firmware-hardware/07-system-management-mode-smm-attacks.md) — Critical
- [Power / EM side-channel analysis (SPA / DPA)](04-firmware-hardware/08-power-em-side-channel-analysis-spa-dpa.md) — High
- [Evil maid attack](04-firmware-hardware/09-evil-maid-attack.md) — High
- [BadUSB / malicious peripheral](04-firmware-hardware/10-badusb-malicious-peripheral.md) — High

### 05. Operating system / kernel

- [Kernel buffer overflows and use-after-free](05-os-kernel/01-kernel-buffer-overflows-and-use-after-free.md) — Critical
- [Race conditions / TOCTOU](05-os-kernel/02-race-conditions-toctou.md) — High
- [Syscall / IOCTL fuzzing and abuse](05-os-kernel/03-syscall-ioctl-fuzzing-and-abuse.md) — High
- [Driver vulnerabilities](05-os-kernel/04-driver-vulnerabilities.md) — High
- [eBPF abuse](05-os-kernel/05-ebpf-abuse.md) — High
- [SUID / sudo privilege-escalation misconfiguration](05-os-kernel/06-suid-sudo-privilege-escalation-misconfiguration.md) — High
- [Container escape](05-os-kernel/07-container-escape.md) — Critical
- [DLL search-order hijacking and side-loading](05-os-kernel/08-dll-search-order-hijacking-and-side-loading.md) — High
- [PATH and LD_PRELOAD hijacking](05-os-kernel/09-path-and-ld-preload-hijacking.md) — High
- [Token impersonation (Potato-class)](05-os-kernel/10-token-impersonation-potato-class.md) — High
- [UAC bypass](05-os-kernel/11-uac-bypass.md) — Medium
- [Scheduled task and cron abuse](05-os-kernel/12-scheduled-task-and-cron-abuse.md) — High
- [Linux capabilities misconfiguration](05-os-kernel/13-linux-capabilities-misconfiguration.md) — High
- [Writable service binaries and unquoted service paths](05-os-kernel/14-writable-service-binaries-and-unquoted-service-paths.md) — High

### 06. Protocol / link layer

- [ARP spoofing / poisoning](06-protocol-link-layer/01-arp-spoofing-poisoning.md) — High
- [MAC flooding (CAM table overflow)](06-protocol-link-layer/02-mac-flooding-cam-table-overflow.md) — Medium
- [DHCP starvation / rogue DHCP](06-protocol-link-layer/03-dhcp-starvation-rogue-dhcp.md) — High
- [TCP sequence prediction / session hijacking](06-protocol-link-layer/04-tcp-sequence-prediction-session-hijacking.md) — Medium
- [Packet injection and fragmentation attacks](06-protocol-link-layer/05-packet-injection-and-fragmentation-attacks.md) — Medium
- [DNS cache poisoning / spoofing](06-protocol-link-layer/06-dns-cache-poisoning-spoofing.md) — High
- [VLAN hopping](06-protocol-link-layer/07-vlan-hopping.md) — Medium
- [ICMP redirect](06-protocol-link-layer/08-icmp-redirect.md) — Medium
- [IPv6 RA / SLAAC spoofing](06-protocol-link-layer/09-ipv6-ra-slaac-spoofing.md) — High

### 07. Embedded / IoT / radio

- [Serial (UART) console access](07-embedded-iot-radio/01-serial-uart-console-access.md) — High
- [Firmware dumping via SPI / I²C flash](07-embedded-iot-radio/02-firmware-dumping-via-spi-i-c-flash.md) — High
- [RF replay / jamming / signal injection](07-embedded-iot-radio/03-rf-replay-jamming-signal-injection.md) — High
- [Bus sniffing (CAN, I²C, SPI)](07-embedded-iot-radio/04-bus-sniffing-can-i-c-spi.md) — High
- [Bluetooth / BLE attacks](07-embedded-iot-radio/05-bluetooth-ble-attacks.md) — High
- [Wi-Fi attacks (deauth / evil twin / KRACK)](07-embedded-iot-radio/06-wi-fi-attacks-deauth-evil-twin-krack.md) — High
- [GPS spoofing](07-embedded-iot-radio/07-gps-spoofing.md) — High
- [NFC / RFID relay](07-embedded-iot-radio/08-nfc-rfid-relay.md) — Medium

### 08. Web application

- [SQL injection](08-web-application/01-sql-injection.md) — Critical
- [Blind SQL injection](08-web-application/02-blind-sql-injection.md) — High
- [Reflected XSS](08-web-application/03-reflected-xss.md) — High
- [Stored XSS](08-web-application/04-stored-xss.md) — Critical
- [DOM-based XSS](08-web-application/05-dom-based-xss.md) — High
- [Cross-site request forgery (CSRF)](08-web-application/06-cross-site-request-forgery-csrf.md) — High
- [Server-side request forgery (SSRF)](08-web-application/07-server-side-request-forgery-ssrf.md) — High
- [XML external entity (XXE)](08-web-application/08-xml-external-entity-xxe.md) — High
- [OS command injection](08-web-application/09-os-command-injection.md) — Critical
- [Path traversal](08-web-application/10-path-traversal.md) — High
- [Local file inclusion (LFI)](08-web-application/11-local-file-inclusion-lfi.md) — High
- [Remote file inclusion (RFI)](08-web-application/12-remote-file-inclusion-rfi.md) — Critical
- [Insecure direct object reference (IDOR)](08-web-application/13-insecure-direct-object-reference-idor.md) — High
- [Broken access control](08-web-application/14-broken-access-control.md) — Critical
- [Insecure deserialization](08-web-application/15-insecure-deserialization.md) — Critical
- [Server-side template injection (SSTI)](08-web-application/16-server-side-template-injection-ssti.md) — Critical
- [Open redirect](08-web-application/17-open-redirect.md) — Medium
- [HTTP request smuggling](08-web-application/18-http-request-smuggling.md) — High
- [Clickjacking](08-web-application/19-clickjacking.md) — Medium
- [CORS misconfiguration](08-web-application/20-cors-misconfiguration.md) — High
- [Web cache poisoning](08-web-application/21-web-cache-poisoning.md) — High
- [Web cache deception](08-web-application/22-web-cache-deception.md) — High
- [Prototype pollution](08-web-application/23-prototype-pollution.md) — High
- [Host header injection](08-web-application/24-host-header-injection.md) — High
- [CRLF injection and response splitting](08-web-application/25-crlf-injection-and-response-splitting.md) — Medium
- [Unrestricted file upload](08-web-application/26-unrestricted-file-upload.md) — Critical
- [NoSQL injection](08-web-application/27-nosql-injection.md) — High
- [LDAP injection](08-web-application/28-ldap-injection.md) — High
- [XPath injection](08-web-application/29-xpath-injection.md) — High
- [WebSocket hijacking (CSWSH)](08-web-application/30-websocket-hijacking-cswsh.md) — High
- [HTTP parameter pollution](08-web-application/31-http-parameter-pollution.md) — Medium
- [Email header injection](08-web-application/32-email-header-injection.md) — Medium
- [Client-side path traversal (CSPT)](08-web-application/33-client-side-path-traversal-cspt.md) — Medium
- [CSV and formula injection](08-web-application/34-csv-and-formula-injection.md) — Medium
- [Server-side HTML rendering injection in PDF and image generators](08-web-application/35-server-side-html-rendering-injection-in-pdf-and-image-generators.md) — High
- [Unicode normalization and case-mapping flaws](08-web-application/36-unicode-normalization-and-case-mapping-flaws.md) — Medium

### 09. Authentication & session

- [Credential stuffing](09-authentication-session/01-credential-stuffing.md) — High
- [Password brute force](09-authentication-session/02-password-brute-force.md) — High
- [Password spraying](09-authentication-session/03-password-spraying.md) — High
- [Session hijacking](09-authentication-session/04-session-hijacking.md) — High
- [Session fixation](09-authentication-session/05-session-fixation.md) — Medium
- [Broken authentication](09-authentication-session/06-broken-authentication.md) — Critical
- [JWT attacks](09-authentication-session/07-jwt-attacks.md) — Critical
- [OAuth misconfiguration](09-authentication-session/08-oauth-misconfiguration.md) — High
- [MFA bypass](09-authentication-session/09-mfa-bypass.md) — High
- [Pass-the-hash](09-authentication-session/10-pass-the-hash.md) — Critical
- [Kerberoasting](09-authentication-session/11-kerberoasting.md) — High
- [Default credentials](09-authentication-session/12-default-credentials.md) — Critical
- [Password reset poisoning](09-authentication-session/13-password-reset-poisoning.md) — High
- [SAML signature wrapping](09-authentication-session/14-saml-signature-wrapping.md) — Critical
- [Adversary-in-the-middle phishing](09-authentication-session/15-adversary-in-the-middle-phishing.md) — Critical
- [Account enumeration](09-authentication-session/16-account-enumeration.md) — Medium
- [Pass-the-cookie](09-authentication-session/17-pass-the-cookie.md) — High
- [Remember-me and persistent token weaknesses](09-authentication-session/18-remember-me-and-persistent-token-weaknesses.md) — High
- [Weak password policy](09-authentication-session/19-weak-password-policy.md) — High
- [Single sign-on misconfiguration](09-authentication-session/20-single-sign-on-misconfiguration.md) — Critical
- [OAuth device code phishing](09-authentication-session/21-oauth-device-code-phishing.md) — High
- [Passkey and WebAuthn implementation flaws](09-authentication-session/22-passkey-and-webauthn-implementation-flaws.md) — Medium
- [Identity claim confusion and unsafe account linking](09-authentication-session/23-identity-claim-confusion-and-unsafe-account-linking.md) — High
- [Insufficient session expiration and revocation](09-authentication-session/24-insufficient-session-expiration-and-revocation.md) — Medium

### 10. Network

- [Man-in-the-middle](10-network/01-man-in-the-middle.md) — High
- [ARP spoofing](10-network/02-arp-spoofing.md) — High
- [DNS cache poisoning](10-network/03-dns-cache-poisoning.md) — High
- [DNS tunneling](10-network/04-dns-tunneling.md) — High
- [DHCP spoofing](10-network/05-dhcp-spoofing.md) — High
- [Port scanning / recon](10-network/06-port-scanning-recon.md) — Low
- [Packet sniffing](10-network/07-packet-sniffing.md) — Medium
- [SYN flood](10-network/08-syn-flood.md) — Medium
- [Volumetric DDoS](10-network/09-volumetric-ddos.md) — High
- [DNS / NTP amplification](10-network/10-dns-ntp-amplification.md) — High
- [SSL stripping](10-network/11-ssl-stripping.md) — High
- [BGP hijacking](10-network/12-bgp-hijacking.md) — High
- [VLAN hopping](10-network/13-vlan-hopping.md) — Medium
- [SMB relay](10-network/14-smb-relay.md) — High
- [NTLM relay](10-network/15-ntlm-relay.md) — Critical
- [SNMP weak community strings](10-network/16-snmp-weak-community-strings.md) — High
- [Exposed RDP](10-network/17-exposed-rdp.md) — Critical
- [VPN appliance exploitation](10-network/18-vpn-appliance-exploitation.md) — Critical
- [Network device compromise (routers, firewalls)](10-network/19-network-device-compromise-routers-firewalls.md) — Critical
- [Routing protocol injection (OSPF, EIGRP)](10-network/20-routing-protocol-injection-ospf-eigrp.md) — High
- [SSH weak configuration](10-network/21-ssh-weak-configuration.md) — High
- [IPv6 attacks on IPv4-only networks](10-network/22-ipv6-attacks-on-ipv4-only-networks.md) — High
- [LDAP and SMB null sessions](10-network/23-ldap-and-smb-null-sessions.md) — Medium
- [Spanning Tree Protocol manipulation](10-network/24-spanning-tree-protocol-manipulation.md) — High
- [802.1X and NAC bypass](10-network/25-802-1x-and-nac-bypass.md) — High
- [CDP and LLDP discovery protocol information leakage](10-network/26-cdp-and-lldp-discovery-protocol-information-leakage.md) — Medium
- [HSRP and VRRP first-hop redundancy takeover](10-network/27-hsrp-and-vrrp-first-hop-redundancy-takeover.md) — High
- [Overlay network and tunnel injection (GRE, VXLAN)](10-network/28-overlay-network-and-tunnel-injection-gre-vxlan.md) — High
- [ICMP and HTTP covert channels](10-network/29-icmp-and-http-covert-channels.md) — High
- [Network pivoting and port forwarding through compromised hosts](10-network/30-network-pivoting-and-port-forwarding-through-compromised-hos.md) — High
- [Cleartext management protocols (Telnet, FTP, TFTP)](10-network/31-cleartext-management-protocols-telnet-ftp-tftp.md) — High
- [Exposed IPMI and BMC interfaces](10-network/32-exposed-ipmi-and-bmc-interfaces.md) — Critical
- [SMTP open relay and mail server abuse](10-network/33-smtp-open-relay-and-mail-server-abuse.md) — High
- [NTP time spoofing and manipulation](10-network/34-ntp-time-spoofing-and-manipulation.md) — Medium
- [Flat networks and segmentation bypass](10-network/35-flat-networks-and-segmentation-bypass.md) — High
- [Firewall rule drift and overly permissive network ACLs](10-network/36-firewall-rule-drift-and-overly-permissive-network-acls.md) — High
- [WPAD and proxy auto-config abuse](10-network/37-wpad-and-proxy-auto-config-abuse.md) — High
- [Encrypted DNS (DoH) bypass of DNS security controls](10-network/38-encrypted-dns-doh-bypass-of-dns-security-controls.md) — Medium
- [QUIC and HTTP-3 visibility gaps](10-network/39-quic-and-http-3-visibility-gaps.md) — Medium
- [VPN split tunneling and remote access risks](10-network/40-vpn-split-tunneling-and-remote-access-risks.md) — High
- [IPsec and IKE misconfiguration](10-network/41-ipsec-and-ike-misconfiguration.md) — High
- [SD-WAN and SASE misconfiguration](10-network/42-sd-wan-and-sase-misconfiguration.md) — High
- [Exposed VNC and remote support tools](10-network/43-exposed-vnc-and-remote-support-tools.md) — High
- [Open NFS and network file share exposure](10-network/44-open-nfs-and-network-file-share-exposure.md) — High
- [Rogue and unmanaged devices on the network](10-network/45-rogue-and-unmanaged-devices-on-the-network.md) — Medium
- [Network visibility and east-west monitoring gaps](10-network/46-network-visibility-and-east-west-monitoring-gaps.md) — High

### 11. Malware & endpoint

- [Ransomware](11-malware-endpoint/01-ransomware.md) — Critical
- [Trojan](11-malware-endpoint/02-trojan.md) — High
- [Worm](11-malware-endpoint/03-worm.md) — Critical
- [Rootkit](11-malware-endpoint/04-rootkit.md) — High
- [Keylogger](11-malware-endpoint/05-keylogger.md) — High
- [Spyware](11-malware-endpoint/06-spyware.md) — High
- [Botnet / C2](11-malware-endpoint/07-botnet-c2.md) — High
- [Fileless malware](11-malware-endpoint/08-fileless-malware.md) — High
- [Logic bomb](11-malware-endpoint/09-logic-bomb.md) — High
- [Backdoor](11-malware-endpoint/10-backdoor.md) — Critical
- [Cryptojacking](11-malware-endpoint/11-cryptojacking.md) — Medium
- [Macro / document malware](11-malware-endpoint/12-macro-document-malware.md) — High
- [Infostealer](11-malware-endpoint/13-infostealer.md) — High
- [Remote access trojan (RAT)](11-malware-endpoint/14-remote-access-trojan-rat.md) — High
- [Wiper](11-malware-endpoint/15-wiper.md) — Critical
- [Bootkit](11-malware-endpoint/16-bootkit.md) — High
- [Living-off-the-land binaries (LOLBins)](11-malware-endpoint/17-living-off-the-land-binaries-lolbins.md) — High
- [Loaders and droppers](11-malware-endpoint/18-loaders-and-droppers.md) — High
- [Adware and potentially unwanted programs](11-malware-endpoint/19-adware-and-potentially-unwanted-programs.md) — Medium
- [Polymorphic and packed malware](11-malware-endpoint/20-polymorphic-and-packed-malware.md) — High

### 12. Social engineering

- [Phishing](12-social-engineering/01-phishing.md) — High
- [Spear phishing](12-social-engineering/02-spear-phishing.md) — High
- [Whaling](12-social-engineering/03-whaling.md) — High
- [Vishing](12-social-engineering/04-vishing.md) — High
- [Smishing](12-social-engineering/05-smishing.md) — Medium
- [Pretexting](12-social-engineering/06-pretexting.md) — Medium
- [Baiting (USB drop)](12-social-engineering/07-baiting-usb-drop.md) — Medium
- [Business email compromise (BEC)](12-social-engineering/08-business-email-compromise-bec.md) — Critical
- [Watering hole](12-social-engineering/09-watering-hole.md) — High
- [Tailgating / impersonation](12-social-engineering/10-tailgating-impersonation.md) — Medium
- [QR code phishing (quishing)](12-social-engineering/11-qr-code-phishing-quishing.md) — High
- [Deepfake voice and video impersonation](12-social-engineering/12-deepfake-voice-and-video-impersonation.md) — High
- [Callback phishing](12-social-engineering/13-callback-phishing.md) — High
- [Help desk social engineering](12-social-engineering/14-help-desk-social-engineering.md) — Critical
- [Fake recruitment and job scams](12-social-engineering/15-fake-recruitment-and-job-scams.md) — High
- [Social media and angler phishing](12-social-engineering/16-social-media-and-angler-phishing.md) — Medium

### 13. Wireless

- [Evil twin AP](13-wireless/01-evil-twin-ap.md) — High
- [Wi-Fi deauthentication](13-wireless/02-wi-fi-deauthentication.md) — Medium
- [WPA/WPA2 handshake cracking](13-wireless/03-wpa-wpa2-handshake-cracking.md) — High
- [WPS PIN attack](13-wireless/04-wps-pin-attack.md) — High
- [Bluetooth attacks](13-wireless/05-bluetooth-attacks.md) — High
- [Rogue access point](13-wireless/06-rogue-access-point.md) — High
- [KRACK and FragAttacks](13-wireless/07-krack-and-fragattacks.md) — High
- [PMKID attack](13-wireless/08-pmkid-attack.md) — High
- [Karma and probe-request attacks](13-wireless/09-karma-and-probe-request-attacks.md) — Medium
- [WPA3 Dragonblood](13-wireless/10-wpa3-dragonblood.md) — Medium
- [Captive portal bypass](13-wireless/11-captive-portal-bypass.md) — Medium
- [Zigbee and Z-Wave attacks](13-wireless/12-zigbee-and-z-wave-attacks.md) — High

### 14. Cloud & container

- [Exposed storage bucket](14-cloud-container/01-exposed-storage-bucket.md) — High
- [Over-permissioned IAM](14-cloud-container/02-over-permissioned-iam.md) — High
- [Exposed secrets / keys](14-cloud-container/03-exposed-secrets-keys.md) — Critical
- [SSRF to cloud metadata](14-cloud-container/04-ssrf-to-cloud-metadata.md) — Critical
- [Container escape](14-cloud-container/05-container-escape.md) — Critical
- [Kubernetes misconfiguration](14-cloud-container/06-kubernetes-misconfiguration.md) — High
- [Serverless injection](14-cloud-container/07-serverless-injection.md) — High
- [Supply-chain / dependency attack](14-cloud-container/08-supply-chain-dependency-attack.md) — Critical
- [Cross-tenant confused deputy](14-cloud-container/09-cross-tenant-confused-deputy.md) — High
- [Cloud logging tampering](14-cloud-container/10-cloud-logging-tampering.md) — High
- [Public snapshots and machine images](14-cloud-container/11-public-snapshots-and-machine-images.md) — High
- [Kubernetes RBAC escalation](14-cloud-container/12-kubernetes-rbac-escalation.md) — High
- [CI/CD OIDC trust misconfiguration](14-cloud-container/13-ci-cd-oidc-trust-misconfiguration.md) — High
- [Cloud ransomware](14-cloud-container/14-cloud-ransomware.md) — Critical
- [Cloud resource hijacking](14-cloud-container/15-cloud-resource-hijacking.md) — High
- [Exposed infrastructure-as-code state](14-cloud-container/16-exposed-infrastructure-as-code-state.md) — High
- [IAM privilege escalation paths](14-cloud-container/17-iam-privilege-escalation-paths.md) — Critical
- [Cross-account role trust misconfiguration](14-cloud-container/18-cross-account-role-trust-misconfiguration.md) — High
- [Long-lived access key compromise](14-cloud-container/19-long-lived-access-key-compromise.md) — High
- [Root and console account takeover](14-cloud-container/20-root-and-console-account-takeover.md) — Critical
- [Cloud identity federation trust abuse](14-cloud-container/21-cloud-identity-federation-trust-abuse.md) — Critical
- [Managed identity and service account token theft](14-cloud-container/22-managed-identity-and-service-account-token-theft.md) — High
- [Cloud persistence mechanisms](14-cloud-container/23-cloud-persistence-mechanisms.md) — High
- [Publicly accessible managed databases](14-cloud-container/24-publicly-accessible-managed-databases.md) — High
- [Overly permissive security groups and firewall rules](14-cloud-container/25-overly-permissive-security-groups-and-firewall-rules.md) — High
- [KMS key policy and encryption misconfiguration](14-cloud-container/26-kms-key-policy-and-encryption-misconfiguration.md) — High
- [Presigned URL and SAS token abuse](14-cloud-container/27-presigned-url-and-sas-token-abuse.md) — High
- [Unauthenticated API gateways and function URLs](14-cloud-container/28-unauthenticated-api-gateways-and-function-urls.md) — High
- [Message queue and pub-sub exposure](14-cloud-container/29-message-queue-and-pub-sub-exposure.md) — High
- [Kubernetes API server and kubelet exposure](14-cloud-container/30-kubernetes-api-server-and-kubelet-exposure.md) — Critical
- [Kubernetes secrets exposure](14-cloud-container/31-kubernetes-secrets-exposure.md) — High
- [Kubernetes workload identity misconfiguration](14-cloud-container/32-kubernetes-workload-identity-misconfiguration.md) — High
- [Missing east-west segmentation in clusters and service meshes](14-cloud-container/33-missing-east-west-segmentation-in-clusters-and-service-meshe.md) — High
- [Disabling cloud security services and unused-region abuse](14-cloud-container/34-disabling-cloud-security-services-and-unused-region-abuse.md) — High
- [Cloud application and service principal credential abuse](14-cloud-container/35-cloud-application-and-service-principal-credential-abuse.md) — High
- [Malicious community machine images and marketplace templates](14-cloud-container/36-malicious-community-machine-images-and-marketplace-templates.md) — High
- [VPC peering and private endpoint over-exposure](14-cloud-container/37-vpc-peering-and-private-endpoint-over-exposure.md) — High
- [Cloud organization guardrail gaps (SCP and org policy)](14-cloud-container/38-cloud-organization-guardrail-gaps-scp-and-org-policy.md) — High
- [Shadow resources and predictable bucket name squatting](14-cloud-container/39-shadow-resources-and-predictable-bucket-name-squatting.md) — High
- [Cloud administration command and run command abuse](14-cloud-container/40-cloud-administration-command-and-run-command-abuse.md) — High
- [Unauthenticated identity pools and client credential vending](14-cloud-container/41-unauthenticated-identity-pools-and-client-credential-vending.md) — High
- [Cloud data warehouse account compromise](14-cloud-container/42-cloud-data-warehouse-account-compromise.md) — High

### 15. Cryptography & data

- [Weak cipher / crypto](15-cryptography-data/01-weak-cipher-crypto.md) — High
- [Hardcoded secrets](15-cryptography-data/02-hardcoded-secrets.md) — High
- [Padding oracle](15-cryptography-data/03-padding-oracle.md) — High
- [Hash cracking](15-cryptography-data/04-hash-cracking.md) — High
- [TLS downgrade](15-cryptography-data/05-tls-downgrade.md) — High
- [Replay attack](15-cryptography-data/06-replay-attack.md) — Medium
- [Data exfiltration](15-cryptography-data/07-data-exfiltration.md) — Critical
- [Weak random number generation](15-cryptography-data/08-weak-random-number-generation.md) — High
- [Certificate validation flaws](15-cryptography-data/09-certificate-validation-flaws.md) — High
- [Key management failures](15-cryptography-data/10-key-management-failures.md) — Critical
- [Nonce reuse](15-cryptography-data/11-nonce-reuse.md) — High
- [Timing attacks on crypto comparisons](15-cryptography-data/12-timing-attacks-on-crypto-comparisons.md) — Medium
- [Hash length extension](15-cryptography-data/13-hash-length-extension.md) — High
- [Hash collision attacks (MD5, SHA-1)](15-cryptography-data/14-hash-collision-attacks-md5-sha-1.md) — High

### 16. Denial of service & abuse

- [Slowloris (slow DoS)](16-denial-of-service/01-slowloris-slow-dos.md) — Medium
- [ReDoS (regular-expression DoS)](16-denial-of-service/02-redos-regular-expression-dos.md) — Medium
- [Resource exhaustion](16-denial-of-service/03-resource-exhaustion.md) — High
- [Enumeration / rate-limit abuse](16-denial-of-service/04-enumeration-rate-limit-abuse.md) — Medium
- [HTTP application-layer flood](16-denial-of-service/05-http-application-layer-flood.md) — High
- [HTTP/2 rapid reset](16-denial-of-service/06-http-2-rapid-reset.md) — High
- [XML bomb (billion laughs)](16-denial-of-service/07-xml-bomb-billion-laughs.md) — Medium
- [Zip bomb and decompression bomb](16-denial-of-service/08-zip-bomb-and-decompression-bomb.md) — Medium
- [Hash-collision DoS](16-denial-of-service/09-hash-collision-dos.md) — Medium
- [DNS water torture](16-denial-of-service/10-dns-water-torture.md) — High
- [Account lockout DoS](16-denial-of-service/11-account-lockout-dos.md) — Medium
- [Legacy packet attacks (ping of death, teardrop)](16-denial-of-service/12-legacy-packet-attacks-ping-of-death-teardrop.md) — Low

### 17. Other common

- [Local privilege escalation](17-other/01-local-privilege-escalation.md) — High
- [Malicious package / typosquatting](17-other/02-malicious-package-typosquatting.md) — High
- [Insider threat](17-other/03-insider-threat.md) — High
- [API key / token abuse](17-other/04-api-key-token-abuse.md) — High
- [Application race condition (TOCTOU)](17-other/05-application-race-condition-toctou.md) — High
- [Email spoofing](17-other/06-email-spoofing.md) — High
- [Security logging and monitoring failures](17-other/07-security-logging-and-monitoring-failures.md) — High
- [Security misconfiguration](17-other/08-security-misconfiguration.md) — High
- [Use of components with known vulnerabilities](17-other/09-use-of-components-with-known-vulnerabilities.md) — High
- [Unsafe software update and patching gaps](17-other/10-unsafe-software-update-and-patching-gaps.md) — High
- [Shadow admin and orphaned accounts](17-other/11-shadow-admin-and-orphaned-accounts.md) — High

### 18. Active Directory & identity infrastructure

- [AS-REP roasting](18-active-directory-identity/01-as-rep-roasting.md) — High
- [DCSync](18-active-directory-identity/02-dcsync.md) — Critical
- [DCShadow](18-active-directory-identity/03-dcshadow.md) — Critical
- [Golden ticket forgery](18-active-directory-identity/04-golden-ticket-forgery.md) — Critical
- [Silver ticket forgery](18-active-directory-identity/05-silver-ticket-forgery.md) — High
- [Pass-the-ticket](18-active-directory-identity/06-pass-the-ticket.md) — High
- [LLMNR / NBT-NS / mDNS poisoning](18-active-directory-identity/07-llmnr-nbt-ns-mdns-poisoning.md) — High
- [AD CS certificate template abuse](18-active-directory-identity/08-ad-cs-certificate-template-abuse.md) — Critical
- [Kerberos delegation abuse](18-active-directory-identity/09-kerberos-delegation-abuse.md) — Critical
- [Shadow credentials](18-active-directory-identity/10-shadow-credentials.md) — High
- [GPO abuse](18-active-directory-identity/11-gpo-abuse.md) — Critical
- [Golden SAML](18-active-directory-identity/12-golden-saml.md) — Critical
- [Primary refresh token and cloud token theft](18-active-directory-identity/13-primary-refresh-token-and-cloud-token-theft.md) — High
- [ACL / DACL abuse in AD](18-active-directory-identity/14-acl-dacl-abuse-in-ad.md) — Critical

### 19. API security

- [Broken object level authorization (BOLA)](19-api-security/01-broken-object-level-authorization-bola.md) — Critical
- [Broken function level authorization (BFLA)](19-api-security/02-broken-function-level-authorization-bfla.md) — High
- [Mass assignment](19-api-security/03-mass-assignment.md) — High
- [Excessive data exposure](19-api-security/04-excessive-data-exposure.md) — High
- [Unrestricted resource consumption](19-api-security/05-unrestricted-resource-consumption.md) — High
- [GraphQL abuse (introspection, batching, depth)](19-api-security/06-graphql-abuse-introspection-batching-depth.md) — High
- [Shadow and zombie APIs](19-api-security/07-shadow-and-zombie-apis.md) — High
- [Unsafe consumption of third-party APIs](19-api-security/08-unsafe-consumption-of-third-party-apis.md) — High
- [Webhook spoofing and abuse](19-api-security/09-webhook-spoofing-and-abuse.md) — High
- [API key leakage in clients](19-api-security/10-api-key-leakage-in-clients.md) — High
- [gRPC and Protobuf API exposure](19-api-security/11-grpc-and-protobuf-api-exposure.md) — High
- [Broken service-to-service authentication and gateway bypass](19-api-security/12-broken-service-to-service-authentication-and-gateway-bypass.md) — Critical
- [Server-side parameter pollution and internal API path traversal](19-api-security/13-server-side-parameter-pollution-and-internal-api-path-traversal.md) — High
- [ORM filter injection and query-parameter data leaks](19-api-security/14-orm-filter-injection-and-query-parameter-data-leaks.md) — High
- [JSON parser differentials and schema validation gaps](19-api-security/15-json-parser-differentials-and-schema-validation-gaps.md) — Medium
- [HTTP method override and verb tampering](19-api-security/16-http-method-override-and-verb-tampering.md) — Medium
- [Real-time and subscription API authorization gaps](19-api-security/17-realtime-and-subscription-api-authorization-gaps.md) — High

### 20. Mobile applications

- [Insecure local data storage](20-mobile/01-insecure-local-data-storage.md) — High
- [Insecure network communication and missing pinning](20-mobile/02-insecure-network-communication-and-missing-pinning.md) — High
- [App reverse engineering and repackaging](20-mobile/03-app-reverse-engineering-and-repackaging.md) — Medium
- [Insecure deep links and intents](20-mobile/04-insecure-deep-links-and-intents.md) — High
- [Exported Android components](20-mobile/05-exported-android-components.md) — High
- [WebView vulnerabilities](20-mobile/06-webview-vulnerabilities.md) — High
- [Overlay and accessibility-service malware](20-mobile/07-overlay-and-accessibility-service-malware.md) — High
- [Insecure biometric and local authentication](20-mobile/08-insecure-biometric-and-local-authentication.md) — High
- [Runtime tampering and hooking](20-mobile/09-runtime-tampering-and-hooking.md) — Medium
- [Mobile device management gaps](20-mobile/10-mobile-device-management-gaps.md) — High

### 21. AI, ML & LLM systems

- [Direct prompt injection](21-ai-ml-llm/01-direct-prompt-injection.md) — High
- [Indirect prompt injection](21-ai-ml-llm/02-indirect-prompt-injection.md) — High
- [Training data poisoning](21-ai-ml-llm/03-training-data-poisoning.md) — High
- [Model theft and extraction](21-ai-ml-llm/04-model-theft-and-extraction.md) — High
- [Membership inference and training data extraction](21-ai-ml-llm/05-membership-inference-and-training-data-extraction.md) — High
- [Adversarial examples and model evasion](21-ai-ml-llm/06-adversarial-examples-and-model-evasion.md) — High
- [Insecure LLM output handling](21-ai-ml-llm/07-insecure-llm-output-handling.md) — High
- [Excessive agency in AI agents](21-ai-ml-llm/08-excessive-agency-in-ai-agents.md) — High
- [Sensitive information disclosure via LLMs](21-ai-ml-llm/09-sensitive-information-disclosure-via-llms.md) — High
- [Malicious model files and ML supply chain](21-ai-ml-llm/10-malicious-model-files-and-ml-supply-chain.md) — Critical
- [Retrieval (RAG) data poisoning](21-ai-ml-llm/11-retrieval-rag-data-poisoning.md) — High
- [AI-generated content abuse and deepfakes](21-ai-ml-llm/12-ai-generated-content-abuse-and-deepfakes.md) — High
- [Jailbreaking and guardrail bypass](21-ai-ml-llm/13-jailbreaking-and-guardrail-bypass.md) — High
- [System prompt leakage](21-ai-ml-llm/14-system-prompt-leakage.md) — Medium
- [Tool and MCP server poisoning](21-ai-ml-llm/15-tool-and-mcp-server-poisoning.md) — High
- [Agent memory poisoning](21-ai-ml-llm/16-agent-memory-poisoning.md) — High
- [Multi-agent and agent-to-agent trust attacks](21-ai-ml-llm/17-multi-agent-and-agent-to-agent-trust-attacks.md) — High
- [Model denial of service and denial of wallet](21-ai-ml-llm/18-model-denial-of-service-and-denial-of-wallet.md) — Medium
- [Backdoored and trojaned models](21-ai-ml-llm/19-backdoored-and-trojaned-models.md) — High
- [Fine-tuning abuse and safety alignment removal](21-ai-ml-llm/20-fine-tuning-abuse-and-safety-alignment-removal.md) — High
- [Model inversion and attribute inference](21-ai-ml-llm/21-model-inversion-and-attribute-inference.md) — Medium
- [Embedding inversion and vector database leakage](21-ai-ml-llm/22-embedding-inversion-and-vector-database-leakage.md) — High
- [Hallucinated package names (slopsquatting)](21-ai-ml-llm/23-hallucinated-package-names-slopsquatting.md) — High
- [Overreliance and AI misinformation](21-ai-ml-llm/24-overreliance-and-ai-misinformation.md) — Medium
- [Multimodal prompt injection](21-ai-ml-llm/25-multimodal-prompt-injection.md) — High
- [Shadow AI and data leakage to public AI tools](21-ai-ml-llm/26-shadow-ai-and-data-leakage-to-public-ai-tools.md) — High
- [Insecure AI-generated code and coding assistant risks](21-ai-ml-llm/27-insecure-ai-generated-code-and-coding-assistant-risks.md) — High
- [Federated learning poisoning](21-ai-ml-llm/28-federated-learning-poisoning.md) — High
- [LLMjacking and stolen AI API credentials](21-ai-ml-llm/29-llmjacking-and-stolen-ai-api-credentials.md) — High
- [Cross-session and cross-tenant context leakage](21-ai-ml-llm/30-cross-session-and-cross-tenant-context-leakage.md) — High
- [Agent goal hijacking and plan manipulation](21-ai-ml-llm/31-agent-goal-hijacking-and-plan-manipulation.md) — High
- [Tool misuse and tool-argument injection](21-ai-ml-llm/32-tool-misuse-and-tool-argument-injection.md) — High
- [AI agent identity and privilege abuse](21-ai-ml-llm/33-ai-agent-identity-and-privilege-abuse.md) — High
- [Unexpected code execution and sandbox escape in AI agents](21-ai-ml-llm/34-unexpected-code-execution-and-sandbox-escape-in-ai-agents.md) — Critical
- [Cascading failures and runaway loops in agentic systems](21-ai-ml-llm/35-cascading-failures-and-runaway-loops-in-agentic-systems.md) — High
- [Rogue and misaligned agents and reward hacking](21-ai-ml-llm/36-rogue-and-misaligned-agents-and-reward-hacking.md) — High
- [Human-agent trust exploitation and approval fatigue](21-ai-ml-llm/37-human-agent-trust-exploitation-and-approval-fatigue.md) — High
- [Agent configuration and instruction-file tampering](21-ai-ml-llm/38-agent-configuration-and-instruction-file-tampering.md) — High
- [MCP protocol, transport and authorization weaknesses](21-ai-ml-llm/39-mcp-protocol-transport-and-authorization-weaknesses.md) — High
- [Agent repudiation and monitoring tampering](21-ai-ml-llm/40-agent-repudiation-and-monitoring-tampering.md) — Medium
- [Data exfiltration through LLM output rendering and links](21-ai-ml-llm/41-data-exfiltration-through-llm-output-rendering-and-links.md) — High
- [Invisible-character and steganographic prompt injection](21-ai-ml-llm/42-invisible-character-and-steganographic-prompt-injection.md) — High
- [Many-shot jailbreaking and long-context manipulation](21-ai-ml-llm/43-many-shot-jailbreaking-and-long-context-manipulation.md) — High
- [Computer-use and AI browser agent attacks](21-ai-ml-llm/44-computer-use-and-ai-browser-agent-attacks.md) — High
- [Voice agent and speech recognition attacks](21-ai-ml-llm/45-voice-agent-and-speech-recognition-attacks.md) — High
- [Manipulation of AI-based security controls and evaluators](21-ai-ml-llm/46-manipulation-of-ai-based-security-controls-and-evaluators.md) — High
- [AI search and recommendation manipulation](21-ai-ml-llm/47-ai-search-and-recommendation-manipulation.md) — Medium
- [Quantization, model conversion and scanner-evasion attacks](21-ai-ml-llm/48-quantization-model-conversion-and-scanner-evasion-attacks.md) — High
- [Inference side channels: token length and timing](21-ai-ml-llm/49-inference-side-channels-token-length-and-timing.md) — Medium
- [Model routing, substitution and downgrade attacks](21-ai-ml-llm/50-model-routing-substitution-and-downgrade-attacks.md) — Medium
- [Watermark and content-provenance tampering](21-ai-ml-llm/51-watermark-and-content-provenance-tampering.md) — Medium
- [Hardware fault and runtime model tampering](21-ai-ml-llm/52-hardware-fault-and-runtime-model-tampering.md) — Medium
- [AI service misuse by threat actors](21-ai-ml-llm/53-ai-service-misuse-by-threat-actors.md) — High

### 22. OT, ICS & SCADA

- [Unauthenticated industrial protocol commands (Modbus, DNP3)](22-ot-ics-scada/01-unauthenticated-industrial-protocol-commands-modbus-dnp3.md) — Critical
- [PLC logic and firmware manipulation](22-ot-ics-scada/02-plc-logic-and-firmware-manipulation.md) — Critical
- [HMI compromise](22-ot-ics-scada/03-hmi-compromise.md) — High
- [IT-to-OT lateral movement](22-ot-ics-scada/04-it-to-ot-lateral-movement.md) — Critical
- [Safety instrumented system attacks](22-ot-ics-scada/05-safety-instrumented-system-attacks.md) — Critical
- [Engineering workstation compromise](22-ot-ics-scada/06-engineering-workstation-compromise.md) — Critical
- [Third-party remote access abuse](22-ot-ics-scada/07-third-party-remote-access-abuse.md) — Critical
- [Historian and data diode bypass](22-ot-ics-scada/08-historian-and-data-diode-bypass.md) — High
- [OT ransomware and wipers](22-ot-ics-scada/09-ot-ransomware-and-wipers.md) — Critical

### 23. Software supply chain & CI/CD

- [Dependency confusion](23-supply-chain-cicd/01-dependency-confusion.md) — High
- [Poisoned pipeline execution](23-supply-chain-cicd/02-poisoned-pipeline-execution.md) — Critical
- [CI/CD secret theft](23-supply-chain-cicd/03-ci-cd-secret-theft.md) — Critical
- [Code signing key compromise](23-supply-chain-cicd/04-code-signing-key-compromise.md) — Critical
- [Compromised software update mechanism](23-supply-chain-cicd/05-compromised-software-update-mechanism.md) — Critical
- [Malicious IDE extensions and plugins](23-supply-chain-cicd/06-malicious-ide-extensions-and-plugins.md) — High
- [Container image and registry poisoning](23-supply-chain-cicd/07-container-image-and-registry-poisoning.md) — High
- [Repository and package takeover (repojacking)](23-supply-chain-cicd/08-repository-and-package-takeover-repojacking.md) — High
- [Compromised build system or artifact tampering](23-supply-chain-cicd/09-compromised-build-system-or-artifact-tampering.md) — Critical
- [Managed service provider (MSP) compromise](23-supply-chain-cicd/10-managed-service-provider-msp-compromise.md) — Critical
- [CI workflow injection via untrusted event data](23-supply-chain-cicd/11-ci-workflow-injection-via-untrusted-event-data.md) — High
- [Third-party CI action and plugin compromise](23-supply-chain-cicd/12-third-party-ci-action-and-plugin-compromise.md) — Critical
- [Self-hosted CI runner compromise](23-supply-chain-cicd/13-self-hosted-ci-runner-compromise.md) — High
- [CI cache and cross-workflow artifact poisoning](23-supply-chain-cicd/14-ci-cache-and-cross-workflow-artifact-poisoning.md) — High
- [Lockfile and manifest integrity gaps](23-supply-chain-cicd/15-lockfile-and-manifest-integrity-gaps.md) — Medium
- [Package publish token abuse and missing trusted publishing](23-supply-chain-cicd/16-package-publish-token-abuse-and-missing-trusted-publishing.md) — High
- [Source control flow control and branch protection bypass](23-supply-chain-cicd/17-source-control-flow-control-and-branch-protection-bypass.md) — High

### 24. Browser & client-side

- [Web skimming (Magecart)](24-browser-client-side/01-web-skimming-magecart.md) — Critical
- [Malicious browser extensions](24-browser-client-side/02-malicious-browser-extensions.md) — High
- [Browser-in-the-browser phishing](24-browser-client-side/03-browser-in-the-browser-phishing.md) — High
- [Reverse tabnabbing](24-browser-client-side/04-reverse-tabnabbing.md) — Medium
- [Cross-site leaks (XS-Leaks)](24-browser-client-side/05-cross-site-leaks-xs-leaks.md) — Medium
- [postMessage abuse](24-browser-client-side/06-postmessage-abuse.md) — High
- [Session cookie theft by infostealers](24-browser-client-side/07-session-cookie-theft-by-infostealers.md) — Critical
- [Third-party script and CDN compromise](24-browser-client-side/08-third-party-script-and-cdn-compromise.md) — High

### 25. DNS, domains & certificates

- [Subdomain takeover](25-dns-domain/01-subdomain-takeover.md) — High
- [Domain and registrar account hijacking](25-dns-domain/02-domain-and-registrar-account-hijacking.md) — Critical
- [Lookalike and typosquatted domains](25-dns-domain/03-lookalike-and-typosquatted-domains.md) — High
- [Dangling DNS records](25-dns-domain/04-dangling-dns-records.md) — High
- [DNS rebinding](25-dns-domain/05-dns-rebinding.md) — High
- [Expired domain reuse](25-dns-domain/06-expired-domain-reuse.md) — High
- [Certificate mis-issuance and rogue certificates](25-dns-domain/07-certificate-mis-issuance-and-rogue-certificates.md) — High
- [DNS zone transfer and data leakage](25-dns-domain/08-dns-zone-transfer-and-data-leakage.md) — Medium

### 26. Virtualization & hypervisor

- [VM escape](26-virtualization/01-vm-escape.md) — Critical
- [Hypervisor management plane compromise (ESXi, vCenter)](26-virtualization/02-hypervisor-management-plane-compromise-esxi-vcenter.md) — Critical
- [Hypervisor ransomware](26-virtualization/03-hypervisor-ransomware.md) — Critical
- [VM snapshot and disk image theft](26-virtualization/04-vm-snapshot-and-disk-image-theft.md) — High
- [Cross-VM side channels](26-virtualization/05-cross-vm-side-channels.md) — Medium
- [Rogue and unmanaged VMs](26-virtualization/06-rogue-and-unmanaged-vms.md) — High
- [Virtual network and vSwitch attacks](26-virtualization/07-virtual-network-and-vswitch-attacks.md) — High

### 27. Physical security

- [Badge cloning](27-physical-security/01-badge-cloning.md) — High
- [Dumpster diving](27-physical-security/02-dumpster-diving.md) — Medium
- [Shoulder surfing](27-physical-security/03-shoulder-surfing.md) — Medium
- [Rogue network implants (drop boxes)](27-physical-security/04-rogue-network-implants-drop-boxes.md) — High
- [Lost or stolen devices](27-physical-security/05-lost-or-stolen-devices.md) — High
- [Physical access control system compromise](27-physical-security/06-physical-access-control-system-compromise.md) — High
- [Lock and door bypass](27-physical-security/07-lock-and-door-bypass.md) — High
- [Unattended unlocked workstations](27-physical-security/08-unattended-unlocked-workstations.md) — Medium

### 28. SaaS & collaboration platforms

- [OAuth illicit consent grant](28-saas-collaboration/01-oauth-illicit-consent-grant.md) — High
- [Malicious mailbox rules and forwarding](28-saas-collaboration/02-malicious-mailbox-rules-and-forwarding.md) — High
- [Public sharing link exposure](28-saas-collaboration/03-public-sharing-link-exposure.md) — High
- [Third-party SaaS integration abuse](28-saas-collaboration/04-third-party-saas-integration-abuse.md) — High
- [Adversary-in-the-middle session theft for SaaS](28-saas-collaboration/05-adversary-in-the-middle-session-theft-for-saas.md) — Critical
- [Chat platform phishing (Teams, Slack)](28-saas-collaboration/06-chat-platform-phishing-teams-slack.md) — High
- [Shadow IT and unsanctioned SaaS](28-saas-collaboration/07-shadow-it-and-unsanctioned-saas.md) — Medium
- [SaaS tenant misconfiguration](28-saas-collaboration/08-saas-tenant-misconfiguration.md) — High

### 29. Business logic & fraud

- [Business logic abuse and price manipulation](29-business-logic-fraud/01-business-logic-abuse-and-price-manipulation.md) — High
- [SIM swap account takeover](29-business-logic-fraud/02-sim-swap-account-takeover.md) — High
- [Card testing and payment fraud](29-business-logic-fraud/03-card-testing-and-payment-fraud.md) — High
- [Promo, coupon and referral abuse](29-business-logic-fraud/04-promo-coupon-and-referral-abuse.md) — Medium
- [Fake account creation and bot sign-ups](29-business-logic-fraud/05-fake-account-creation-and-bot-sign-ups.md) — Medium
- [Scalping and inventory hoarding bots](29-business-logic-fraud/06-scalping-and-inventory-hoarding-bots.md) — Medium
- [Gift card fraud](29-business-logic-fraud/07-gift-card-fraud.md) — High
- [Account takeover via password reset flaws](29-business-logic-fraud/08-account-takeover-via-password-reset-flaws.md) — High

### 30. Privacy & data protection

- [Web scraping and data harvesting](30-privacy-data/01-web-scraping-and-data-harvesting.md) — Medium
- [Re-identification of anonymized data](30-privacy-data/02-re-identification-of-anonymized-data.md) — High
- [Browser fingerprinting and tracking](30-privacy-data/03-browser-fingerprinting-and-tracking.md) — Medium
- [PII leakage in logs and telemetry](30-privacy-data/04-pii-leakage-in-logs-and-telemetry.md) — High
- [Backup and data store exposure](30-privacy-data/05-backup-and-data-store-exposure.md) — Critical
- [Excessive data retention](30-privacy-data/06-excessive-data-retention.md) — Medium
- [Cross-border and third-party data sharing leaks](30-privacy-data/07-cross-border-and-third-party-data-sharing-leaks.md) — High

### 31. Blockchain & Web3

- [Smart contract reentrancy](31-blockchain-web3/01-smart-contract-reentrancy.md) — Critical
- [Oracle manipulation and flash loan attacks](31-blockchain-web3/02-oracle-manipulation-and-flash-loan-attacks.md) — Critical
- [Wallet private key and seed phrase theft](31-blockchain-web3/03-wallet-private-key-and-seed-phrase-theft.md) — Critical
- [Wallet drainer phishing](31-blockchain-web3/04-wallet-drainer-phishing.md) — High
- [Cross-chain bridge compromise](31-blockchain-web3/05-cross-chain-bridge-compromise.md) — Critical
- [Front-running and MEV extraction](31-blockchain-web3/06-front-running-and-mev-extraction.md) — High
- [Smart contract access control flaws](31-blockchain-web3/07-smart-contract-access-control-flaws.md) — Critical

### 32. Kubernetes & container orchestration

- [Privileged and hostPath pod abuse](32-kubernetes/01-privileged-and-hostpath-pod-abuse.md) — Critical
- [Container runtime socket exposure](32-kubernetes/02-container-runtime-socket-exposure.md) — Critical
- [Service account token abuse and automounting](32-kubernetes/03-service-account-token-abuse-and-automounting.md) — High
- [Node compromise and kubelet credential abuse](32-kubernetes/04-node-compromise-and-kubelet-credential-abuse.md) — Critical
- [Admission controller bypass and policy gaps](32-kubernetes/05-admission-controller-bypass-and-policy-gaps.md) — High
- [Malicious or compromised admission webhooks](32-kubernetes/06-malicious-or-compromised-admission-webhooks.md) — Critical
- [etcd compromise and backup exposure](32-kubernetes/07-etcd-compromise-and-backup-exposure.md) — Critical
- [Kubernetes certificate and CSR API abuse](32-kubernetes/08-kubernetes-certificate-and-csr-api-abuse.md) — High
- [Kubernetes dashboard and management UI exposure](32-kubernetes/09-kubernetes-dashboard-and-management-ui-exposure.md) — High
- [Ingress controller vulnerabilities and annotation injection](32-kubernetes/10-ingress-controller-vulnerabilities-and-annotation-injection.md) — Critical
- [Service exposure via NodePort, LoadBalancer and externalIPs](32-kubernetes/11-service-exposure-via-nodeport-loadbalancer-and-externalips.md) — High
- [Cluster DNS spoofing and CoreDNS abuse](32-kubernetes/12-cluster-dns-spoofing-and-coredns-abuse.md) — High
- [Weak namespace multi-tenancy isolation](32-kubernetes/13-weak-namespace-multi-tenancy-isolation.md) — High
- [Resource exhaustion and missing quotas](32-kubernetes/14-resource-exhaustion-and-missing-quotas.md) — Medium
- [Operator and controller over-privilege](32-kubernetes/15-operator-and-controller-over-privilege.md) — High
- [GitOps controller compromise (Argo CD, Flux)](32-kubernetes/16-gitops-controller-compromise-argo-cd-flux.md) — Critical
- [Helm chart and manifest supply chain risks](32-kubernetes/17-helm-chart-and-manifest-supply-chain-risks.md) — High
- [Image pull secret and registry credential exposure](32-kubernetes/18-image-pull-secret-and-registry-credential-exposure.md) — High
- [Kubernetes persistence mechanisms](32-kubernetes/19-kubernetes-persistence-mechanisms.md) — High
- [Malicious workload execution and runtime drift](32-kubernetes/20-malicious-workload-execution-and-runtime-drift.md) — High
- [Ephemeral container, exec and debug abuse](32-kubernetes/21-ephemeral-container-exec-and-debug-abuse.md) — High
- [Kubernetes audit logging gaps](32-kubernetes/22-kubernetes-audit-logging-gaps.md) — High
- [Outdated clusters and unpatched Kubernetes components](32-kubernetes/23-outdated-clusters-and-unpatched-kubernetes-components.md) — High
- [Kubeconfig and cluster credential sprawl](32-kubernetes/24-kubeconfig-and-cluster-credential-sprawl.md) — High
- [Impersonation and authenticating proxy header abuse](32-kubernetes/25-impersonation-and-authenticating-proxy-header-abuse.md) — High
- [Volume subPath and symlink escapes to the node](32-kubernetes/26-volume-subpath-and-symlink-escapes-to-the-node.md) — High
- [API aggregation and extension API server abuse](32-kubernetes/27-api-aggregation-and-extension-api-server-abuse.md) — Medium
