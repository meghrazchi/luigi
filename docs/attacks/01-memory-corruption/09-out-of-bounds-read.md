# Out-of-bounds read

> **Category:** Memory corruption · **Part:** Part I — Low-level · **Severity:** High · **Related:** [Heap overflow](02-heap-overflow.md), [Uninitialized memory use](10-uninitialized-memory-use.md), [Defeating ASLR with info leaks](../02-exploitation-techniques/03-defeating-aslr-with-info-leaks.md), [Format string](05-format-string.md)
> **Standards:** CWE-125 (Out-of-bounds Read) · CWE-126 (Buffer Over-read) · CAPEC-540 · MITRE ATT&CK T1005 / T1212

## 1. Summary
An out-of-bounds read returns adjacent memory to the attacker because an index or length is attacker-influenced and unchecked — the engine of most information leaks, as Heartbleed showed by returning up to 64 KB of adjacent server memory per request. Even with no write primitive, a reliable OOB read defeats ASLR and extracts secrets, so it is treated as seriously as a write. The core control is bounds-checking every length read from input against the bytes actually received, backed by memory-safe parsers and ASan fuzzing.

## 2. How the attack works
Code reads past the end (or before the start) of a buffer because an index or length is attacker-influenced and unchecked. Instead of crashing, the read returns adjacent memory to the attacker.

Out-of-bounds reads are the engine of most information leaks — Heartbleed returned up to 64 KB of adjacent server memory (private keys, session tokens) per request from a single missing length check. Even with no write primitive, a reliable OOB read defeats ASLR and extracts secrets, which is why it is treated as seriously as a write in a modern exploit chain.

## 3. Attack and defense diagram
```mermaid
flowchart TD
  A["Attacker sends declared length > actual payload"] --> B["Missing length check"]
  B --> C["Read runs past buffer end"]
  C --> D["Adjacent memory returned to attacker"]
  D --> E["Secrets leaked; ASLR defeated"]

  K1["Validate declared vs received length"] -. blocks .-> B
  K2["Memory-safe / generated parsers"] -. blocks .-> C
  K3["Bounds-checked containers; FORTIFY_SOURCE"] -. blocks .-> C
  K4["Zero and scrub response buffers"] -. blocks .-> D
  K5["HARDENED_USERCOPY (kernel)"] -. blocks .-> D
  DET["ASan over-read; IDS length-mismatch rule"] -. detects .-> C
```

## 4. Threat model
- **Preconditions:** A length or index field taken from input and used to read without validation against the data actually received.
- **Assets at risk / impact:** Disclosure of private keys, session tokens, pointers (defeating ASLR), and other adjacent secrets.
- **Affected environments:** Protocol and file parsers in C/C++, and kernel paths copying to userspace.

## 5. Defensive controls
| Layer | Control | Type | Priority |
|---|---|---|---|
| Code | Validate declared length vs received bytes | Prevent | P1 |
| Code | Memory-safe / generated parsers (Rust, Kaitai, protobuf) | Prevent | P1 |
| Compiler | Bounds-checked containers, FORTIFY_SOURCE=3, `-fsanitize=bounds` | Prevent/Detect | P2 |
| Kernel | `CONFIG_HARDENED_USERCOPY`, `CONFIG_FORTIFY_SOURCE` | Prevent | P1 |
| Code | `calloc` response buffers; `explicit_bzero` secrets | Prevent | P2 |
| CI | Continuous ASan fuzzing of every parser | Detect | P1 |
| Network | IDS length-mismatch signatures | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess
Find parsers that use a length field from input before validating it against received bytes. Audit kernel config for `HARDENED_USERCOPY`/`FORTIFY_SOURCE`. Confirm fuzz targets exist per parser.

### Phase 2 — Implement
1. Parsers must check every length field they read from input against the number of bytes actually received before using it (the missing check behind Heartbleed). Generated or memory-safe parsers (Rust, Kaitai, protobuf) are a better choice than hand-written C.
2. Turn on bounds-checked containers and reads: `std::span`/`.at()`, `-D_GLIBCXX_ASSERTIONS` or libc++ hardening mode, `-D_FORTIFY_SOURCE=3`, and Clang `-fsanitize=bounds` where the cost is acceptable.
3. Linux kernel: `CONFIG_HARDENED_USERCOPY=y` and `CONFIG_FORTIFY_SOURCE=y` stop copies of kernel memory to userspace that run past object bounds.
4. Allocate response buffers with `calloc`, copy exactly the validated length, and `explicit_bzero` secrets once they are used.
5. Run continuous fuzzing (OSS-Fuzz/ClusterFuzzLite) with ASan on every protocol and file parser.

```c
if (hdr->payload_len > rec_len - sizeof *hdr)   /* declared vs. received */
    return ERR_MALFORMED;
memcpy(out, rec + sizeof *hdr, hdr->payload_len);
```

### Phase 3 — Roll out
Add the declared-vs-received check to high-value parsers first (TLS, auth, file formats). Enable kernel hardening on a canary fleet. Broaden FORTIFY/bounds checks where overhead is acceptable. Rollback: lower FORTIFY level or drop `-fsanitize=bounds` in hot paths while keeping the explicit length checks (which have negligible cost).

### Owners and effort
| Task | Owner role | Effort |
|---|---|---|
| Add length validation to parsers | App developers | M |
| Migrate hot parsers to memory-safe generators | App developers | L |
| Kernel HARDENED_USERCOPY/FORTIFY | Platform/kernel eng | S |
| ASan fuzz targets per parser | DevSecOps | M |

## 7. Verification and testing
`checksec` shows the binary as Fortified, the kernel config has `CONFIG_HARDENED_USERCOPY=y`, and fuzz targets for each parser appear in the CI dashboard. Add unit tests where declared length exceeds received bytes and assert rejection. Authorized fuzzing under ASan proves over-reads are caught.

## 8. Detection and monitoring
ASan `heap-buffer-overflow ... READ of size` in testing. In production, the kernel logs `usercopy: Kernel memory exposure attempt detected` in dmesg. On the network, IDS signatures (Suricata/Snort) flag protocol messages whose declared length is larger than the payload, as with the published Heartbleed rules.

```
# Suricata (concept): TLS heartbeat length exceeds record
alert tls any any -> any any (msg:"Possible heartbeat over-read";
  flow:established; content:"|18 03|"; detection logic on declared vs actual length; sid:1000001;)
```
Expected false positives: malformed-but-benign traffic; correlate with response size anomalies.

## 9. Incident response playbook
1. **Triage:** Capture the ASan report, kernel `usercopy` log, or IDS alert; identify the parser and field.
2. **Contain:** Block the malformed request pattern; rotate any secrets that may have been exposed.
3. **Eradicate:** Add the length check; rebuild with FORTIFY; patch the kernel if applicable.
4. **Recover:** Deploy; re-key leaked credentials; verify with the length unit test.
5. **Lessons learned:** Add the over-read case to the fuzz corpus; audit sibling parsers.

## 10. Implementation checklist
- [ ] Every input length field validated against received bytes
- [ ] High-value parsers use memory-safe generators
- [ ] FORTIFY_SOURCE=3 and bounds-checked containers enabled
- [ ] Kernel `HARDENED_USERCOPY` + `FORTIFY_SOURCE` set
- [ ] Response buffers `calloc`'d; secrets `explicit_bzero`'d
- [ ] ASan fuzz target per protocol/file parser
- [ ] IDS length-mismatch signatures deployed
- [ ] Kernel `usercopy` and ASan over-read alerts in SIEM

## 11. References
- CWE-125; Heartbleed (CVE-2014-0160) advisory
- OWASP Cheat Sheet: Input Validation
- Linux KSPP: `HARDENED_USERCOPY`, `FORTIFY_SOURCE`
- Kaitai Struct and protobuf parser-generation docs
- LLVM AddressSanitizer documentation
- NIST SP 800-53 SI-10, SI-16
