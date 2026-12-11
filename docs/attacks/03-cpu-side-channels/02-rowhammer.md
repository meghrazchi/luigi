# Rowhammer

> **Category:** CPU / microarchitectural side channels · **Part:** Part I — Low-level · **Severity:** High · **Related:** [Spectre / Meltdown](../03-cpu-side-channels/01-spectre-meltdown.md), [Cache timing attacks](../03-cpu-side-channels/03-cache-timing-attacks-flush-reload-prime-probe.md), [Local privilege escalation](../17-other/01-local-privilege-escalation.md), [Container escape](../14-cloud-container/05-container-escape.md), [Chip glitching / fault injection](../04-firmware-hardware/04-chip-glitching-fault-injection.md)
> **Standards:** No CWE, ATT&CK or CAPEC ID is listed here because none could be confirmed as specific to Rowhammer; track DRAM and platform vendor advisories.

## 1. Summary
Rowhammer is a DRAM reliability flaw: repeatedly activating one memory row disturbs physically adjacent
rows and flips bits in them, letting an attacker corrupt memory they cannot write, classically a
page-table entry, to gain privilege. It matters because it is reachable from unprivileged code, from
JavaScript, from GPUs and even over the network. The most important control is buying and enabling
reporting ECC memory with modern refresh protections (TRR on DDR4, on-die ECC plus Refresh Management on
DDR5), combined with keeping untrusted tenants off sensitive memory.

## 2. How the attack works
DRAM cells are packed so densely that rapidly, repeatedly accessing one row can electrically disturb
adjacent rows and flip their bits. An attacker who cannot write to a memory region may still flip bits in
it, for example flipping bits in a page table to gain access to memory they should not have.

Repeatedly activating ("hammering") the same DRAM rows thousands of times within a refresh interval leaks
charge into neighboring rows and flips their bits. Attackers improve reliability by first massaging
physical memory so a target structure, classically a page-table entry, lands in a row adjacent to one
they can hammer, then flip a bit that grants them write access to their own page tables. Variants reach
it from JavaScript in a browser, from the GPU, and over the network via RDMA (Throwhammer), and
one-location and many-sided hammering defeat some early mitigations such as basic TRR.

## 3. Attack and defense diagram
```mermaid
flowchart TD
    A1["Unprivileged code, JS, GPU or RDMA access"] --> A2["Learn physical layout and massage memory"]
    A2 --> A3["Place target structure next to aggressor row"]
    A3 --> A4["Hammer aggressor rows within refresh window"]
    A4 --> A5["Bit flips in victim row"]
    A5 --> A6["Corrupted page table grants privilege"]
    C1["Dedicated hosts, no cross-tenant page sharing"] -.blocks.-> A1
    C2["pagemap PFNs restricted, KSM disabled"] -.blocks.-> A2
    C3["TRR, DDR5 RFM, double refresh rate"] -.blocks.-> A4
    C4["ECC with scrubbing corrects or detects flips"] -.blocks.-> A5
    D1["Detect: EDAC CE bursts, WHEA, BMC memory events"] -.monitors.-> A5
```

## 4. Threat model
- **Preconditions:** attacker can run code that issues high-rate memory accesses (native, JIT/JS, GPU
  shader, or RDMA network access) on a host with susceptible DRAM; ideally can learn or influence physical
  address placement; mitigations (ECC, TRR/RFM, higher refresh) absent or bypassable.
- **Assets at risk / impact:** kernel page tables and other integrity-critical structures, co-tenant VM
  memory, cryptographic keys (faults can also enable key recovery). Impact: privilege escalation, sandbox or
  VM escape, data corruption, denial of service.
- **Affected environments:** DDR3/DDR4/LPDDR4 and some DDR5 modules; desktops and laptops without ECC are most
  exposed; multi-tenant hypervisors and clouds; mobile devices; RDMA-enabled clusters.

## 5. Defensive controls
| Layer | Control | Type | Priority |
|---|---|---|---|
| Hardware | ECC DIMMs (DDR4 with TRR, DDR5 on-die ECC + RFM) | Prevent | P1 |
| Firmware | ECC, Patrol Scrub and Demand Scrub enabled; OEM Rowhammer BIOS updates | Prevent | P1 |
| Firmware | Double refresh rate on hosts running untrusted tenants | Prevent | P2 |
| OS | Restrict `/proc/<pid>/pagemap` PFNs to `CAP_SYS_ADMIN`; disable KSM | Prevent | P2 |
| Hypervisor/cloud | No cross-tenant page sharing; dedicated hosts for high-value workloads | Prevent | P2 |
| Network | Restrict RDMA exposure to trusted clients | Prevent | P3 |
| Monitoring | EDAC/rasdaemon CE logging, BMC and WHEA memory error alerts | Detect | P1 |
| Operations | DIMM replacement and host quarantine procedure | Respond | P2 |

## 6. Implementation plan
### Phase 1 — Assess
- Inventory memory type and ECC status: `dmidecode -t memory` (look at `Error Correction Type`, `Type`,
  `Part Number`) and via Redfish `Memory` resources from the BMC.
- Export BIOS settings (Redfish `Bios` attributes or vendor tools) and record ECC, patrol scrub and refresh
  settings; attribute names are vendor-specific.
- Identify hosts with untrusted code: hypervisors, shared CI runners, browser-heavy VDI, RDMA clusters.
- Check whether KSM is active (`cat /sys/kernel/mm/ksm/run`) and whether EDAC drivers are loaded.

### Phase 2 — Implement
1. **Procurement standard.** Require server platforms with ECC DIMMs (DDR4 with TRR, or DDR5 with on-die ECC
   plus Refresh Management/RFM); reject non-ECC builds for servers.
2. **BIOS configuration.** Enable ECC and any "Patrol Scrub" and "Demand Scrub" options. Where firmware
   exposes it, set the DRAM refresh interval to 2x ("double refresh rate") on hosts running untrusted
   tenants. Apply OEM BIOS updates that ship Rowhammer mitigations. Capture these in the platform baseline
   (Redfish `Bios` resource) so drift is detectable.
3. **Error reporting on Linux.** Install `rasdaemon` (or `edac-utils`) and load the platform EDAC driver so
   corrected errors are logged, not just silently corrected:
   ```bash
   apt-get install -y rasdaemon        # or: dnf install -y rasdaemon
   systemctl enable --now rasdaemon
   ras-mc-ctl --status                 # EDAC drivers loaded?
   ras-mc-ctl --summary                # per-DIMM error counts
   ```
4. **Reduce memory-layout control.** Keep `/proc/<pid>/pagemap` physical frame numbers restricted to
   `CAP_SYS_ADMIN` (default in modern kernels) and disable KSM on multi-tenant hosts:
   ```bash
   echo 0 > /sys/kernel/mm/ksm/run
   # persist via a systemd unit or tmpfiles.d entry:
   # w /sys/kernel/mm/ksm/run - - - - 0
   ```
5. **Hypervisors and cloud.** Avoid sharing physical memory pages across tenants (no inter-VM page sharing)
   and use dedicated hosts for high-value workloads.
6. **Network exposure.** Limit RDMA interfaces to trusted cluster networks; do not expose RDMA to untrusted
   clients.
7. **Windows.** Ensure WHEA corrected-error events are forwarded (System log, provider
   `Microsoft-Windows-WHEA-Logger`) to the SIEM.

### Phase 3 — Roll out
- **Pilot:** enable double refresh and scrubbing on a test pool; measure memory latency and power, since
  higher refresh costs a little performance.
- **Broad:** roll BIOS baselines via the BMC/Redfish tooling in maintenance windows; schedule reboots.
- **Enforce:** fail compliance for servers without ECC or with EDAC not loaded; make dedicated hosts the
  default placement for regulated workloads.
- **Rollback:** keep previous BIOS profile exported; refresh-rate changes are reversible in firmware.

### Owners and effort
| Task | Owner role | Effort |
|---|---|---|
| ECC/DDR5 procurement standard | Infrastructure architecture / procurement | S |
| BIOS baseline (ECC, scrub, refresh) | Hardware operations | M |
| rasdaemon/EDAC deployment | Linux platform team | S |
| KSM and page-sharing policy | Virtualization team | S |
| Memory-error alerting | SecOps / SRE | S |

## 7. Verification and testing
- `dmidecode -t memory | grep 'Error Correction Type'` reports "Single-bit ECC" or "Multi-bit ECC".
- `ras-mc-ctl --status` or `edac-util -s` shows EDAC drivers loaded.
- `cat /sys/kernel/mm/ksm/run` returns `0` on multi-tenant hosts.
- As an unprivileged user, read a few entries from `/proc/self/pagemap` and confirm PFN fields are zeroed.
- BIOS settings match the baseline captured via Redfish; diff exports in CI.
- Memory testing with vendor diagnostics or an authorized, in-scope Rowhammer susceptibility test on
  lab hardware only, to qualify new DIMM models before purchase.

## 8. Detection and monitoring
- **Log sources:** dmesg/journald `EDAC MCx: ... CE` messages, `ras-mc-ctl --errors`, BMC/iDRAC/iLO System
  Event Log memory events, Windows System log WHEA-Logger corrected memory error events.
- **Signals:** a sudden cluster of corrected errors on one host, DIMM or row; uncorrectable errors; errors
  concentrated on hosts with untrusted workloads.

```spl
index=linux sourcetype=syslog "EDAC" "CE"
| rex "EDAC (?<mc>MC\d+).*?(?<dimm>DIMM[^\s:]*|csrow\d+)"
| bin _time span=10m
| stats count by _time host mc dimm
| where count >= 10
```

- **Expected false positives:** aging or failing DIMMs produce steady CE counts; baseline per host and alert
  on rate change. Thermal events and BIOS updates can also cause bursts.

## 9. Incident response playbook
1. **Triage:** correlate the CE burst with workloads scheduled on the host at the time; check for
   uncorrectable errors, kernel oopses, or unexpected privilege changes.
2. **Contain:** drain the host (stop scheduling, live-migrate tenants); isolate the suspect tenant or job.
3. **Eradicate:** run vendor memory diagnostics; replace affected DIMMs; apply BIOS Rowhammer updates and
   double refresh.
4. **Recover:** if integrity compromise is plausible, rebuild the host OS and rotate secrets that lived in
   its memory; return to the pool only after a clean burn-in.
5. **Lessons learned:** review DIMM vendor/model susceptibility, update procurement and placement policy.

## 10. Implementation checklist
- [ ] Server procurement standard requires ECC (DDR4 TRR or DDR5 on-die ECC + RFM)
- [ ] ECC, Patrol Scrub and Demand Scrub enabled and baselined
- [ ] Double refresh rate enabled on hosts running untrusted tenants
- [ ] OEM BIOS updates with Rowhammer mitigations applied
- [ ] `rasdaemon`/EDAC installed and loaded on all Linux servers
- [ ] KSM disabled on multi-tenant hosts; no inter-VM page sharing
- [ ] pagemap PFN access restricted (verified unprivileged)
- [ ] Dedicated hosts for high-value workloads
- [ ] EDAC, BMC and WHEA memory events alerting in SIEM
- [ ] DIMM replacement and host quarantine runbook documented

## 11. References
- Linux kernel documentation: "EDAC" (admin-guide/ras) and `/proc/<pid>/pagemap` documentation
- rasdaemon project documentation
- JEDEC DDR5 standard (Refresh Management) and DDR4 TRR vendor notes
- DMTF Redfish specification (Memory and Bios resources)
- Microsoft documentation on Windows Hardware Error Architecture (WHEA)
- Server OEM memory RAS and BIOS hardening guides
