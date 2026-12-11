# Heap spraying

> **Category:** Memory corruption · **Part:** Part I — Low-level · **Severity:** High · **Related:** [Use-after-free (UAF)](../01-memory-corruption/03-use-after-free-uaf.md), [Type confusion](../01-memory-corruption/08-type-confusion.md), [Heap grooming / feng shui](../02-exploitation-techniques/06-heap-grooming-feng-shui.md), [Defeating ASLR with info leaks](../02-exploitation-techniques/03-defeating-aslr-with-info-leaks.md), [Watering hole](../12-social-engineering/09-watering-hole.md), [Macro / document malware](../11-malware-endpoint/12-macro-document-malware.md)
> **Standards:** MITRE ATT&CK T1203

## 1. Summary

Heap spraying is an exploitation-support technique in which attacker-controlled content (usually script in a browser, document reader or other scriptable host) fills large parts of the heap with copies of the same data, so that a separate memory-corruption bug is more likely to land on attacker-chosen bytes at a predictable address. It is not a vulnerability by itself, but it made many use-after-free and type-confusion bugs reliably exploitable, especially through drive-by downloads and malicious documents. The control that matters most is removing the predictability it depends on: high-entropy 64-bit ASLR, DEP/NX and modern hardened allocators, combined with fast patching of the underlying bugs and disabling unnecessary scripting surfaces.

## 2. How the attack works

The attacker needs a memory-corruption bug that makes the program read or jump to an address they cannot precisely predict. Spraying many identical blocks raises the chance that this address contains attacker data.

In depth:
- **Scripted allocation.** JavaScript in browsers or PDF readers, ActionScript in legacy Flash, and scripting in Office documents let content allocate large numbers of strings, arrays or objects of controlled content and size.
- **Predictable placement.** On 32-bit processes with weak randomization, large allocations tended to land at similar addresses across runs, so filling hundreds of megabytes covered "well-known" addresses.
- **Pairing with a bug.** A use-after-free, type confusion or vtable corruption is then triggered so that a pointer is read from or redirected to a sprayed region.
- **JIT spraying.** A variant used JIT compilers to produce executable pages containing attacker-influenced constants, bypassing DEP. JIT engines responded with constant blinding, W^X JIT pages and randomized code placement.
- **Real-world context.** Heap spraying was central to browser and PDF reader exploitation in the late 2000s and 2010s. Microsoft EMET added heap-spray allocation reservations; its protections were later folded into Windows Defender Exploit Guard / Exploit protection. 64-bit address spaces, isolated heaps, deferred-free schemes (MemGC, MiraclePtr/BackupRefPtr in Chromium) and partitioned allocators (PartitionAlloc) greatly reduced its effectiveness, but variants persist in kernel and embedded contexts.

Why it matters: defenders often patch the "bug" but leave the conditions that make bugs exploitable. Reducing predictability and scripting surface raises the cost of every future memory-corruption bug in that application.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["User opens malicious page or document"] --> B["Script runs in renderer or reader"]
    B --> C["Large repeated allocations fill heap"]
    C --> D["Memory-corruption bug triggered"]
    D --> E["Corrupted pointer lands in sprayed data"]
    E --> F["Code execution in client process"]
    F --> G["Sandbox escape or payload dropped"]
    U["URL filtering and attachment sandboxing"] -.blocks.-> A
    J["Disable reader JavaScript and legacy plugins"] -.blocks.-> B
    H["Hardened allocators and isolated heaps"] -.blocks.-> C
    P["Fast browser and reader patching"] -.blocks.-> D
    R["64-bit high-entropy ASLR"] -.blocks.-> E
    N["DEP, CFG, CET"] -.blocks.-> F
    S["Renderer sandbox and site isolation"] -.blocks.-> G
    C --> D1["Abnormal memory spikes in client process"]
    G --> D2["EDR child process and exploit alerts"]
```

## 4. Threat model

- **Preconditions:** a scriptable host process (browser, PDF reader, Office, media player) that lets content control allocations; a reachable memory-corruption bug; weak address randomization (32-bit process, ASLR disabled or opted-out modules).
- **Assets at risk / impact:** code execution in the user's context, credential and session theft, initial access for ransomware or espionage; kernel variants can yield privilege escalation.
- **Affected environments:** endpoints running browsers and document readers, especially outdated or 32-bit builds; legacy plugins; kiosks and VDI images that patch slowly; embedded browsers in thick-client apps.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Patch | Fast update cadence for browsers, PDF readers, Office | Prevent | P1 |
| OS | System-wide DEP, mandatory and high-entropy ASLR, bottom-up ASLR | Prevent | P1 |
| OS | CFG and hardware-enforced stack protection (CET) where supported | Prevent | P2 |
| App | 64-bit builds only; remove Flash, Java applets and similar plugins | Prevent | P1 |
| App | Disable JavaScript in PDF readers; restrict JIT on high-risk sites | Prevent | P2 |
| App | Keep renderer sandbox and site isolation on | Prevent | P1 |
| Network | URL filtering, attachment detonation sandboxes | Prevent/Detect | P2 |
| Endpoint | EDR exploit-behaviour detection and Attack Surface Reduction rules | Detect | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory browser, PDF reader and Office versions and architectures (32-bit vs 64-bit) across endpoints; flag anything beyond the vendor's supported versions.
- Export current exploit-protection settings: `Get-ProcessMitigation -System` and per-application overrides.
- Check for legacy plugins (Flash, Java browser plugin, ActiveX controls) and embedded browser components in line-of-business apps.
- Check Linux endpoints for `kernel.randomize_va_space` (expect 2).
- Review whether PDF reader JavaScript and Office macros are enabled by policy.

### Phase 2 — Implement

1. **Enable system-wide exploit protections** (Windows Exploit protection).

```powershell
Set-ProcessMitigation -System -Enable DEP, BottomUp, HighEntropy, ForceRelocateImages, CFG
Get-ProcessMitigation -System | Format-List DEP, ASLR, CFG
# Export for GPO / Intune deployment
Get-ProcessMitigation -RegistryConfigFilePath C:\temp\ep-settings.xml
```

2. **Deploy via policy.** Use the Group Policy setting "Use a common set of exploit protection settings" (Windows Components > Windows Defender Exploit Guard > Exploit Protection) or the Intune Exploit protection profile with the exported XML.
3. **Patch fast.** Enable browser auto-update and set a target of days, not weeks, for browser and reader security releases.
4. **Disable PDF reader JavaScript** where business allows.

```text
HKLM\SOFTWARE\Policies\Adobe\Acrobat Reader\DC\FeatureLockDown
  bDisableJavaScript  (REG_DWORD) = 1
```

5. **Restrict JIT on untrusted or high-risk sites.** Chrome and Edge support enterprise policies (`DefaultJavaScriptJitSetting`, `JavaScriptJitBlockedForSites`); Edge also offers "enhanced security mode", which disables JIT and adds protections for less-visited sites.

```json
{
  "DefaultJavaScriptJitSetting": 1,
  "JavaScriptJitBlockedForSites": ["[*.]untrusted.example"]
}
```

6. **Remove legacy plugins and 32-bit builds** of browsers and readers; migrate embedded browser components to maintained engines (WebView2, CEF current).
7. **Attack Surface Reduction.** Enable Defender ASR rules relevant to exploited clients, such as blocking Office and Adobe Reader from creating child processes.
8. **Linux:** keep `kernel.randomize_va_space = 2` and build in-house native components as PIE with full RELRO.

### Phase 3 — Roll out

- **Pilot:** apply system-wide mitigations and ASR rules in audit mode to an IT pilot group for two weeks; review application compatibility events.
- **Broad:** deploy by department; add per-app exceptions only with an owner and expiry date.
- **Enforce:** move ASR rules to block mode; make browser version compliance a conditional-access requirement where available.
- **Compatibility risks:** mandatory ASLR (`ForceRelocateImages`) and CFG can break old plugins or line-of-business apps; disabling reader JavaScript breaks some dynamic forms. **Rollback:** per-application mitigation overrides and policy reversion via GPO/Intune.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Exploit protection and ASR policies | Endpoint engineering | M |
| Browser and reader patch cadence | Desktop / IT operations | S |
| Plugin and 32-bit removal | Desktop engineering / app owners | M |
| Reader JavaScript and JIT policies | Endpoint engineering | S |
| Exploit detection content | SOC / detection engineering | S |

## 7. Verification and testing

- **Mitigation state:** confirm system settings on sample endpoints.

```powershell
Get-ProcessMitigation -System | Select-Object -ExpandProperty ASLR
Get-ProcessMitigation -Name AcroRd32.exe   # per-app overrides
Get-MpPreference | Select-Object AttackSurfaceReductionRules_Ids, AttackSurfaceReductionRules_Actions
```

- **Policy:** `chrome://policy` and `edge://policy` show JIT settings applied; reader registry value present.
- **Inventory:** reports show zero unsupported browser or reader versions and zero 32-bit installs where 64-bit exists.
- **Controlled testing:** in an authorized, in-scope lab, use vendor exploit-protection test guidance or benign test pages to confirm EDR raises exploit-behaviour alerts.

## 8. Detection and monitoring

**Log sources:** EDR telemetry, Windows Defender Exploit Guard events (Microsoft-Windows-Security-Mitigations log), ASR events (Defender Operational log Event IDs 1121 block and 1122 audit), proxy logs, crash reports from browsers and readers.

**Key signals:** a browser or reader process spawning shells or script hosts, sudden large memory growth in a renderer followed by a crash, mitigation-triggered terminations, repeated crashes after visiting the same URL.

```kql
// Microsoft Defender XDR: suspicious children of browsers and readers
DeviceProcessEvents
| where InitiatingProcessFileName in~ ("AcroRd32.exe","Acrobat.exe","msedge.exe","chrome.exe","firefox.exe","WINWORD.EXE")
| where FileName in~ ("cmd.exe","powershell.exe","wscript.exe","mshta.exe","rundll32.exe")
| project Timestamp, DeviceName, InitiatingProcessFileName, FileName, ProcessCommandLine
```

**Expected false positives:** browsers launching legitimate helpers (download handlers, PDF printing), developer workstations, and plugins of trusted enterprise apps.

## 9. Incident response playbook

1. **Triage:** confirm the exploit alert, identify the URL or document, the vulnerable process and version.
2. **Contain:** isolate the endpoint via EDR; block the URL/domain and the document hash at proxy and mail gateway.
3. **Scope:** search fleet telemetry for other visits to the URL or deliveries of the document; check for dropped payloads and persistence.
4. **Eradicate:** remove payloads, patch the vulnerable application, enable any missing mitigation found during triage.
5. **Recover:** reimage if integrity is uncertain; reset user credentials and sessions exposed in the browser.
6. **Lessons learned:** shorten patch SLA for the affected product, consider JIT restriction or reader JavaScript disablement for that user group.

## 10. Implementation checklist

- [ ] Browsers, PDF readers and Office on supported, auto-updating builds
- [ ] 32-bit browsers/readers and legacy plugins removed
- [ ] System-wide DEP, bottom-up and high-entropy ASLR, CFG enforced
- [ ] Exploit protection settings deployed via GPO or Intune
- [ ] PDF reader JavaScript disabled where feasible
- [ ] JIT restricted for untrusted or high-risk sites
- [ ] Renderer sandbox and site isolation not disabled by policy
- [ ] ASR rules for Office and Reader child processes in block mode
- [ ] Linux `kernel.randomize_va_space = 2`
- [ ] EDR detection for exploited client processes spawning shells
- [ ] IR playbook covers URL/document blocking and fleet-wide scoping

## 11. References

- Microsoft documentation — Exploit protection reference and `Set-ProcessMitigation`
- Microsoft documentation — Attack surface reduction rules reference
- Chrome Enterprise policy list (JavaScript JIT policies) and Microsoft Edge security mode documentation
- Adobe Acrobat Enterprise Toolkit — Preference reference (FeatureLockDown)
- MITRE ATT&CK T1203 Exploitation for Client Execution
- Chromium security documentation — PartitionAlloc and MiraclePtr
