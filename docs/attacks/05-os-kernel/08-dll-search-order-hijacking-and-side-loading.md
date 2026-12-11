# DLL search-order hijacking and side-loading

> **Category:** Operating system / kernel · **Part:** Part I — Low-level · **Severity:** High · **Related:** [PATH and LD_PRELOAD hijacking](../05-os-kernel/09-path-and-ld-preload-hijacking.md), [Writable service binaries and unquoted service paths](../05-os-kernel/14-writable-service-binaries-and-unquoted-service-paths.md), [UAC bypass](../05-os-kernel/11-uac-bypass.md), [Living-off-the-land binaries (LOLBins)](../11-malware-endpoint/17-living-off-the-land-binaries-lolbins.md), [Loaders and droppers](../11-malware-endpoint/18-loaders-and-droppers.md), [Code-signing key compromise](../23-supply-chain-cicd/04-code-signing-key-compromise.md)
> **Standards:** CWE-427 / CWE-426 / MITRE ATT&CK T1574.001 / CAPEC-471

## 1. Summary

DLL search-order hijacking and DLL side-loading abuse the way Windows locates libraries: when a program loads a DLL by name rather than by full path, a malicious DLL placed earlier in the search order, or next to a legitimate signed executable, is loaded and runs inside that trusted process. Attackers use it for stealthy execution, persistence and privilege escalation, because the running process is often signed and allow-listed. The control that matters most is secure library loading in code (`SetDefaultDllDirectories` / `LoadLibraryEx` with `LOAD_LIBRARY_SEARCH_*` flags and full paths), combined with keeping application and `PATH` directories non-writable by standard users and enforcing DLL rules in application control.

## 2. How the attack works

When a process calls `LoadLibrary("name.dll")` or has an import that is not a KnownDLL or already loaded, Windows searches a sequence of locations. With safe DLL search mode (enabled by default) the standard order for desktop apps is: the application's directory, the system directory, the 16-bit system directory, the Windows directory, the current directory, then directories listed in `PATH`. API sets, KnownDLLs, manifests and redirection can change this.

In depth:
- **Search-order hijacking.** If a DLL the program expects lives in `System32` but the program's own folder is writable, a planted DLL with the same name in that folder is found first. Missing DLLs ("phantom" DLLs) that the program tries to load but never finds are especially attractive: any writable directory earlier in the order or in `PATH` wins.
- **Side-loading.** The attacker ships a legitimate, signed executable together with a malicious DLL it imports, in a folder they control. The trusted binary loads the attacker DLL, which often proxies exports to the real DLL so the program keeps working.
- **Current-directory and network loads.** Older applications that search the current working directory can load DLLs from a network share or download folder when a user opens a document from there.
- **Privilege escalation.** If a service or elevated scheduled task searches a directory writable by standard users (for example a non-default install folder or a writable folder in the system `PATH`), the DLL runs with service or SYSTEM privileges.
- **Real-world context.** Side-loading of signed vendor binaries is common in espionage and ransomware intrusions and in commodity loaders, because it hides malicious code behind a trusted, signed process. MITRE ATT&CK now groups search-order hijacking and side-loading under T1574.001.

Why it matters: allow-listing, reputation and many detections key on the process image. Side-loading lets malicious code inherit that trust.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker gains write to a searched directory"] --> B["Malicious DLL planted with expected name"]
    B --> C["Trusted or signed program starts"]
    C --> D["Loader searches by name, finds planted DLL first"]
    D --> E["Code runs inside trusted process"]
    E --> F["Persistence, evasion or privilege escalation"]
    W["Non-writable app and PATH dirs"] -.blocks.-> A
    S["SetDefaultDllDirectories and full paths"] -.blocks.-> D
    K["KnownDLLs and PreferSystem32 policy"] -.blocks.-> D
    A2["WDAC or AppLocker DLL rules"] -.blocks.-> E
    M["Microsoft-signed-only image policy"] -.blocks.-> E
    D --> D1["Sysmon 7 unsigned DLL in signed process"]
    B --> D2["Sysmon 11 DLL written to app folder"]
```

## 4. Threat model

- **Preconditions:** a program that loads a DLL by name or from a writable location, and an attacker who can write to a directory that is searched before the legitimate one, or who can bring their own copy of a vulnerable signed executable.
- **Assets at risk / impact:** code execution under the identity of the loading process (user, service, SYSTEM), defense evasion through trusted signed processes, persistent foothold, privilege escalation.
- **Affected environments:** Windows desktops and servers; software installed outside `Program Files` (per-user installs in `%LOCALAPPDATA%`, custom folders like `C:\Tools`); services with writable directories; self-updaters; in-house apps using `LoadLibrary` without flags. Similar concepts exist on macOS (dylib hijacking via `@rpath` and weak links).

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Code | `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)` at process start; full paths for app DLLs | Prevent | P1 |
| Code | `/DEPENDENTLOADFLAG` linker option for load-time imports | Prevent | P2 |
| Code | Sign all shipped DLLs; verify signatures of plug-ins before load | Prevent | P2 |
| OS | Install to `Program Files`; no user-writable dirs in system `PATH` | Prevent | P1 |
| OS | Keep `SafeDllSearchMode` enabled; set `CWDIllegalInDllSearch` | Prevent | P2 |
| OS | Process mitigation `PreferSystem32`, `BlockRemoteImageLoads`, `MicrosoftSignedOnly` for sensitive processes | Prevent | P2 |
| App control | WDAC or AppLocker with DLL rules enforced | Prevent | P1 |
| Monitoring | Sysmon Event ID 7 and EDR image-load telemetry | Detect | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Check ACLs of every directory in the system `PATH` and every service and scheduled-task binary directory for write access by `Users`, `Authenticated Users` or `Everyone`.
- List software installed outside `Program Files` and per-user installs.
- Review in-house code for `LoadLibrary`/`LoadLibraryEx` without `LOAD_LIBRARY_SEARCH_*` flags and for missing `SetDefaultDllDirectories`.
- Use Process Monitor in a test environment to find `NAME NOT FOUND` DLL lookups by services and elevated apps (phantom DLLs).
- Confirm `SafeDllSearchMode` is not disabled and check for a `CWDIllegalInDllSearch` setting.

```powershell
$env:Path -split ';' | Where-Object { $_ } | ForEach-Object {
  $acl = Get-Acl $_ -ErrorAction SilentlyContinue
  $w = $acl.Access | Where-Object {
    $_.IdentityReference -match 'Users|Everyone|Authenticated Users' -and
    $_.FileSystemRights -match 'Write|Modify|FullControl' -and
    $_.AccessControlType -eq 'Allow' }
  if ($w) { "WRITABLE: $_" }
}
```

### Phase 2 — Implement

1. **Secure loading in code.** Restrict the default search path at startup and load with explicit flags.

```cpp
int wmain() {
    // Only System32 plus directories added with AddDllDirectory
    SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
    SetDllDirectoryW(L"");     // remove current directory from search
    HMODULE h = LoadLibraryExW(L"C:\\Program Files\\Contoso\\plugin.dll",
                               nullptr, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR |
                                        LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!h) { return 1; }
    // ...
}
```

2. **Protect load-time imports.** Link with `/DEPENDENTLOADFLAG:0x800` (`LOAD_LIBRARY_SEARCH_SYSTEM32`) so statically imported system DLLs resolve from `System32`.
3. **Fix filesystem permissions.** Install to `Program Files`; remove write access for non-admins from application, service and `PATH` directories.

```powershell
icacls "C:\Tools" /inheritance:r /grant:r "Administrators:(OI)(CI)F" `
  "SYSTEM:(OI)(CI)F" "Users:(OI)(CI)RX"
```

4. **Registry hardening.** Keep `SafeDllSearchMode` at 1 (default) and block current-directory DLL loads from remote and WebDAV locations with `CWDIllegalInDllSearch` (introduced with Microsoft's KB2264107 guidance; test values per app).

```text
HKLM\SYSTEM\CurrentControlSet\Control\Session Manager
  SafeDllSearchMode        (REG_DWORD) = 1
  CWDIllegalInDllSearch    (REG_DWORD) = 0xFFFFFFFF   ; block CWD entirely, test first
```

5. **Process mitigation policies** for high-value processes.

```powershell
Set-ProcessMitigation -Name contoso-agent.exe -Enable PreferSystem32, BlockRemoteImageLoads, BlockLowLabelImageLoads
```

6. **Application control.** Enforce WDAC (App Control for Business) with signer-based rules, which covers DLLs by default, or enable the AppLocker DLL rule collection after testing. Add Microsoft's recommended block rules for known abusable binaries.
7. **Vendor management.** Require vendors to sign all DLLs, use secure loading, and install only to protected directories; track side-loadable signed binaries reported in threat intelligence.

### Phase 3 — Roll out

- **Pilot:** run WDAC or AppLocker DLL rules in audit mode on a pilot group; review Code Integrity events (Event ID 3076 audit) and AppLocker events (8003 audit).
- **Broad:** fix directory ACLs and per-user installs across the fleet; ship secure-loading changes in in-house apps.
- **Enforce:** switch application control to enforced mode (Code Integrity 3077 block events, AppLocker 8004) and alert on violations.
- **Compatibility risks:** AppLocker DLL rules add load-time overhead and can break apps with unsigned DLLs; `CWDIllegalInDllSearch` can break legacy apps that rely on the current directory; `MicrosoftSignedOnly` breaks processes that load third-party DLLs. **Rollback:** revert to audit mode or remove per-app mitigation; keep previous policy versions.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Secure loading in in-house apps | Application developers | M |
| Directory ACL and PATH cleanup | Endpoint / Windows engineering | M |
| WDAC or AppLocker DLL policy | Endpoint security | L |
| Process mitigation policies | Endpoint engineering | S |
| Image-load detections | SOC / detection engineering | S |

## 7. Verification and testing

- **ACLs:** the PATH audit script returns no writable directories; service binary folders are admin-only.
- **Code:** unit or integration test confirms that a same-named DLL placed in the working directory is not loaded (Process Monitor shows `LoadLibrary` resolving from the intended path).
- **Application control:** `Get-AppLockerPolicy -Effective -Xml` shows the DLL rule collection with `EnforcementMode="Enabled"`, or `CiTool --list-policies` shows the WDAC policy active.
- **Authorized testing:** in an in-scope lab, place a benign test DLL in a candidate directory and confirm it is blocked and alerted.

## 8. Detection and monitoring

**Log sources:** Sysmon Event ID 7 (Image loaded) and Event ID 11 (FileCreate), Defender for Endpoint `DeviceImageLoadEvents`, Code Integrity (3076/3077) and AppLocker (8003/8004) logs.

**Key signals:** unsigned or untrusted-signer DLLs loaded by signed executables; system DLL names (for example `version.dll`, `dbghelp.dll`) loaded from outside `System32`/`SysWOW64`; signed executables running from user-writable paths such as `%TEMP%`, `%APPDATA%` or `C:\ProgramData`.

```yaml
title: System DLL name loaded from non-system path
logsource: { product: windows, category: image_load }
detection:
  selection:
    ImageLoaded|endswith: ['\version.dll', '\dbghelp.dll', '\wtsapi32.dll', '\userenv.dll']
  filter_system:
    ImageLoaded|startswith: ['C:\Windows\System32\', 'C:\Windows\SysWOW64\', 'C:\Windows\WinSxS\']
  condition: selection and not filter_system
level: high
```

**Expected false positives:** portable applications and some vendor software that legitimately bundles copies of redistributable DLLs; developer build directories. Tune with signer and path allowlists.

## 9. Incident response playbook

1. **Triage:** identify the loading process, the DLL path, hash and signer, and the account context; check whether the host executable is a known side-loading target.
2. **Contain:** isolate the host; block the DLL hash and, if abused, the host executable path via EDR or application control.
3. **Scope:** search fleet telemetry for the same DLL hash or name in non-standard paths and the same signed host executable outside its install location.
4. **Eradicate:** remove the DLL and the dropped executable, remove associated persistence (services, Run keys, scheduled tasks), fix the writable directory ACL.
5. **Recover:** reimage if SYSTEM-level execution occurred; rotate credentials used on the host.
6. **Lessons learned:** add the host binary to block rules, extend application-control coverage, and report insecure loading to the vendor.

## 10. Implementation checklist

- [ ] In-house apps call `SetDefaultDllDirectories` and load DLLs by full path
- [ ] `/DEPENDENTLOADFLAG` set for new builds
- [ ] All shipped DLLs signed; plug-in signatures verified before load
- [ ] No user-writable directories in system `PATH`
- [ ] Service and task binary directories writable only by administrators
- [ ] Software installed under `Program Files`; per-user installs reviewed
- [ ] `SafeDllSearchMode` enabled; `CWDIllegalInDllSearch` set after testing
- [ ] Process mitigation policies for sensitive agents and services
- [ ] WDAC or AppLocker DLL rules enforced
- [ ] Sysmon Event ID 7 or EDR image-load telemetry collected
- [ ] Detections for system DLL names loaded from non-system paths
- [ ] IR playbook covers fleet-wide hash and host-binary hunting

## 11. References

- Microsoft documentation — Dynamic-Link Library Search Order
- Microsoft documentation — Dynamic-Link Library Security
- Microsoft documentation — `SetDefaultDllDirectories`, `LoadLibraryEx`, `/DEPENDENTLOADFLAG`
- Microsoft Security Advisory 2269637 and KB2264107 (`CWDIllegalInDllSearch`)
- Microsoft documentation — App Control for Business (WDAC) and AppLocker DLL rules
- MITRE ATT&CK T1574.001; MITRE CWE-427 and CWE-426; CAPEC-471
- CIS Microsoft Windows Benchmarks
