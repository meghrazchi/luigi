# Path traversal

> **Category:** Web application · **Part:** Part II — Common · **Severity:** High · **Related:** [Local file inclusion (LFI)](../08-web-application/11-local-file-inclusion-lfi.md), [Remote file inclusion (RFI)](../08-web-application/12-remote-file-inclusion-rfi.md), [Insecure direct object reference (IDOR)](../08-web-application/13-insecure-direct-object-reference-idor.md), [Broken access control](../08-web-application/14-broken-access-control.md), [XML external entity (XXE)](../08-web-application/08-xml-external-entity-xxe.md)
> **Standards:** CWE-22 / CAPEC-126 / OWASP Top 10 2021 A01 Broken Access Control

## 1. Summary

Path traversal (directory traversal) lets an attacker use `../` sequences, encodings or absolute paths in a filename parameter to escape the intended directory and read, or sometimes write, arbitrary files. Reads leak secrets and source code. Writes can drop a web shell or overwrite configuration. The most important control is to stop using user-supplied paths at all: reference files by opaque IDs. Where a name is unavoidable, canonicalize the resolved path and verify it stays inside a fixed base directory.

## 2. How the attack works

A filename or path parameter that contains `../` sequences escapes the intended directory to read or write arbitrary files.

Requesting a path that climbs several parent directories toward a system file such as `/etc/passwd` (or a Windows equivalent) walks out of the web root. Encodings and double-encodings get past naive filters. Traversal that can write files can drop a web shell.

Other variants: absolute paths accepted as-is, backslash separators on Windows, drive letters and UNC paths, NUL-byte truncation in older runtimes, overlong or Unicode encodings, symlinks inside the base directory, and archive extraction where entry names contain traversal ("Zip Slip"). Reverse proxy misconfigurations, such as an nginx `alias` without a trailing slash, can cause traversal even when the app is correct.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker supplies filename with traversal or encoding"] --> B["App decodes and joins with base dir"]
    B --> C["Resolved path escapes base dir"]
    C --> D["File opened for read or write"]
    D --> E["Secrets leaked or web shell written"]
    S1["Opaque file IDs instead of user paths"] -.blocks.-> B
    S2["Decode once, reject NUL, absolute, drive and UNC paths"] -.blocks.-> B
    S3["Canonicalize and require base-dir prefix"] -.blocks.-> C
    S4["Filesystem permissions limited to data dir"] -.blocks.-> D
    S5["Non-executable upload dir, read-only code"] -.blocks.-> E
    B --> L1["WAF CRS 930100, 930110, 930120 hits"]
    D --> L2["auditd or 4663 access to sensitive files"]
```

## 4. Threat model

- **Preconditions:** the application builds a filesystem path (or object storage key) from user-controlled input; validation is missing, done before decoding, or done on the raw string rather than the canonical path; the process has filesystem permissions beyond its data directory.
- **Assets at risk / impact:** configuration files and secrets (`.env`, keys, cloud credentials), source code, system files, other tenants' files, and integrity through file overwrite or web-shell upload, which leads to code execution.
- **Affected environments:** download/preview endpoints, upload handlers, template/theme loaders, archive extractors, static file servers and reverse proxies, both Linux and Windows. Also object storage when keys are built from user input.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Design | Reference files by generated IDs (UUID to storage path mapping) | Prevent | P1 |
| Code | Canonicalize (`realpath`, `toRealPath()`, `Path.GetFullPath`) and enforce base-dir prefix | Prevent | P1 |
| Code | Decode once; reject NUL, absolute paths, drive letters, UNC paths | Prevent | P1 |
| Code | Safe archive extraction (validate each entry's resolved path) | Prevent | P2 |
| Web server | Dedicated static root, no user-controlled `root`/`alias` segments | Prevent | P2 |
| OS | App filesystem permissions limited to its data directory | Prevent | P1 |
| OS | Upload directories non-executable, code directories read-only | Prevent | P2 |
| Build | SAST: CodeQL `py/path-injection`, `java/path-injection` | Detect | P1 |
| Monitoring | WAF CRS 930xxx, file-access auditing of sensitive files | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Search for file APIs that take request data: `open(`, `send_file`, `FileInputStream`, `Files.newInputStream`, `File.ReadAllBytes`, `fs.readFile`, `res.sendFile`, `include`/`require` in PHP, and archive extraction (`ZipFile.extractall`, `ZipEntry`).
- List download, export, preview, upload and template-selection endpoints.
- Review nginx/Apache config for `alias`/`root` directives and for `autoindex`.
- Check what the service account can read and write (`sudo -u webapp find / -readable 2>/dev/null` on a test host).

### Phase 2 — Implement

1. Resolve the full path, canonicalize it (`realpath`, `Path.normalize().toRealPath()`, `Path.GetFullPath`), and require it to start with the canonical base directory plus a separator.
2. Decode once (URL, Unicode) before validating, and reject NUL bytes, absolute paths, and drive letters/UNC paths on Windows.
3. Prefer storing files under generated IDs (UUID keys in a DB table that maps to storage paths, or object storage keys) instead of user filenames.
4. Serve static files from a dedicated root (nginx `root`/`alias` without user-controlled segments). Run the app with filesystem permissions limited to its data directory.
5. When extracting archives, validate every entry with the same base-dir check before writing.

Python:

```python
import os
BASE = os.path.realpath("/srv/app/uploads")
def safe_path(name: str) -> str:
    p = os.path.realpath(os.path.join(BASE, name))
    if os.path.commonpath([BASE, p]) != BASE:
        raise PermissionError("path escapes base dir")
    return p
```

Java (NIO):

```java
private static final Path BASE = Paths.get("/srv/app/uploads").toAbsolutePath().normalize();

static Path safePath(String name) throws IOException {
    if (name.indexOf('\0') >= 0) throw new SecurityException("bad name");
    Path p = BASE.resolve(name).normalize();
    if (!p.startsWith(BASE)) throw new SecurityException("path escapes base dir");
    return p.toRealPath(); // resolves symlinks; re-check below
}
```

After `toRealPath()`, check `startsWith` again against `BASE.toRealPath()` to catch symlinks.

C# (.NET):

```csharp
static readonly string Base = Path.GetFullPath("/srv/app/uploads") + Path.DirectorySeparatorChar;

static string SafePath(string name)
{
    if (Path.IsPathRooted(name)) throw new UnauthorizedAccessException();
    var full = Path.GetFullPath(Path.Combine(Base, name));
    if (!full.StartsWith(Base, StringComparison.Ordinal))
        throw new UnauthorizedAccessException("path escapes base dir");
    return full;
}
```

Opaque-ID download pattern (Python/Flask style):

```python
@app.get("/files/<uuid:file_id>")
def download(file_id):
    rec = db.files.get(id=file_id, owner_id=current_user.id)  # authz check
    if rec is None:
        abort(404)
    return send_file(rec.storage_path, download_name=rec.display_name)
```

nginx static serving:

```nginx
location /static/ {
    alias /srv/app/static/;   # trailing slash on both location and alias
    autoindex off;
}
```

### Phase 3 — Roll out

- **Pilot:** wrap the highest-risk endpoints (unauthenticated downloads, uploads) with the shared `safe_path` helper and log rejections for a week.
- **Broad:** migrate file features to opaque IDs, apply the helper everywhere else, and tighten service-account permissions.
- **Enforce:** make SAST path-injection findings build-blocking and require the helper for any new file access built from request data.
- **Compatibility risks:** legitimate filenames with unusual Unicode or dots; symlinked deployment layouts (for example `current -> releases/N`) when the base is canonicalized differently from the target; case-insensitive filesystems on Windows/macOS.
- **Rollback:** the helper can fall back to log-only per endpoint. Keep permission tightening, since it rarely breaks legitimate use.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| File-access inventory and SAST baseline | AppSec engineer | M |
| Shared canonicalization helper and tests | Backend engineer | S |
| Migrate to opaque file IDs | Application developers | L |
| Web server config review | Platform/SRE | S |
| Service-account filesystem permissions | Platform/SRE | M |
| WAF and file-audit detections | Security operations | S |

## 7. Verification and testing

- Unit tests cover `../`, encoded (`%2e%2e%2f`), double-encoded and absolute-path inputs and assert rejection.
- SAST (CodeQL `py/path-injection`, `java/path-injection`) is clean.
- Config check: `nginx -T` output shows no `alias` without a trailing slash and no user-controlled variables in `root`/`alias`.
- Permission check: the service account cannot read `/etc/shadow`, other apps' config, or code directories it should not see.
- Authorized, in-scope DAST in staging against download and upload endpoints.

```python
import pytest
@pytest.mark.parametrize("name", [
    "../secret", "a/../../secret", "/etc/hosts", "..%2fsecret",
    "%252e%252e%252fsecret", "ok\x00.txt", "..\\..\\win.ini",
])
def test_safe_path_rejects(name):
    with pytest.raises((PermissionError, ValueError)):
        safe_path(decode_once(name))

def test_safe_path_allows_normal():
    assert safe_path("report.pdf").endswith("/uploads/report.pdf")
```

## 8. Detection and monitoring

- **Log sources:** WAF (OWASP CRS), web access logs, application rejection logs from the helper, Linux auditd watches, Windows Security event 4663 (object access, with SACLs configured on sensitive files).
- **Key signals:** WAF CRS 930100/930110 (path traversal) and 930120 (OS file access) hits; file-access audit events for sensitive files by the web user; helper rejections clustering on one client; new files appearing in web-served directories.

auditd watches:

```text
-w /etc/shadow -p r -k sensitive_read
-w /srv/app/config/ -p r -k app_secrets
-w /srv/app/public/ -p wa -k webroot_write
```

Example (Splunk SPL over ModSecurity/CRS logs):

```spl
index=waf rule_id IN (930100, 930110, 930120)
| stats count values(uri) AS uris BY src_ip
| where count > 10
```

- **Expected false positives:** scanners run by the organization, legitimate URLs containing `..` in query text, backup or monitoring agents reading watched files (exclude them by `auid`/process).

## 9. Incident response playbook

1. **Triage:** identify the endpoint and parameter. Search access logs for traversal patterns and correlate with file-audit events to determine which files were read or written.
2. **Contain:** block the route or the source IPs at the WAF, and turn on CRS 930xxx in blocking mode if it isn't already.
3. **Eradicate:** apply the canonicalization fix or switch to opaque IDs. If writes were possible, search web-served directories for unexpected files (web shells) and remove them. Rebuild from a known-good image.
4. **Recover:** rotate every secret in files that were exposed (`.env`, keys, DB credentials, cloud credentials) and review their downstream use.
5. **Lessons learned:** add regression tests, enforce the shared helper, reduce filesystem permissions, and make upload directories non-executable.

## 10. Implementation checklist

- [ ] Inventory every file operation built from request data
- [ ] Opaque IDs used for user-facing file references where feasible
- [ ] Shared helper canonicalizes and enforces base-dir prefix plus separator
- [ ] Input decoded once; NUL, absolute, drive-letter and UNC paths rejected
- [ ] Symlinks resolved and rechecked
- [ ] Archive extraction validates each entry path
- [ ] nginx/Apache static roots have no user-controlled segments; `alias` slashes correct
- [ ] Service account limited to its data directory; upload dirs non-executable
- [ ] Unit tests for traversal, encoded and absolute inputs in CI
- [ ] CodeQL/SAST path-injection rules block the build
- [ ] WAF CRS 930xxx enabled and alerting
- [ ] auditd/4663 auditing on sensitive files and webroot writes

## 11. References

- OWASP Path Traversal (community attack page) and OWASP Input Validation Cheat Sheet
- OWASP File Upload Cheat Sheet
- OWASP Core Rule Set documentation: REQUEST-930 Application Attack LFI rules
- OWASP Top 10 2021 A01: Broken Access Control
- Python documentation: `os.path.realpath`, `os.path.commonpath`
- Java SE documentation: `java.nio.file.Path` (`normalize`, `toRealPath`)
- Microsoft Learn: `Path.GetFullPath`
- nginx documentation: `alias` and `root` directives
- MITRE CWE-22, CAPEC-126
