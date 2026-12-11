# Unrestricted file upload

> **Category:** Web application · **Part:** Part II — Common · **Severity:** Critical · **Related:** [Path traversal](../08-web-application/10-path-traversal.md), [Local file inclusion (LFI)](../08-web-application/11-local-file-inclusion-lfi.md), [Stored XSS](../08-web-application/04-stored-xss.md), [Backdoor](../11-malware-endpoint/10-backdoor.md), [Unrestricted resource consumption](../19-api-security/05-unrestricted-resource-consumption.md)
> **Standards:** CWE-434 / MITRE ATT&CK T1190, T1505.003 / OWASP File Upload Cheat Sheet

## 1. Summary

Unrestricted file upload happens when an application accepts user files without enforcing what they are, where they are stored and how they are served. If an uploaded file can be executed by the web server or rendered as active content in the site's origin, the attacker gains code execution (a web shell) or stored script injection. The control that matters most is storing uploads outside any executable path, under server-generated names, and serving them as inert downloads, so that even a malicious file is never interpreted. Type allowlisting, content validation, size limits and malware scanning reduce what gets in.

## 2. How the attack works

The application trusts attributes of an upload that the client controls (file name, extension, `Content-Type` header) and writes the file somewhere the server or browser will later treat it as code or active content.

In depth:
- **Server-side execution.** A file with a server-script extension lands in a directory that the web server maps to an interpreter (PHP, ASP.NET, JSP). Requesting it runs attacker code with the web server's privileges. This is the classic route to a web shell (ATT&CK T1505.003).
- **Weak type checks.** Validation based only on the client-supplied MIME type, a denylist of extensions, or a substring match on the name is easy to sidestep with double extensions, case variations, trailing characters, or alternate handler extensions that the server still executes.
- **Path manipulation.** If the original file name is used to build the storage path, traversal sequences can write outside the upload directory or overwrite configuration files such as `.htaccess` or `web.config`.
- **Active content in the browser.** HTML, SVG and some XML types served inline from the application's origin execute script in victims' browsers, turning the upload into stored XSS.
- **Parser attacks.** Image, document and archive processors (thumbnailers, converters, unzip routines) can be abused through malformed files, decompression bombs, archive entries containing traversal paths, or XML-based formats that trigger XXE.
- **Resource abuse and malware hosting.** Unlimited size or count exhausts storage; a trusted domain can be used to distribute malware to other users.

Upload features are common in profile pictures, document portals, support ticketing, CMS media libraries and import functions, and web shells planted through them are a frequent post-exploitation foothold in breach reports.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker uploads crafted file"] --> B["App trusts client name and MIME type"]
    B --> C["File stored under web root with original name"]
    C --> D["Server or browser interprets file as code"]
    D --> E["Web shell or stored XSS"]
    E --> F["Host compromise and lateral movement"]
    V["Extension allowlist and content sniffing"] -.blocks.-> B
    S["Size limits and malware scan"] -.blocks.-> B
    R["Random names outside web root or object storage"] -.blocks.-> C
    X["No-execute upload location and attachment disposition"] -.blocks.-> D
    P["Least-privilege web server account"] -.blocks.-> F
    C --> D1["File integrity monitoring on web root"]
    D --> D2["EDR alert on web server spawning shell"]
```

## 4. Threat model

- **Preconditions:** an upload endpoint reachable by the attacker (anonymous or low-privileged); weak or client-trusting validation; uploads stored where they are executed or rendered inline from the main origin, or processed by vulnerable parsers.
- **Assets at risk / impact:** full compromise of the web host and anything its credentials reach; stored XSS against users and administrators; data theft; defacement; malware distribution from a trusted domain; storage exhaustion.
- **Affected environments:** PHP, ASP.NET, Java servlet containers and any stack that maps file extensions to handlers; CMS platforms and plugins; Node/Python apps that serve a static directory; cloud object storage buckets served from the application domain.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Storage | Store outside web root or in object storage, never executable | Prevent | P1 |
| Storage | Server-generated random file names, original name kept only as metadata | Prevent | P1 |
| Code | Extension allowlist plus content (magic byte) validation | Prevent | P1 |
| Serving | `Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`, separate download domain | Prevent | P1 |
| Server | Disable script handlers in upload directories | Prevent | P1 |
| Code | Size, count and archive-expansion limits | Prevent | P2 |
| Processing | Re-encode images, sandbox converters, harden XML parsers | Prevent | P2 |
| Scanning | Antivirus / sandbox scan before files become available | Prevent/Detect | P2 |
| Host | Least-privilege web server account, read-only code directories | Prevent | P2 |
| Monitoring | File integrity monitoring on web roots, EDR on web server processes | Detect | P1 |
| Response | Web shell hunt and host rebuild playbook | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory every upload feature: forms with `multipart/form-data`, API endpoints accepting files, import functions, CMS media plugins, and presigned-URL flows to object storage.
- For each, record where files are written, what name is used, which directory or bucket serves them, and with which `Content-Type` and `Content-Disposition` headers.
- Check web server configuration for handler mappings that could apply in upload paths (PHP-FPM `location ~ \.php$` blocks, IIS handler mappings, `AddHandler` directives, servlet mappings).
- Review existing validation code for denylists, client MIME trust, or use of the original file name in paths.
- Identify downstream processors (ImageMagick, LibreOffice, PDF tools, unzip) and their versions and sandboxing.

### Phase 2 — Implement

1. **Validate type by allowlist and content.** Check the extension against a short allowlist and confirm the actual bytes match the expected format; ignore the client `Content-Type`.

```python
import os, secrets
from PIL import Image

ALLOWED = {".png": "PNG", ".jpg": "JPEG", ".jpeg": "JPEG"}
MAX_BYTES = 5 * 1024 * 1024

def store_image(upload, dest_dir: str) -> str:
    ext = os.path.splitext(upload.filename or "")[1].lower()
    if ext not in ALLOWED:
        raise ValueError("file type not allowed")
    data = upload.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError("file too large")
    from io import BytesIO
    img = Image.open(BytesIO(data))
    if img.format != ALLOWED[ext]:
        raise ValueError("content does not match extension")
    name = secrets.token_hex(16) + ext          # server-generated name
    path = os.path.join(dest_dir, name)          # dest_dir is outside web root
    img.save(path, format=ALLOWED[ext])          # re-encode strips embedded payloads
    return name
```

2. **Generate the stored name server-side.** Never build paths from the client file name; keep it only as escaped metadata in the database.
3. **Store outside the web root or in private object storage**, and serve through a controller that checks authorization and sets safe headers.

```java
@GetMapping("/files/{id}")
public ResponseEntity<Resource> download(@PathVariable UUID id, Principal user) {
    StoredFile f = files.findAuthorized(id, user)        // authz check
        .orElseThrow(NotFoundException::new);
    return ResponseEntity.ok()
        .contentType(MediaType.APPLICATION_OCTET_STREAM)
        .header(HttpHeaders.CONTENT_DISPOSITION,
            ContentDisposition.attachment().filename(f.safeName()).build().toString())
        .header("X-Content-Type-Options", "nosniff")
        .header("Content-Security-Policy", "default-src 'none'; sandbox")
        .body(storage.load(f.storageKey()));
}
```

4. **Make upload locations non-executable** if they must be served directly by the web server.

```nginx
client_max_body_size 10m;

location /uploads/ {
    root /srv/static;                  # separate from application code
    location ~* \.(php|phtml|phar|jsp|aspx?|cgi|pl|py|sh)$ { deny all; }
    add_header X-Content-Type-Options nosniff always;
    add_header Content-Disposition attachment always;
    add_header Content-Security-Policy "default-src 'none'; sandbox" always;
}
```

5. **Serve user content from a separate domain** (for example a dedicated user-content domain or CDN hostname) so inline rendering cannot run script in the main application's origin.
6. **Constrain direct-to-storage uploads.** For S3 presigned POST, restrict key prefix, `Content-Type` and `content-length-range` in the policy conditions, keep the bucket private, and enable S3 Block Public Access.
7. **Limit size and expansion.** Enforce request body limits at the proxy and application, cap the number of files, and cap total uncompressed size and entry count when extracting archives; reject archive entries with absolute paths or `..` segments.
8. **Harden processors.** Keep ImageMagick, Ghostscript and document converters patched; restrict ImageMagick coders with its `policy.xml`; run converters in a sandboxed container without network access; disable external entities in XML parsers for DOCX/SVG/XLSX handling.
9. **Scan before release.** Quarantine new files, scan with an antivirus engine (for example ClamAV `clamdscan`) or a sandbox service, and mark them available only after a clean result.
10. **Least privilege on the host.** Run the web server as an account that cannot write to code directories; mount code read-only in containers.

### Phase 3 — Roll out

- **Pilot:** start with anonymous and public-facing upload endpoints and any upload directory currently under the web root.
- **Broad:** migrate storage to private buckets or non-web paths, switch to server-generated names, add the download controller; backfill existing files with new keys.
- **Enforce:** block deployment of server configs that enable handlers in upload paths; add a CI test per upload endpoint.
- **Compatibility risks:** stricter allowlists may reject formats users relied on; `attachment` disposition breaks inline previews (serve previews as re-encoded images from a separate domain instead); migrating storage changes URLs. **Rollback:** keep old URLs redirecting to the new controller during migration; loosen the allowlist per endpoint rather than removing validation.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Validation, naming and download controller | Application developers | M |
| Storage migration and bucket policy | Platform / cloud team | M |
| Web server no-execute configuration | Platform / web operations | S |
| Processor sandboxing and patching | Platform team | M |
| Malware scanning pipeline | Security engineering | M |
| FIM, EDR and detection rules | SOC / detection engineering | S |

## 7. Verification and testing

- **Unit tests:** submit files with disallowed extensions, mismatched content, oversized bodies and traversal sequences in the name; assert rejection and that the stored name never contains client input.
- **Configuration check:** place a harmless test script file in the upload location in staging and confirm the server returns it as a download or denies it, never executes it.
- **Header check:** confirm downloads carry `Content-Disposition: attachment` and `X-Content-Type-Options: nosniff`.

```bash
curl -sI https://staging.example.internal/files/<test-file-id> \
  | grep -iE 'content-disposition|x-content-type-options|content-type'
```

- **Storage audit:** confirm buckets have Block Public Access enabled and upload paths are absent from web server document roots.
- **Scanning:** upload the EICAR antivirus test file in staging and confirm it is quarantined and never served.
- **DAST:** run an authorized, in-scope scan of upload endpoints in staging.

## 8. Detection and monitoring

**Log sources:** web server access logs, application upload logs (user, original name, stored key, size, verdict), file integrity monitoring, EDR process telemetry, antivirus scan results, object storage access logs.

**Key signals:**
- New script-type files appearing in any web-served directory.
- Web server processes (`w3wp.exe`, `httpd`, `nginx`, `php-fpm`, `java`) spawning shells or system utilities.
- Requests to recently uploaded files followed by unusual POST traffic to the same path.
- Spikes in validation rejections from one account or IP.

```yaml
title: Web server process spawning a shell
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    ParentImage|endswith:
      - '\w3wp.exe'
      - '\httpd.exe'
      - '\tomcat.exe'
    Image|endswith:
      - '\cmd.exe'
      - '\powershell.exe'
  condition: selection
level: high
```

On Linux, an auditd watch such as `-w /var/www/ -p wa -k webroot_write` flags writes into the web root for review.

**Expected false positives:** legitimate deployments writing to web roots, administrative scripts launched by application pools, CMS updates, and users repeatedly uploading unsupported formats.

## 9. Incident response playbook

1. **Triage:** identify the uploaded file, the account and IP that uploaded it, and whether it was ever requested or executed (access logs, EDR).
2. **Contain:** disable the upload endpoint or switch it to quarantine-only; block access to the file path; isolate the web host if execution is confirmed.
3. **Scope:** hunt for other web shells (recently modified files in web roots, files with script extensions in upload paths), new accounts, scheduled tasks and outbound connections from the host.
4. **Eradicate:** remove malicious files, rebuild compromised hosts from a known-good image, rotate credentials and secrets stored on the host.
5. **Recover:** redeploy with the fixed validation and storage design; re-scan all previously uploaded files.
6. **Lessons learned:** record which control failed (validation, storage location, handler config), add regression tests, and add the path pattern to FIM coverage.

## 10. Implementation checklist

- [ ] All upload endpoints inventoried with storage location and serving headers
- [ ] Extension allowlist plus magic-byte or decoder validation on every endpoint
- [ ] Server-generated random file names; client names stored only as metadata
- [ ] Uploads stored outside web root or in private object storage
- [ ] Script handlers disabled in any web-served upload location
- [ ] Downloads served with `attachment`, `nosniff` and sandbox CSP, ideally from a separate domain
- [ ] Size, count and archive-expansion limits enforced
- [ ] Image re-encoding and sandboxed, patched converters
- [ ] Malware scanning with quarantine before release
- [ ] File integrity monitoring on web roots and EDR on web server processes
- [ ] Unit tests and authorized DAST for upload endpoints in CI
- [ ] Web shell hunt included in the incident playbook

## 11. References

- OWASP File Upload Cheat Sheet
- OWASP Web Security Testing Guide — Test Upload of Unexpected File Types and Test Upload of Malicious Files
- MITRE CWE-434: Unrestricted Upload of File with Dangerous Type
- MITRE ATT&CK T1505.003 Server Software Component: Web Shell
- NSA and ASD joint guidance on detecting and preventing web shell malware
- AWS documentation: Amazon S3 Block Public Access and presigned POST policy conditions
- ImageMagick security policy (`policy.xml`) documentation
