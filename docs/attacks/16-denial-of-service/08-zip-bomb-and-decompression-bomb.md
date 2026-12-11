# Zip bomb and decompression bomb

> **Category:** Denial of service & abuse · **Part:** Part II — Common · **Severity:** Medium · **Related:** [XML bomb (billion laughs)](../16-denial-of-service/07-xml-bomb-billion-laughs.md), [Unrestricted file upload](../08-web-application/26-unrestricted-file-upload.md), [Path traversal](../08-web-application/10-path-traversal.md), [Resource exhaustion](../16-denial-of-service/03-resource-exhaustion.md), [HTTP application-layer flood](../16-denial-of-service/05-http-application-layer-flood.md)
> **Standards:** CWE-409 / CWE-400 / MITRE ATT&CK T1499.004 / CAPEC-197

## 1. Summary

A decompression bomb is a small compressed input — a ZIP or other archive, a gzip or Brotli HTTP body, an image, or a PDF stream — that expands to an enormous size when decompressed, exhausting memory, disk or CPU on whatever processes it. Upload handlers, antivirus and content scanners, image libraries and HTTP servers that transparently inflate request bodies are typical victims. The control that matters most is streaming decompression with hard limits on total decompressed size, compression ratio, entry count and nesting depth, enforced in code before the output is trusted, and run in an isolated, resource-capped worker.

## 2. How the attack works

Compression algorithms such as DEFLATE can represent highly repetitive data extremely compactly. A file of mostly zeros or repeated bytes compresses at ratios above 1000:1, and archive formats add further amplification.

In depth:
- **Nested archives.** The classic "42.zip" contains layers of archives inside archives; fully recursive extraction produces petabytes from a file of about 42 KB. Scanners that recurse without depth limits are especially exposed.
- **Non-recursive (overlapping) zip bombs.** Research published in 2019 (David Fifield, "A better zip bomb") showed that overlapping file entries inside a single ZIP can reach very high ratios without nesting, defeating defenses that only limit recursion depth.
- **Compressed HTTP bodies.** Servers or frameworks that decompress `Content-Encoding: gzip` or `br` request bodies before applying size limits can be exhausted by a small request. The same applies to clients that inflate responses from untrusted servers.
- **Image decompression bombs.** PNG and other image formats can declare enormous pixel dimensions with tiny compressed data; decoding allocates width × height × channels of memory. Pillow raises `DecompressionBombWarning` and then `DecompressionBombError` above its `Image.MAX_IMAGE_PIXELS` threshold for this reason.
- **Document formats.** DOCX, XLSX, ODT, JAR and APK are ZIP containers; PDFs contain compressed streams. Parsers and preview generators inherit the same risk.
- **Disk exhaustion.** Even when memory is safe, extracting to disk can fill volumes shared with logs or databases.

Why it matters: the cost asymmetry is extreme, so a single upload can take down a scanning pipeline, a mail gateway or a document-processing service. Security tools themselves (antivirus, DLP, sandbox) have historically been common victims, and an attacker can use the bomb to blind them while delivering other content.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker uploads or sends small compressed input"] --> B["Service accepts archive, image or compressed body"]
    B --> C["Decompressor or scanner inflates data"]
    C --> D["Nested or overlapping entries amplify output"]
    D --> E["Memory, disk or CPU exhaustion"]
    E --> F["Pipeline or service outage"]
    UL["Compressed size limit at upload"] -.blocks.-> B
    SL["Streaming decompression with byte cap"] -.blocks.-> C
    RL["Ratio, entry count and depth limits"] -.blocks.-> D
    IP["Image pixel limits"] -.blocks.-> C
    SB["Isolated worker with memory, disk and time quotas"] -.blocks.-> E
    D --> D1["Limit-exceeded events logged"]
    E --> D2["OOM, disk-full and job timeout alerts"]
```

## 4. Threat model

- **Preconditions:** a component decompresses attacker-controlled data (uploads, email attachments, compressed HTTP bodies, images, documents) and does not cap decompressed output, ratio or nesting before or during decompression.
- **Assets at risk / impact:** availability of upload, scanning, mail and document-processing services; shared disks and nodes; security tooling visibility (scanner bypass by timeout or crash); cloud cost from autoscaling workers.
- **Affected environments:** web apps with file uploads; antivirus, DLP and email security gateways; CI systems unpacking artifacts; image and thumbnail services (Pillow, ImageMagick, libvips); HTTP servers and frameworks inflating request bodies; Java (`java.util.zip`), Python (`zipfile`, `gzip`, `tarfile`), Go (`archive/zip`, `compress/gzip`), Node (`zlib`, unzip libraries), .NET (`System.IO.Compression`).

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Code | Stream decompression with a hard cap on total output bytes | Prevent | P1 |
| Code | Limits on entry count, per-entry size, ratio and nesting depth | Prevent | P1 |
| Code | Do not trust archive header sizes; count actual bytes | Prevent | P1 |
| Code | Image pixel limits before decoding | Prevent | P1 |
| Gateway | Upload size limits; disable or cap request-body decompression | Prevent | P2 |
| Runtime | Isolated worker with memory, disk quota and timeout | Prevent | P1 |
| Scanning | Configure AV/mail gateways to flag "archive limits exceeded" as suspicious, not clean | Detect | P2 |
| Monitoring | Alerts on limit violations, OOM kills and disk-full events | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory every place that decompresses untrusted data: upload handlers, archive import, image processing, document preview, mail and AV gateways, CI artifact handling, and HTTP body decompression middleware.
- Grep for `ZipInputStream`, `ZipFile`, `GZIPInputStream`, `zipfile.ZipFile`, `extractall`, `tarfile.open`, `gzip.decompress`, `zlib.inflate`, `archive/zip`, `gzip.NewReader`, `ZipArchive`, `ExtractToDirectory`.
- Check whether the image library has pixel limits configured (Pillow `Image.MAX_IMAGE_PIXELS`, ImageMagick `policy.xml` resource limits).
- Check where extraction writes: shared volumes, `/tmp` on the app host, or an isolated scratch volume.

### Phase 2 — Implement

1. **Python: stream with a byte budget**, counting actual output rather than trusting `ZipInfo.file_size`:

```python
import zipfile

MAX_TOTAL = 200 * 1024 * 1024      # 200 MB decompressed
MAX_ENTRIES = 1000
MAX_RATIO = 100

def safe_extract_sizes(path):
    total = 0
    with zipfile.ZipFile(path) as zf:
        infos = zf.infolist()
        if len(infos) > MAX_ENTRIES:
            raise ValueError("too many entries")
        for info in infos:
            if info.compress_size and info.file_size / info.compress_size > MAX_RATIO:
                raise ValueError("suspicious compression ratio")
            with zf.open(info) as src:
                while chunk := src.read(64 * 1024):
                    total += len(chunk)
                    if total > MAX_TOTAL:
                        raise ValueError("decompressed size limit exceeded")
                    # write chunk to an isolated scratch location here
```

Also validate entry names to prevent path traversal ("zip slip") and do not recurse into nested archives, or recurse only to a small fixed depth.

2. **Java: cap bytes while reading** from `ZipInputStream`:

```java
long total = 0;
byte[] buf = new byte[65536];
try (ZipInputStream zis = new ZipInputStream(in)) {
    ZipEntry e; int entries = 0;
    while ((e = zis.getNextEntry()) != null) {
        if (++entries > MAX_ENTRIES) throw new IOException("too many entries");
        int n;
        while ((n = zis.read(buf)) > 0) {
            total += n;
            if (total > MAX_TOTAL) throw new IOException("size limit exceeded");
            out.write(buf, 0, n);   // out: bounded, isolated destination
        }
    }
}
```

3. **Go: wrap readers** with `io.LimitReader` (or `http.MaxBytesReader` for request bodies) around `gzip.NewReader` and each `zip.File.Open()` result, and check whether the limit was reached.
4. **Image limits:** keep Pillow's `Image.MAX_IMAGE_PIXELS` at its default or lower (never `None` for untrusted input) and treat `DecompressionBombWarning` as an error; in ImageMagick set `policy.xml` resource limits for `width`, `height`, `area`, `memory` and `disk`.

```xml
<policymap>
  <policy domain="resource" name="memory" value="256MiB"/>
  <policy domain="resource" name="disk" value="1GiB"/>
  <policy domain="resource" name="width" value="16KP"/>
  <policy domain="resource" name="height" value="16KP"/>
  <policy domain="resource" name="area" value="128MP"/>
  <policy domain="resource" name="time" value="60"/>
</policymap>
```

5. **HTTP bodies:** apply size limits to the decompressed stream, not only the compressed one; disable request-body decompression where clients do not need it.
6. **Isolate processing:** run extraction and conversion in a separate container or job with memory limits, an ephemeral scratch volume with a quota, and a wall-clock timeout; never extract onto volumes shared with databases or logs.
7. **Scanner policy:** configure AV, mail and DLP gateways so files that exceed archive depth, size or time limits are quarantined or blocked as "unscannable" rather than passed as clean.

### Phase 3 — Roll out

- **Pilot:** add limits in log-only mode on one upload path; collect real distributions of entry counts, sizes and ratios to set thresholds above legitimate maxima.
- **Broad:** move all decompression to a shared, limited helper library per language; move processing into isolated workers.
- **Enforce:** turn limits to reject; add lint rules banning direct `extractall` / `ExtractToDirectory` on untrusted input.
- **Compatibility risks:** legitimate large datasets, highly compressible logs or CSVs can exceed ratio limits; provide an authenticated, higher-limit path for trusted users rather than raising global limits. **Rollback:** limits are configuration values; revert to log-only per endpoint.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Decompression call-site inventory | AppSec / developers | S |
| Safe decompression helper per language | Application developers | M |
| Image library resource policies | Platform / developers | S |
| Isolated processing workers with quotas | Platform / SRE | M |
| Scanner and mail gateway policy | Security operations | S |
| Monitoring and alerts | SRE / SOC | S |

## 7. Verification and testing

- **Unit tests:** generate test archives at test time (for example a single entry of a few megabytes of zeros) and assert that the helper rejects them when limits are set low; assert that a nested archive beyond the allowed depth is rejected and that entry names containing `../` are refused.

```python
import io, zipfile, pytest
from myapp.archive import safe_extract_sizes, MAX_RATIO

def test_high_ratio_rejected(tmp_path):
    p = tmp_path / "t.zip"
    with zipfile.ZipFile(p, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("zeros.bin", b"\0" * (MAX_RATIO * 10_000))
    with pytest.raises(ValueError):
        safe_extract_sizes(p)
```

- **Config checks:** confirm `MAX_IMAGE_PIXELS` is not disabled (`grep -rn "MAX_IMAGE_PIXELS = None"` should return nothing) and that ImageMagick `identify -list resource` shows the policy limits.
- **Isolation:** in staging, confirm a worker that exceeds memory is killed and the job marked failed without affecting other services.
- **Scanner:** use vendor-provided or EICAR-style benign test archives to confirm the gateway's handling of over-limit archives matches policy.

## 8. Detection and monitoring

**Log sources:** application logs (limit exceptions), worker/orchestrator events (OOMKilled, job timeouts), node disk metrics, AV and mail gateway logs ("archive bomb", "unscannable", "max recursion" verdicts), upload audit logs.

**Key signals:**
- Decompression-limit exceptions, especially repeated from one account or IP.
- OOM kills or disk-full events on processing nodes correlated with recent uploads.
- AV/mail verdicts indicating archive limits exceeded.

```spl
index=app sourcetype=app:json ("decompressed size limit exceeded" OR "suspicious compression ratio" OR "too many entries")
| stats count values(upload_name) AS files BY user_id src_ip
| where count >= 3
```

**Expected false positives:** users uploading legitimately large or highly compressible datasets, backups and log bundles, and test fixtures uploaded by QA.

## 9. Incident response playbook

1. **Triage:** identify the file, uploader and processing component; confirm whether the failure was a limit rejection (working as intended) or an actual outage.
2. **Contain:** quarantine the file, suspend the uploader if abuse is evident, clear scratch disks, and restart failed workers; temporarily lower upload size limits if repeated.
3. **Eradicate:** add or tighten limits in the affected code path; move processing into isolated workers if it ran in-process.
4. **Recover:** reprocess legitimate queued jobs; verify disk and memory headroom.
5. **Lessons learned:** check whether the bomb was used to blind a scanner while other content passed; update scanner policy and thresholds; add a regression test.

## 10. Implementation checklist

- [ ] Inventory of all decompression points for untrusted data
- [ ] Shared safe-decompression helper with total-bytes, ratio, entry-count and depth limits
- [ ] Actual decompressed bytes counted, header sizes not trusted
- [ ] Entry names validated against path traversal
- [ ] Pillow `MAX_IMAGE_PIXELS` kept enabled; ImageMagick `policy.xml` limits set
- [ ] HTTP request-body decompression disabled or capped after inflation
- [ ] Processing isolated with memory limits, disk quota and timeout
- [ ] Scanners treat over-limit archives as unscannable, not clean
- [ ] Unit tests cover high-ratio, too-many-entries and traversal cases
- [ ] Alerts on limit exceptions, OOM kills and disk-full on processing nodes

## 11. References

- OWASP File Upload Cheat Sheet
- OWASP Denial of Service Cheat Sheet
- MITRE CWE-409: Improper Handling of Highly Compressed Data (Data Amplification)
- MITRE CAPEC-197: Exponential Data Expansion
- David Fifield, "A better zip bomb" (USENIX WOOT 2019)
- Python documentation — zipfile module, "Decompression pitfalls" section
- Pillow documentation — Image.MAX_IMAGE_PIXELS and DecompressionBombError
- ImageMagick Security Policy documentation (policy.xml)
- NIST SP 800-53 Rev. 5 — SC-5 Denial-of-Service Protection, SI-10 Information Input Validation
