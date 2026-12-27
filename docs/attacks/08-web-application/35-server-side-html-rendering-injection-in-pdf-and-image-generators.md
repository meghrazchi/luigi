# Server-side HTML rendering injection in PDF and image generators

> **Category:** Web application · **Part:** Part II — Common · **Severity:** High · **Related:** [Server-side request forgery (SSRF)](../08-web-application/07-server-side-request-forgery-ssrf.md), [SSRF to cloud metadata](../14-cloud-container/04-ssrf-to-cloud-metadata.md), [Stored XSS](../08-web-application/04-stored-xss.md), [Local file inclusion (LFI)](../08-web-application/11-local-file-inclusion-lfi.md), [Server-side template injection (SSTI)](../08-web-application/16-server-side-template-injection-ssti.md), [Container escape](../14-cloud-container/05-container-escape.md)
> **Standards:** CWE-918 / CWE-79 / CWE-73 / OWASP Top 10 2021 A10 Server-Side Request Forgery

## 1. Summary

Many applications turn HTML into PDFs, images or previews on the server: invoices, reports, certificates, link previews and screenshots. When user-controlled content reaches that HTML without encoding, the rendering engine (a headless browser or an HTML-to-PDF library) executes it with the server's network position and file system, so injected markup or script can fetch internal URLs, read local files into the output document, or reach cloud metadata credentials. The control that matters most is running the renderer in an isolated, network-restricted sandbox with JavaScript and local file access disabled, while encoding all user data inserted into the HTML.

## 2. How the attack works

The renderer is a full or partial browser running inside your infrastructure. Whatever the HTML asks it to load, it loads from the server's point of view, and the result is drawn into a document the attacker can usually download.

In depth:
- **Injection point.** User fields (names, addresses, notes, uploaded Markdown or rich text) are concatenated into an HTML template without output encoding, the same root cause as [stored XSS](../08-web-application/04-stored-xss.md) but executed on the server.
- **Server-side resource loading.** Tags and CSS that load sub-resources (images, frames, stylesheets, fonts) make the renderer request internal hosts, admin interfaces or the cloud instance metadata service, and the response may be visible in the rendered output. This is [SSRF](../08-web-application/07-server-side-request-forgery-ssrf.md) through a document.
- **Local file access.** Engines that permit `file://` URLs, or that run with permissive local access flags, can embed local files such as configuration or credential files into the output.
- **Script execution.** Headless Chromium-based renderers run JavaScript by default; script can read responses from internal requests and write them into the page. Older libraries built on outdated WebKit engines carry unpatched browser vulnerabilities as well.
- **URL-to-screenshot features.** "Preview this link" or "render this URL" features accept a whole URL, which is SSRF directly, including redirects to internal addresses.

Real-world bug bounty reports have repeatedly shown invoice and report generators leaking cloud credentials through metadata endpoints, and several HTML-to-PDF libraries changed their defaults to block local file access after such reports.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker stores markup in a profile or document field"] --> B["Application builds HTML template with the field"]
    B --> C["Headless renderer loads sub-resources and runs script"]
    C --> D["Requests internal hosts, metadata service or local files"]
    D --> E["Content embedded in PDF or image returned to attacker"]
    P1["Context-aware output encoding and HTML sanitizer"] -.blocks.-> B
    P2["JavaScript and file access disabled in renderer"] -.blocks.-> C
    P3["Renderer in sandbox with deny-all egress"] -.blocks.-> D
    P4["IMDSv2 and metadata blocked from renderer network"] -.blocks.-> D
    D1["Egress denials and metadata access from renderer"] -.detects.-> D
```

## 4. Threat model

- **Preconditions:** user data reaches renderer HTML unencoded, or users can supply a URL to render; the renderer has network access to internal ranges or local files it can read.
- **Assets at risk / impact:** cloud credentials via metadata, internal services and admin panels, local secrets and configuration, other tenants' data on shared renderers, and the renderer host itself through browser exploits.
- **Affected environments:** headless Chromium or Firefox via automation libraries, HTML-to-PDF libraries and wrappers, serverless PDF functions, link-preview and screenshot services, email-to-PDF and report schedulers.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Template | Context-aware auto-escaping for all user data; sanitize allowed rich text | Prevent | P1 |
| Renderer | Disable JavaScript where layout does not need it | Prevent | P1 |
| Renderer | Block `file://` and non-allowlisted schemes; intercept and deny sub-resource requests | Prevent | P1 |
| Network | Run renderer in an isolated network with deny-all egress or allowlisted asset host | Prevent | P1 |
| Cloud | Enforce IMDSv2 with hop limit 1 and block metadata from renderer workloads | Prevent | P1 |
| Runtime | Unprivileged, read-only container, seccomp profile, per-job ephemeral instance | Prevent | P2 |
| Patching | Keep the browser engine current; retire libraries on unmaintained engines | Prevent | P2 |
| Monitoring | Alert on renderer egress denials and metadata requests | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory every server-side HTML-to-document or URL-to-image feature and the library and engine version behind it.
- Trace which user fields reach each template and whether the template engine auto-escapes them.
- Check renderer flags and options: JavaScript enabled, local file access allowed, request interception, sandbox mode.
- Map the renderer's network reachability: internal subnets, metadata endpoints, databases, admin interfaces.

### Phase 2 — Implement

1. **Encode at the template.** Use an auto-escaping template engine for renderer templates and pass rich text through an allowlist sanitizer that strips tags capable of loading resources.
2. **Lock down the headless browser.** Disable JavaScript and deny every request except an allowlisted asset origin.

```typescript
import puppeteer from "puppeteer";

const ASSET_ORIGIN = "https://assets.example.internal";

export async function renderPdf(html: string): Promise<Uint8Array> {
  const browser = await puppeteer.launch({ headless: true });
  try {
    const page = await browser.newPage();
    await page.setJavaScriptEnabled(false);
    await page.setRequestInterception(true);
    page.on("request", (request) => {
      const allowed = request.url().startsWith(ASSET_ORIGIN + "/") || request.url() === "about:blank";
      allowed ? request.continue() : request.abort();
    });
    await page.setContent(html, { waitUntil: "load" });
    return await page.pdf({ format: "A4" });
  } finally {
    await browser.close();
  }
}
```

3. **Library options.** For HTML-to-PDF wrappers, enable the option that disables local file access, disable JavaScript, and set a custom URL fetcher that refuses all schemes except allowlisted HTTPS.
4. **Isolate the network.** Deploy the renderer as its own workload with egress denied, for example a Kubernetes NetworkPolicy:

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: pdf-renderer-deny-egress
  namespace: rendering
spec:
  podSelector:
    matchLabels:
      app: pdf-renderer
  policyTypes: ["Egress"]
  egress: []   # assets are bundled into the image; no outbound traffic
```

5. **Protect metadata.** Require IMDSv2 with `HttpPutResponseHopLimit` 1 and give the renderer no cloud role, so even a successful request yields nothing useful.
6. **URL rendering features.** Resolve and validate destinations at connection time, disable redirects, and route through an egress proxy that blocks private and link-local ranges.

### Phase 3 — Roll out

- **Pilot:** move one generator into the isolated renderer service and compare output fidelity.
- **Broad:** migrate all generators; remove renderer code from main application containers.
- **Enforce:** block network egress for the renderer namespace; CI check that renderer launch options keep JavaScript and file access disabled.
- **Compatibility risks:** templates relying on remote fonts, images or chart scripts need assets bundled or pre-rendered. **Rollback:** allowlist the specific asset host temporarily instead of reopening egress.

### Owners and effort

| Task | Owner role | Effort (S/M/L) |
| --- | --- | --- |
| Renderer inventory and data-flow review | AppSec | S |
| Template encoding and sanitizer | Application developers | M |
| Isolated renderer service | Platform engineering | M |
| Network policy and metadata protection | Cloud / network engineering | S |
| Detection rules | Detection engineering | S |

## 7. Verification and testing

- **Unit tests:** template rendering of fields containing markup produces escaped text; renderer options assert JavaScript disabled and interception on.
- **Canary tests:** in a test environment, render a document whose content references an internal canary URL and a local canary file; assert the canary receives no request and the output contains no file content.
- **Network check:** from inside the renderer pod, confirm outbound connections to internal ranges and the metadata address fail.
- **Dependency check:** CI fails if the renderer engine version is older than the supported baseline.

## 8. Detection and monitoring

**Log sources:** renderer request-interception logs (blocked URLs), network flow logs and NetworkPolicy deny logs, cloud metadata access telemetry, container runtime alerts.

**Key signals:** blocked requests to private, loopback or link-local addresses from the renderer; any metadata request from renderer workloads; `file://` requests; renderer processes spawning shells.

```yaml
# Falco rule: shell or unexpected binary in renderer containers
- rule: Unexpected process in PDF renderer
  desc: Detect processes other than the browser in renderer containers
  condition: >
    spawned_process and container and k8s.ns.name = "rendering"
    and not proc.name in (node, chrome, chrome_crashpad, headless_shell)
  output: "Unexpected process in renderer (proc=%proc.cmdline pod=%k8s.pod.name)"
  priority: WARNING
```

**Expected false positives:** templates that still reference remote assets during migration, and browser helper processes not yet listed.

## 9. Incident response playbook

1. **Triage:** identify rendered documents containing internal content; review renderer logs for internal and metadata requests.
2. **Contain:** disable the feature or switch to the isolated renderer; block renderer egress.
3. **Eradicate:** rotate any cloud credentials or secrets reachable from the renderer host; fix template encoding.
4. **Recover:** purge generated documents with leaked content from storage and caches; notify affected tenants if cross-tenant data appeared.
5. **Lessons learned:** add canary tests to CI and make the isolated renderer the only supported path.

## 10. Implementation checklist

- [ ] All server-side renderers inventoried with engine versions
- [ ] Templates auto-escape user data; rich text sanitized
- [ ] JavaScript disabled in renderers unless required
- [ ] `file://` and non-allowlisted requests blocked
- [ ] Renderer runs isolated with deny-all egress
- [ ] Renderer has no cloud role; IMDSv2 hop limit 1
- [ ] URL-rendering features validate destinations at connect time
- [ ] Canary tests in CI for internal URL and local file access
- [ ] Alerts on renderer egress denials and metadata requests

## 11. References

- OWASP Server Side Request Forgery Prevention Cheat Sheet
- OWASP Cross Site Scripting Prevention Cheat Sheet
- Puppeteer documentation — request interception and `setJavaScriptEnabled`
- AWS documentation — Use IMDSv2 and configure the instance metadata options
- Kubernetes documentation — Network Policies
- MITRE CWE-918: Server-Side Request Forgery; CWE-73: External Control of File Name or Path
