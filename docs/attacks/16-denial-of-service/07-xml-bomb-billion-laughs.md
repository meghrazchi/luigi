# XML bomb (billion laughs)

> **Category:** Denial of service & abuse · **Part:** Part II — Common · **Severity:** Medium · **Related:** [XML external entity (XXE)](../08-web-application/08-xml-external-entity-xxe.md), [Zip bomb and decompression bomb](../16-denial-of-service/08-zip-bomb-and-decompression-bomb.md), [Resource exhaustion](../16-denial-of-service/03-resource-exhaustion.md), [SAML signature wrapping](../09-authentication-session/14-saml-signature-wrapping.md), [Hash-collision DoS](../16-denial-of-service/09-hash-collision-dos.md)
> **Standards:** CWE-776 / CWE-400 / MITRE ATT&CK T1499.004 / CAPEC-197 / OWASP Top 10 2021 A05 Security Misconfiguration

## 1. Summary

An XML bomb is a small XML document whose document type definition (DTD) declares entities that expand into other entities, so a few kilobytes of input grow into gigabytes of text once the parser expands them. The "billion laughs" form uses nested entity definitions; the "quadratic blowup" form repeats one large entity many times. Either can exhaust memory and CPU on any service that parses untrusted XML. The control that matters most is configuring every XML parser to reject DTDs entirely (or at least disable entity expansion) and to enforce size and depth limits, which also removes XXE.

## 2. How the attack works

XML allows a document to carry an inline DTD that declares internal entities — named text replacements. A parser that honours the DTD replaces each entity reference with its value, recursively.

In depth:
- **Exponential expansion (billion laughs).** Each entity is defined as several references to the previous entity. With about ten levels of tenfold nesting, one reference at the top expands to roughly a billion copies of a short string. The input stays under a kilobyte while expanded text reaches gigabytes, exhausting heap and CPU.
- **Quadratic blowup.** One entity holds a long string (tens of kilobytes) and the document references it tens of thousands of times. This avoids the nesting that some parsers detect and still produces hundreds of megabytes; it can evade limits that count only nesting depth.
- **External entity variants.** Entities pointing to external resources can make the parser fetch slow or endless streams; that overlaps with XXE.
- **Other XML resource exhaustion.** Very deep element nesting, huge numbers of attributes, or extremely long names can also exhaust stack or memory in some parsers, and the same idea applies to YAML ("YAML bomb" using anchors and aliases).

Where it shows up: SOAP and XML-RPC web services, SAML assertions and metadata, RSS/Atom feed readers, Office Open XML and SVG uploads (both XML inside), XMPP, configuration import features, and any API that accepts `application/xml`. Many modern parsers now have default limits (for example the JDK's `jdk.xml.entityExpansionLimit`, libxml2's protections unless `XML_PARSE_HUGE` is set), but older libraries, custom configurations and some language defaults still expand entities. The Python standard library documentation explicitly lists billion-laughs and quadratic-blowup exposure per parser, and recommends `defusedxml` for untrusted data.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker submits small XML with inline DTD"] --> B["Service accepts XML body or upload"]
    B --> C["Parser reads DTD and entity declarations"]
    C --> D["Recursive entity expansion"]
    D --> E["Memory and CPU exhaustion"]
    E --> F["Worker crash or service outage"]
    SZ["Request size limits at gateway"] -.blocks.-> B
    ND["Disallow DOCTYPE in parser"] -.blocks.-> C
    EL["Entity expansion limits"] -.blocks.-> D
    RL["Container memory and CPU limits plus timeouts"] -.blocks.-> F
    WF["WAF rule flagging DOCTYPE in request bodies"] -.blocks.-> B
    C --> D1["Parser limit exceptions logged"]
    E --> D2["OOM kills and memory spike alerts"]
```

## 4. Threat model

- **Preconditions:** an endpoint parses attacker-supplied XML (directly, inside an upload such as DOCX/SVG, or inside a protocol such as SAML or SOAP); the parser processes inline DTDs and expands internal entities without strict limits.
- **Assets at risk / impact:** availability of the parsing service and anything sharing its host or process; for single-threaded or shared runtimes, one request can stall the whole service. Repeated requests can keep a cluster in a crash loop.
- **Affected environments:** Java (DOM/SAX/StAX, JAXB, older Xerces), .NET (`XmlDocument`/`XmlTextReader` on older frameworks), Python (`xml.etree`, `minidom`, `lxml` depending on options), PHP (`libxml`, `SimpleXML`, `DOMDocument`), Ruby (REXML, Nokogiri), Node XML libraries, and appliances and middleware parsing XML.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Code | Disallow DOCTYPE declarations in all parsers handling untrusted XML | Prevent | P1 |
| Code | Use hardened wrappers (`defusedxml`, secure parser factories) | Prevent | P1 |
| Code | Entity expansion, depth and total-size limits where DTDs are required | Prevent | P1 |
| Gateway | Maximum request body size and content-type allowlist | Prevent | P2 |
| Runtime | Per-request timeouts, container memory limits, isolated parsing workers | Prevent | P2 |
| Edge | WAF rule detecting DOCTYPE/ENTITY in request bodies | Detect | P3 |
| SDLC | SAST rules for insecure XML parser configuration | Prevent | P2 |
| Monitoring | Alerts on parser limit errors and OOM events | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Find every XML entry point: SOAP/XML APIs, SAML endpoints, file uploads that are XML containers (DOCX, XLSX, SVG, KML), feed importers, and configuration imports.
- Grep for parser construction: `DocumentBuilderFactory`, `SAXParserFactory`, `XMLInputFactory`, `XmlDocument`, `XmlReader.Create`, `xml.etree`, `lxml.etree.XMLParser`, `simplexml_load_string`, `DOMDocument::loadXML`, `Nokogiri::XML`.
- Run SAST (CodeQL `java/xxe`, `py/xxe`, `cs/xml/insecure-dtd-handling`; Semgrep XML rules) — most XXE findings also indicate bomb exposure.
- Check library and runtime versions; note any use of `XML_PARSE_HUGE`, `huge_tree=True` or raised `jdk.xml.*` limits.

### Phase 2 — Implement

1. **Java: disallow DOCTYPE** on every factory (this blocks both XML bombs and XXE):

```java
DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
dbf.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
dbf.setXIncludeAware(false);
dbf.setExpandEntityReferences(false);
DocumentBuilder db = dbf.newDocumentBuilder();
Document doc = db.parse(inputStream);
```

For StAX, set `XMLInputFactory.SUPPORT_DTD` to `false`. JDK system properties such as `jdk.xml.entityExpansionLimit` and `jdk.xml.totalEntitySizeLimit` provide a backstop; never raise them for untrusted input.

2. **Python: use `defusedxml`**, which raises an exception on entity declarations by default:

```python
from defusedxml import ElementTree as ET
from defusedxml import EntitiesForbidden, DTDForbidden

def parse_untrusted(data: bytes):
    try:
        return ET.fromstring(data, forbid_dtd=True)
    except (EntitiesForbidden, DTDForbidden):
        raise ValueError("DTDs and entities are not allowed")
```

With `lxml`, construct `etree.XMLParser(resolve_entities=False, no_network=True, huge_tree=False)`; and do not enable `huge_tree` on untrusted input.

3. **.NET:** on .NET Framework 4.5.2+ and .NET Core/5+, `XmlDocument` and `XmlReader` defaults are safe, but set it explicitly:

```csharp
var settings = new XmlReaderSettings {
    DtdProcessing = DtdProcessing.Prohibit,
    XmlResolver = null,
    MaxCharactersFromEntities = 1024,
    MaxCharactersInDocument = 10_000_000
};
using var reader = XmlReader.Create(stream, settings);
```

4. **PHP:** keep libxml2 at 2.9 or later (entity loading disabled by default), never pass `LIBXML_NOENT` or `LIBXML_DTDLOAD` for untrusted input, and never pass `LIBXML_PARSEHUGE`.
5. **Limit request sizes** at the gateway or server (for example nginx `client_max_body_size`, IIS `maxAllowedContentLength`) appropriate to each XML endpoint.
6. **Isolate parsing** of uploads (DOCX, SVG) in a worker with memory and CPU limits and a timeout, so a bomb kills one job rather than the service.
7. **Prefer JSON** or a schema-constrained format for new APIs where XML features such as DTDs are not needed.
8. **SAST gate:** fail CI on new insecure-parser findings.

### Phase 3 — Roll out

- **Pilot:** apply parser hardening to the highest-exposure endpoints (public SOAP/SAML/upload) and run regression tests on real partner documents.
- **Broad:** introduce a shared, hardened parser factory or helper in each language and migrate callers to it; add lint rules banning direct factory construction.
- **Enforce:** SAST blocking for insecure XML configuration; library version floors in dependency policy.
- **Compatibility risks:** some legitimate formats embed a DOCTYPE (older SOAP stacks, some document formats, XHTML); where a DTD is genuinely needed, allow it only with expansion limits and no external resolution. **Rollback:** feature-flag the stricter parser per endpoint.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| XML entry-point and parser inventory | AppSec / developers | S |
| Harden parser configuration per language | Application developers | M |
| Shared safe-parser helper and lint rules | Platform / AppSec | M |
| Gateway size limits and parsing isolation | Platform / SRE | S |
| SAST gate | DevOps / AppSec | S |
| Monitoring for parser errors and OOM | SRE / SOC | S |

## 7. Verification and testing

- **Unit tests:** feed a document containing a DOCTYPE with an entity declaration (a benign one-level test fixture is sufficient) and assert the parser rejects it.

```python
import pytest
from myapp.xmlutil import parse_untrusted

DOC = b'<?xml version="1.0"?><!DOCTYPE r [<!ENTITY a "x">]><r>&a;</r>'

def test_dtd_rejected():
    with pytest.raises(ValueError):
        parse_untrusted(DOC)
```

- **Configuration review:** grep confirms no `LIBXML_NOENT`, `LIBXML_PARSEHUGE`, `huge_tree=True`, `DtdProcessing.Parse` or raised `jdk.xml` limits in production code.
- **SAST:** CI shows zero insecure-XML-parser findings.
- **DAST:** an authorized, in-scope scan (for example OWASP ZAP or Burp Suite active scan against staging) includes XML entity checks and reports no expansion.
- **Resilience:** in a staging environment, confirm the parsing worker's memory limit and timeout terminate an oversized job without affecting other requests.

## 8. Detection and monitoring

**Log sources:** application logs (parser exceptions), WAF logs, container/orchestrator events (OOMKilled), host memory metrics, APM traces.

**Key signals:**
- Parser limit exceptions: Java `JAXP00010001` entity-expansion-limit messages, `DTDForbidden`/`EntitiesForbidden` in Python, `XmlException` about DTD prohibition in .NET.
- Requests with `<!DOCTYPE` or `<!ENTITY` in bodies to endpoints that never expect them.
- Memory spikes and OOM kills correlated with XML requests.

```yaml
title: XML DTD or entity declaration in request body
logsource:
  category: webserver   # requires request-body logging, e.g. WAF logs
detection:
  selection:
    request_body|contains:
      - '<!DOCTYPE'
      - '<!ENTITY'
  condition: selection
falsepositives:
  - Legacy SOAP or document integrations that include a DOCTYPE
level: medium
```

**Expected false positives:** legacy partners sending DOCTYPEs, XHTML content, and authorized security scanners.

## 9. Incident response playbook

1. **Triage:** correlate memory spikes or crashes with XML requests; capture a sample body from WAF or debug logs for analysis in a safe environment.
2. **Contain:** block the source and add a WAF rule rejecting DOCTYPE on the affected endpoint; reduce the endpoint's body size limit; scale or restart crashed workers.
3. **Eradicate:** apply the parser hardening and deploy; search the codebase for the same parser pattern.
4. **Recover:** confirm stable memory; replay legitimate queued requests if any were dropped.
5. **Lessons learned:** add the endpoint to the XML inventory, add a regression test, and consider whether the same endpoint is also exposed to XXE (same root cause) and needs a data-exposure review.

## 10. Implementation checklist

- [ ] Inventory of all XML-accepting endpoints and XML-based upload formats
- [ ] Java factories set `disallow-doctype-decl` and secure processing
- [ ] Python uses `defusedxml` or a hardened `lxml` parser
- [ ] .NET readers use `DtdProcessing.Prohibit` and character limits
- [ ] PHP never uses `LIBXML_NOENT`, `LIBXML_DTDLOAD` or `LIBXML_PARSEHUGE` on untrusted input
- [ ] Request body size limits per XML endpoint
- [ ] Upload parsing isolated with memory limits and timeouts
- [ ] SAST rules for insecure XML parsers block CI
- [ ] Unit tests assert DTDs are rejected
- [ ] Alerts on parser-limit exceptions and OOM kills
- [ ] WAF rule (detect mode at least) for DOCTYPE in bodies

## 11. References

- OWASP XML External Entity Prevention Cheat Sheet
- OWASP Denial of Service Cheat Sheet
- MITRE CWE-776: Improper Restriction of Recursive Entity References in DTDs ('XML Entity Expansion')
- MITRE CAPEC-197: Exponential Data Expansion
- Python documentation — "XML vulnerabilities" section of the xml package, and the defusedxml project
- Oracle Java API for XML Processing (JAXP) Security Guide
- Microsoft documentation — XmlReaderSettings.DtdProcessing and XML security considerations
- NIST SP 800-53 Rev. 5 — SI-10 Information Input Validation, SC-5 Denial-of-Service Protection
