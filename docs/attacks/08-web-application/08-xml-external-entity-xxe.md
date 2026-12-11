# XML external entity (XXE)

> **Category:** Web application · **Part:** Part II — Common · **Severity:** High · **Related:** [Server-side request forgery (SSRF)](../08-web-application/07-server-side-request-forgery-ssrf.md), [SSRF to cloud metadata](../14-cloud-container/04-ssrf-to-cloud-metadata.md), [Path traversal](../08-web-application/10-path-traversal.md), [Insecure deserialization](../08-web-application/15-insecure-deserialization.md), [Data exfiltration](../15-cryptography-data/07-data-exfiltration.md)
> **Standards:** CWE-611 / CAPEC-221 / OWASP Top 10 2021 A05 Security Misconfiguration (XXE)

## 1. Summary

XXE happens when an XML parser resolves external entities declared in user-supplied XML. That lets an attacker read local files, reach internal URLs (SSRF), or exhaust resources. Many parsers still resolve entities by default, and XML hides inside SVG, Office documents, SAML and SOAP. The most important control is to disable DTD processing entirely (or at least external entities) in every parser that handles untrusted input, using a safe wrapper library where one exists.

## 2. How the attack works

An XML parser resolves external entities defined in user-supplied XML. That lets the attacker read local files or trigger SSRF.

A declared entity that points at a local file URI (for example `file:///etc/passwd`) or an internal URL gets expanded into the parsed document, so the response leaks the file's contents. Blind variants send the data out-of-band to a server the attacker controls. Related DTD abuses include recursive entity expansion ("billion laughs"), which causes denial of service, and XInclude processing.

Often-overlooked entry points: SVG image uploads, DOCX/XLSX/PPTX (zipped XML), SAML assertions, SOAP/WS-* services, RSS/Atom importers, XML-RPC, configuration import features, and any `Content-Type` switch where a JSON endpoint also accepts XML.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker submits XML with DOCTYPE and entity"] --> B["App passes input to XML parser"]
    B --> C["Parser processes DTD"]
    C --> D["Parser resolves external entity"]
    D --> E["Local file or internal URL read"]
    E --> F["Data returned in response or sent out-of-band"]
    S1["Prefer JSON and reject XML content types"] -.blocks.-> B
    S2["disallow-doctype-decl or DtdProcessing Prohibit"] -.blocks.-> C
    S3["External entities and XInclude disabled, resolver null"] -.blocks.-> D
    S4["Least-privilege file access for service"] -.blocks.-> E
    S5["Egress filtering from XML service"] -.blocks.-> F
    C --> L1["DOCTYPE rejected exception logged"]
    F --> L2["Unexpected outbound connection alert"]
```

## 4. Threat model

- **Preconditions:** the application parses XML (or XML-based formats) from an untrusted source; the parser has DTD processing and external entity resolution on (the default in many older Java, .NET Framework and libxml2-based configurations); for exfiltration, the parser can reach the network or the response reflects parsed content.
- **Assets at risk / impact:** local files readable by the service account (config, keys, credentials), internal services reachable by SSRF including cloud metadata, availability (entity expansion DoS), and sometimes source code.
- **Affected environments:** Java (JAXP, `DocumentBuilderFactory`, `SAXParserFactory`, `XMLInputFactory`, JAXB), .NET (`XmlDocument`, `XmlReader`, especially before .NET Framework 4.5.2), PHP (libxml), Python (`xml.etree`, `lxml`, `xml.dom.minidom`), Ruby, Node XML libraries, SAML SPs/IdPs, document-processing pipelines.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Parser config | Disallow DOCTYPE declarations | Prevent | P1 |
| Parser config | Disable external general/parameter entities, external DTD loading, XInclude | Prevent | P1 |
| Library | Safe wrappers (`defusedxml`), current XML libraries | Prevent | P1 |
| Architecture | Prefer JSON for new APIs; reject unexpected XML content types | Prevent | P2 |
| Upload handling | Sanitize or rasterize SVG; parse Office docs with hardened parsers | Prevent | P2 |
| Host/network | Least-privilege service account, egress filtering for XML services | Prevent | P2 |
| Build | SAST rules (CodeQL `java/xxe`, Semgrep XXE rules) | Detect | P1 |
| Monitoring | Parser exceptions, WAF DOCTYPE/ENTITY hits, outbound connection alerts | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Search the code for parser instantiation: `DocumentBuilderFactory`, `SAXParserFactory`, `XMLInputFactory`, `TransformerFactory`, `SchemaFactory`, `XmlDocument`, `XmlReader.Create`, `simplexml_load_string`, `DOMDocument::loadXML`, `lxml.etree.fromstring`, `xml.etree.ElementTree`.
- List XML entry points, including SVG, DOCX/XLSX, SAML, SOAP and feed importers.
- Record XML library versions from the SBOM and flag outdated ones.
- Check whether endpoints that accept JSON also accept `application/xml` or `text/xml`.

### Phase 2 — Implement

1. **Java:** on `DocumentBuilderFactory`/`SAXParserFactory`, set `http://apache.org/xml/features/disallow-doctype-decl` to true. For `XMLInputFactory`, set `XMLInputFactory.SUPPORT_DTD` to false and `IS_SUPPORTING_EXTERNAL_ENTITIES` to false.
2. **Python:** parse untrusted XML with `defusedxml` (`defusedxml.ElementTree.fromstring`). With lxml, use `XMLParser(resolve_entities=False, no_network=True)`.
3. **.NET:** set `XmlReaderSettings.DtdProcessing = DtdProcessing.Prohibit` and `XmlResolver = null`. **PHP 8** has external entity loading off by default; don't pass `LIBXML_NOENT`.
4. Keep XML libraries current. Check SVG, DOCX/XLSX, SAML and SOAP handlers, which are often-overlooked XML entry points.
5. Use JSON for new APIs.
6. Centralize parsing in one factory or helper module so every caller gets the hardened configuration.

Java `DocumentBuilderFactory`:

```java
DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
dbf.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
dbf.setXIncludeAware(false);
dbf.setExpandEntityReferences(false);
```

Java StAX:

```java
XMLInputFactory xif = XMLInputFactory.newInstance();
xif.setProperty(XMLInputFactory.SUPPORT_DTD, false);
xif.setProperty(XMLInputFactory.IS_SUPPORTING_EXTERNAL_ENTITIES, false);
```

.NET:

```csharp
var settings = new XmlReaderSettings
{
    DtdProcessing = DtdProcessing.Prohibit,
    XmlResolver = null
};
using var reader = XmlReader.Create(stream, settings);
```

Python:

```python
import defusedxml.ElementTree as ET
from lxml import etree

root = ET.fromstring(untrusted_bytes)  # raises on DTD/entity abuse

parser = etree.XMLParser(resolve_entities=False, no_network=True,
                         load_dtd=False, huge_tree=False)
doc = etree.fromstring(untrusted_bytes, parser)
```

### Phase 3 — Roll out

- **Pilot:** ship the hardened parser factory behind a feature flag on one service and watch for parse failures on legitimate documents.
- **Broad:** migrate all parser call sites to the shared factory and enable SAST gating.
- **Enforce:** make SAST XXE findings build-blocking and reject XML content types on JSON endpoints.
- **Compatibility risks:** legitimate documents that include a DOCTYPE (some industry formats, older SOAP clients). For those, keep DTDs on but disable external entities and loading of external DTDs, and validate against a locally bundled schema. SAML libraries must be upgraded rather than patched by hand.
- **Rollback:** the feature flag on the parser factory, applied per format and never globally.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Parser and entry point inventory | AppSec engineer | M |
| Shared hardened parser factory | Backend engineers | S |
| Migrate call sites, including SVG/Office/SAML | Service owners | M |
| Library upgrades | Platform/dependency owners | M |
| SAST rule gating in CI | DevSecOps | S |
| Egress and detection rules | Platform and security operations | S |

## 7. Verification and testing

- A unit test feeds the parser a document that contains a DOCTYPE and asserts that it throws.
- SAST (CodeQL `java/xxe`, Semgrep XXE rules) reports no unsafe parser instantiation.
- A dependency scan confirms XML libraries are on supported versions.
- Authorized, in-scope testing in staging confirms that file-upload paths (SVG, DOCX) and SAML endpoints reject DTDs.

```python
import pytest
from defusedxml import DTDForbidden
import defusedxml.ElementTree as ET

def test_doctype_rejected():
    doc = b'<?xml version="1.0"?><!DOCTYPE r [<!ELEMENT r ANY>]><r/>'
    with pytest.raises(DTDForbidden):
        ET.fromstring(doc, forbid_dtd=True)
```

The Java equivalent: build a document with a DOCTYPE and assert that `DocumentBuilder.parse` throws `SAXParseException`.

## 8. Detection and monitoring

- **Log sources:** application logs (parser exceptions about a disallowed DOCTYPE), WAF logs, network/egress logs from XML-processing services, and file-access audit logs.
- **Key signals:** parser exceptions about a disallowed DOCTYPE; WAF hits for `<!DOCTYPE`/`<!ENTITY` in request bodies; unexpected outbound connections (HTTP, FTP, DNS) from the XML-processing service.

Example (Splunk SPL):

```spl
index=app ("DOCTYPE is disallowed" OR "DtdProcessing" OR "DTDForbidden" OR "EntitiesForbidden")
| stats count values(uri_path) AS paths BY src_ip, service
| where count >= 3
```

- **Expected false positives:** legitimate partner integrations that send a DOCTYPE, security scanners run by the organization, and SOAP clients with legacy headers.

## 9. Incident response playbook

1. **Triage:** find the endpoint and parser. Check logs for DOCTYPE-bearing requests and outbound connections from the service, and identify which files or URLs could have been read.
2. **Contain:** block XML content types or the affected upload type at the WAF, apply egress deny for the service, and disable the feature if needed.
3. **Eradicate:** apply the hardened parser configuration or library upgrade, then redeploy.
4. **Recover:** rotate any secret readable by the service account (config files, keys, cloud credentials if metadata was reachable) and review downstream use of those secrets.
5. **Lessons learned:** route all parsing through the shared factory, add a SAST gate, and add the entry point to the XML inventory.

## 10. Implementation checklist

- [ ] Inventory all XML parsers and XML-based inputs (SVG, Office, SAML, SOAP, feeds)
- [ ] DOCTYPE disallowed (or external entities and external DTDs disabled) in every parser
- [ ] XInclude disabled and resolvers set to null/none
- [ ] Python uses `defusedxml`; lxml uses `resolve_entities=False, no_network=True`
- [ ] .NET uses `DtdProcessing.Prohibit` and `XmlResolver = null`
- [ ] PHP never passes `LIBXML_NOENT`
- [ ] XML libraries and SAML stacks on current versions
- [ ] JSON endpoints reject XML content types
- [ ] Unit test proving DOCTYPE rejection in CI
- [ ] SAST XXE rules gate the build
- [ ] Egress filtering for XML-processing services
- [ ] Alerts on DOCTYPE parser exceptions and WAF hits

## 11. References

- OWASP XML External Entity Prevention Cheat Sheet
- OWASP Top 10 2021 A05: Security Misconfiguration
- Python documentation: XML vulnerabilities (`xml` package), and `defusedxml` project documentation
- lxml documentation: parser options
- Oracle Java documentation: JAXP Security Guide
- Microsoft Learn: `XmlReaderSettings.DtdProcessing`
- PHP manual: libxml constants
- CodeQL query help: `java/xxe`
- MITRE CWE-611, CWE-776 (entity expansion)
