# XPath injection

> **Category:** Web application · **Part:** Part II — Common · **Severity:** High · **Related:** [SQL injection](../08-web-application/01-sql-injection.md), [LDAP injection](../08-web-application/28-ldap-injection.md), [XML external entity (XXE)](../08-web-application/08-xml-external-entity-xxe.md), [XML bomb (billion laughs)](../16-denial-of-service/07-xml-bomb-billion-laughs.md), [Excessive data exposure](../19-api-security/04-excessive-data-exposure.md)
> **Standards:** CWE-643 / MITRE ATT&CK T1190 / CAPEC-83 / OWASP Top 10 2021 A03 Injection

## 1. Summary

XPath injection happens when an application builds an XPath expression from untrusted input, so attacker text changes which nodes of an XML document are selected. When XML files hold users, credentials, configuration or business data, this can bypass authentication or disclose the entire document. XPath has no permission model, so a successful injection typically exposes everything in the queried document. The control that matters most is passing input as XPath variables (or avoiding XPath over user input entirely) instead of concatenating it into the expression.

## 2. How the attack works

XPath 1.0 expressions such as `//user[name='VALUE' and pass='VALUE2']` are often assembled by string concatenation. If a value contains a quote, the attacker can close the literal and append new predicates.

In depth:
- **Predicate tampering.** Injected text can add an always-true condition to a predicate, so a lookup that should match one user with the right password matches the first user in the file, commonly an administrator.
- **Blind extraction.** XPath functions such as `string-length`, `substring`, `count` and `name` let an attacker ask yes or no questions about the document structure and content and infer it piece by piece from response differences, similar to blind SQL injection.
- **Whole-document access.** Unlike databases, XML documents have no per-node access control, and XPath can navigate to parents, siblings and the root. One injectable query therefore exposes every node, not just one table.
- **XPath 2.0 and XQuery.** Richer languages add functions such as `doc()` and `unparsed-text()` in some processors that can read other documents, and XQuery injection (CWE-652) has the same root cause with greater reach.
- **Related XML risks.** The same features often parse untrusted XML, so XXE and entity expansion denial of service frequently coexist with XPath injection.

It is less common than SQL injection but persists in legacy Java and .NET applications, SOAP services, XML-backed configuration stores, CMS platforms and appliances that store users in XML files.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker submits input with quotes and predicates"] --> B["App concatenates input into XPath expression"]
    B --> C["XPath engine evaluates altered expression"]
    C --> D["Always-true predicate or blind probing"]
    D --> E["Auth bypass or node disclosure"]
    E --> F["Entire XML document exposed"]
    V["Input validation and length limits"] -.blocks.-> A
    P["XPath variables via resolver or bound parameters"] -.blocks.-> B
    O["Replace XPath with object mapping"] -.blocks.-> B
    S["Sensitive data moved out of XML stores and hashed"] -.blocks.-> F
    H["Hardened parser with XXE disabled"] -.blocks.-> C
    C --> D1["XPath exception spike alerts"]
    D --> D2["High request rate on lookup endpoint"]
```

## 4. Threat model

- **Preconditions:** application code builds XPath or XQuery expressions with string concatenation or formatting; untrusted input reaches that code; the queried document contains data worth stealing or drives an authorization decision.
- **Assets at risk / impact:** authentication integrity, confidentiality of all data in the queried XML (credentials, configuration, PII), and availability if expensive expressions are evaluated.
- **Affected environments:** Java `javax.xml.xpath`, .NET `System.Xml.XPath` and `XmlDocument.SelectNodes`, Python `lxml`, PHP `DOMXPath`, XSLT processors, XML databases using XQuery, SOAP services and XML-file-backed user stores.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Code | XPath variables bound through a resolver or API parameters | Prevent | P1 |
| Code | Precompiled, constant XPath expressions only | Prevent | P1 |
| Design | Avoid XPath over user input; map XML to objects and query in code | Prevent | P2 |
| Data | Do not store credentials in XML files; store salted password hashes in a proper store | Prevent | P1 |
| Input | Allowlist validation and length limits for identifiers | Prevent | P2 |
| Parser | Disable DTDs and external entities on all XML parsers | Prevent | P1 |
| SDLC | SAST rules for XPath injection in CI | Prevent | P2 |
| Monitoring | XPath evaluation exceptions and anomalous lookup rates | Detect | P2 |
| Response | Credential rotation for data held in exposed documents | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Find XPath call sites: `XPath.compile`, `XPath.evaluate`, `SelectNodes`, `SelectSingleNode`, `XPathNavigator.Evaluate`, `lxml` `.xpath(`, PHP `DOMXPath::query`, and XQuery execution APIs.
- Flag expressions built with `+`, `String.format`, f-strings or interpolation.
- Inventory XML documents queried by these paths and what they contain (users, passwords, keys, configuration).
- Check the XML parser configuration used to load those documents for DTD and external entity settings.
- Run SAST (CodeQL `java/xml/xpath-injection`, `cs/xml/xpath-injection`, `py/xpath-injection`; Semgrep XPath rules) for a baseline.

### Phase 2 — Implement

1. **Bind variables in Java.** Use a constant expression with `$variables` and supply values through `XPathVariableResolver`; values are treated as strings, never as syntax.

```java
XPath xp = XPathFactory.newInstance().newXPath();
Map<QName, Object> vars = Map.of(new QName("name"), username);
xp.setXPathVariableResolver(vars::get);
XPathExpression expr = xp.compile("//user[name = $name]");  // constant
Node user = (Node) expr.evaluate(doc, XPathConstants.NODE);
if (user == null || !passwordMatches(user, password)) {
    throw new AuthenticationException("invalid credentials");
}
```

2. **Bind variables in Python lxml.** `lxml` accepts XPath variables as keyword arguments.

```python
from lxml import etree

parser = etree.XMLParser(resolve_entities=False, no_network=True)
tree = etree.parse("users.xml", parser)

def find_user(username: str):
    if not username.isalnum() or len(username) > 64:
        raise ValueError("invalid username")
    nodes = tree.xpath("//user[name = $n]", n=username)  # bound variable
    return nodes[0] if nodes else None
```

3. **.NET.** `XPathExpression.SetContext` with a custom `XsltContext` that resolves variables enables binding; where that is impractical, load the XML into typed objects (`XmlSerializer` or LINQ to XML) and filter in code, comparing values with ordinary equality.

```csharp
var doc = XDocument.Load(path);
var user = doc.Descendants("user")
    .FirstOrDefault(u => (string)u.Element("name") == username); // no XPath text
```

4. **Never compare passwords inside XPath.** Look up the user node by identifier, then verify a salted password hash (bcrypt, scrypt, Argon2) in code; move credentials out of XML files into a proper identity store.
5. **Escape only as a last resort.** If concatenation cannot be removed, validate against a strict allowlist; XPath 1.0 has no escape for quotes within literals, so build literals with `concat()` from quote-free pieces using a vetted helper rather than ad hoc replacements.
6. **Harden the parser.** Disable DTDs and external entities when loading documents (Java `XMLConstants.FEATURE_SECURE_PROCESSING` and `http://apache.org/xml/features/disallow-doctype-decl`; .NET `DtdProcessing.Prohibit`; `lxml` `resolve_entities=False`).
7. **Limit cost.** Cap input length and request rate on lookup endpoints to slow blind extraction.
8. **SAST gate in CI** with XPath injection queries failing on new findings.

### Phase 3 — Roll out

- **Pilot:** authentication and account-lookup paths that query XML user stores.
- **Broad:** refactor remaining search and SOAP handlers; migrate credentials out of XML.
- **Enforce:** SAST blocking; code review rule that XPath strings must be compile-time constants.
- **Compatibility risks:** behavior changes where code relied on partial-match semantics; migrating credential storage requires a password re-hash or reset plan. **Rollback:** keep the old data store read-only during migration; do not reintroduce concatenation.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Refactor to bound variables or object mapping | Application developers | M |
| Move credentials out of XML stores | Application developers / identity team | M |
| Parser hardening | Application developers | S |
| SAST rules in CI | AppSec / DevOps | S |
| Detection rules | SOC / detection engineering | S |

## 7. Verification and testing

- **Unit tests:** pass quotes, brackets and XPath keywords as usernames and assert no node or exactly the literal match is returned, and no exception reveals the expression.

```java
@Test
void quoteInUsernameIsLiteral() throws Exception {
    assertNull(repo.findUser("o'neil"));            // not present in fixture
    assertNotNull(repo.findUser("alice"));          // normal lookup still works
    assertNull(repo.findUser("alice']"));           // syntax chars stay literal
}
```

- **Code check:** a grep or Semgrep rule in CI confirms that arguments to `compile`, `evaluate`, `SelectNodes` and `.xpath(` are string constants.
- **Parser check:** tests confirm documents with a DOCTYPE are rejected.
- **DAST:** authorized, in-scope scan of XML-backed endpoints in staging.

## 8. Detection and monitoring

**Log sources:** application error logs (XPath evaluation exceptions such as `XPathExpressionException` in Java or `XPathException` in .NET), authentication logs, WAF and API gateway logs.

**Key signals:**
- Spikes of XPath syntax or evaluation exceptions from one client or endpoint.
- Usernames or search terms containing quotes, brackets or XPath function names.
- High request rates with small input variations on a single lookup endpoint (blind probing).
- Logins as privileged users from unusual sources after such activity.

```kql
// Placeholder table: AppExceptions_CL
AppExceptions_CL
| where ExceptionType has_any ("XPathExpressionException", "XPathException")
| summarize errors = count(), endpoints = make_set(Endpoint, 5)
    by ClientIP, bin(TimeGenerated, 10m)
| where errors > 10
```

**Expected false positives:** legitimate names with apostrophes, malformed but benign client requests, and authorized scanners.

## 9. Incident response playbook

1. **Triage:** identify the endpoint and expression, correlate exception spikes with successful responses, and determine which nodes could have been returned.
2. **Contain:** deploy the variable-binding fix or disable the endpoint; block offending sources; revoke sessions created through suspected bypass.
3. **Scope:** treat the entire queried document as potentially exposed; list credentials, keys and personal data it contains.
4. **Eradicate:** remove concatenated expressions, add regression tests, and search for the same pattern in other services.
5. **Recover:** rotate any secrets and reset passwords stored in the document, move them to a proper store, and meet notification obligations for personal data.
6. **Lessons learned:** add XPath sinks to SAST custom rules and reduce sensitive data held in XML files.

## 10. Implementation checklist

- [ ] All XPath and XQuery call sites inventoried
- [ ] Expressions are compile-time constants with bound variables
- [ ] .NET lookups use variable binding or object mapping instead of XPath text
- [ ] Passwords never compared inside XPath; salted hashes verified in code
- [ ] Credentials and secrets moved out of XML files
- [ ] Allowlist validation and length limits on identifiers
- [ ] DTDs and external entities disabled on all XML parsers
- [ ] Rate limiting on lookup endpoints
- [ ] SAST XPath injection rules blocking in CI
- [ ] Alerts on XPath exception spikes
- [ ] Incident playbook treats the whole document as exposed

## 11. References

- OWASP Web Security Testing Guide — Testing for XPath Injection
- OWASP Injection Prevention Cheat Sheet
- OWASP XML External Entity Prevention Cheat Sheet
- OWASP Top 10 2021 — A03 Injection
- MITRE CWE-643: Improper Neutralization of Data within XPath Expressions
- MITRE CWE-652: Improper Neutralization of Data within XQuery Expressions
- MITRE CAPEC-83: XPath Injection
- W3C XML Path Language (XPath) 1.0 Recommendation
