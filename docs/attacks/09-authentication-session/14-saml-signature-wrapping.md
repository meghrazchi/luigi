# SAML signature wrapping

> **Category:** Authentication & session · **Part:** Part II — Common · **Severity:** Critical · **Related:** [Golden SAML](../18-active-directory-identity/12-golden-saml.md), [Single sign-on misconfiguration](../09-authentication-session/20-single-sign-on-misconfiguration.md), [XML external entity (XXE)](../08-web-application/08-xml-external-entity-xxe.md), [Broken authentication](../09-authentication-session/06-broken-authentication.md), [JWT attacks](../09-authentication-session/07-jwt-attacks.md)
> **Standards:** CWE-347 / OWASP Top 10 2021 A07 Identification and Authentication Failures

## 1. Summary

SAML signature wrapping (XSW) exploits a gap between the code that verifies an XML signature and the code that reads the assertion: the signature check succeeds on one (genuinely signed) element while the service provider pulls the user identity from a different, unsigned element placed elsewhere in the document. The result is authentication as any user — often an administrator — with no credentials and no compromise of the identity provider. The control that matters most is using a maintained, current SAML library and consuming only the exact element the signature verifier returns, after strict schema and structure checks.

## 2. How the attack works

An XML digital signature references the element it protects by ID (`Reference URI="#_abc"`). Verification computes a digest over that referenced element and checks the signature over the digest. Nothing in XML-DSig forces the application to use that same element afterwards. If the service provider (SP) verifies the signature and then separately searches the document — for example "the first `Assertion`" or an XPath like `//Assertion/Subject/NameID` — the two steps can resolve to different nodes.

In depth:
- **Wrapping.** An attacker who holds any validly signed response or assertion (their own login, or one captured elsewhere) relocates the signed element inside an unexpected container and inserts a forged, unsigned assertion where the SP's business logic looks. The signature still verifies; the SP reads the forged identity.
- **Variants.** Published research catalogued many XSW permutations (signature on response vs assertion, enveloped vs detached, duplicate IDs, placement in `Extensions` or `Object` elements). Each targets a different mismatch between verifier and consumer.
- **Parser differentials.** Using one XML parser to verify and another to extract (or a parser that handles comments, namespaces, entities or duplicate attributes differently) creates the same gap; comment-truncation of `NameID` values is a known related flaw.
- **Unsigned-assertion acceptance.** SPs that accept a response when only some parts are signed, or that skip verification when the signature element is missing, are trivially bypassed.
- **Real-world context.** The 2012 academic study "On Breaking SAML: Be Whoever You Want to Be" found XSW in the majority of evaluated frameworks; more recently ruby-saml (CVE-2024-45409, and parser-differential CVE-2025-25291/25292) and other libraries needed fixes, affecting downstream products such as GitLab.

XSW differs from Golden SAML: no signing key is stolen. It is purely a validation bug on the SP side, so it is fixed by patching and hardening SP code and libraries.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker obtains any validly signed SAML message"] --> B["Signed element relocated and forged assertion inserted"]
    B --> C["SP verifies signature on referenced element"]
    C --> D["SP business logic reads a different assertion"]
    D --> E["Session issued for forged identity"]
    E --> F["Admin access or tenant takeover"]
    P["Patched maintained SAML library"] -.blocks.-> C
    X["Schema validation and single-assertion rule"] -.blocks.-> B
    U["Use only the element returned by verifier"] -.blocks.-> D
    K["Pinned IdP cert, audience, recipient, InResponseTo checks"] -.blocks.-> E
    M["MFA and admin step-up at SP"] -.blocks.-> F
    C --> D1["Alert on multiple assertions or ID mismatches"]
    E --> D2["SP login with no matching IdP sign-in event"]
```

## 4. Threat model

- **Preconditions:** the SP uses a vulnerable or home-grown SAML implementation where signature verification and data extraction are decoupled; the attacker can obtain one validly signed SAML message from the same IdP (often by simply being a low-privileged user); the SP accepts the response at its Assertion Consumer Service.
- **Assets at risk / impact:** authentication bypass to any account including administrators; cross-tenant access in multi-tenant SaaS; downstream data, code repositories and admin functions of the SP.
- **Affected environments:** service providers built on SAML libraries (ruby-saml, python3-saml, OneLogin toolkits, OpenSAML, Shibboleth SP, Spring Security SAML, ITfoxtec, passport-saml/node-saml, xmlsec-based stacks), custom integrations, and IdP-initiated SSO endpoints.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Library | Use a maintained SAML library; patch promptly on security advisories | Prevent | P1 |
| Code | Consume only the element(s) the verifier reports as signed | Prevent | P1 |
| Code | Require signed assertions (and ideally signed responses); reject unsigned | Prevent | P1 |
| Code | Strict schema validation; reject multiple assertions and duplicate IDs | Prevent | P1 |
| Trust | Pin the IdP signing certificate from metadata; never use the cert embedded in the message | Prevent | P1 |
| Protocol | Validate `Audience`, `Recipient`, `Destination`, `InResponseTo`, `NotOnOrAfter`; replay cache by assertion ID | Prevent | P2 |
| Parser | Disable DTDs and external entities; one parser for verify and extract | Prevent | P2 |
| Account | MFA or step-up for admin actions at the SP | Prevent | P2 |
| Monitoring | Correlate SP logins with IdP sign-in logs; alert on structural anomalies | Detect | P2 |
| Response | Session revocation and SP audit playbook | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory every SAML SP you operate or build: product, library and version, signed-element requirements, IdP-initiated vs SP-initiated.
- Use SCA (Dependabot, Snyk, OWASP Dependency-Check) to flag SAML/XML security libraries with known CVEs (ruby-saml, xmlsec, node-saml, python3-saml).
- Review custom code for `//Assertion` XPath lookups, "first assertion" logic, or attribute extraction that runs on the raw document instead of the verified element.
- Check configuration flags: requirement for signed assertions (`wantAssertionsSigned`, `want_assertions_signed`), strict mode, allowed signature algorithms, certificate source.

### Phase 2 — Implement

1. **Upgrade libraries** to versions that fix known XSW and parser-differential issues; subscribe to their advisories.
2. **Enable strict settings.**

```json
{
  "strict": true,
  "security": {
    "wantAssertionsSigned": true,
    "wantMessagesSigned": true,
    "rejectDeprecatedAlgorithm": true,
    "signatureAlgorithm": "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
    "digestAlgorithm": "http://www.w3.org/2001/04/xmlenc#sha256"
  },
  "idp": { "x509cert": "<pinned IdP signing cert from metadata>" }
}
```

(python3-saml `settings.json` style; equivalent options exist in other toolkits.)

3. **Consume only the verified element.** If you must touch XML directly, take the node object the verifier returns and read identity from it; never re-query the document.

```java
// Pattern with a generic XML-DSig verifier
SignedElement verified = verifier.verify(responseDoc, pinnedIdpKey); // returns signed node
Element assertion = verified.getElement();
if (!"Assertion".equals(assertion.getLocalName())
        || !SAML2_NS.equals(assertion.getNamespaceURI())) {
    throw new SecurityException("signed element is not an assertion");
}
if (responseDoc.getElementsByTagNameNS(SAML2_NS, "Assertion").getLength() != 1) {
    throw new SecurityException("exactly one assertion required");
}
String nameId = extractNameId(assertion);   // read only from the verified node
```

4. **Validate structure:** XML schema validation against the SAML 2.0 schemas, exactly one `Assertion`, no duplicate `ID` attributes, the signature `Reference URI` equals the consumed assertion's `ID`, and only allowed transforms (enveloped-signature and exclusive C14N).
5. **Pin trust:** load the IdP signing certificate from verified metadata; ignore `KeyInfo` certificates in the message except to match against the pinned one.
6. **Protocol checks:** `Audience` equals your entity ID, `Recipient`/`Destination` equal your ACS URL, `InResponseTo` matches a stored request (disable IdP-initiated SSO if not needed), `NotBefore`/`NotOnOrAfter` with small clock skew, and a replay cache keyed on assertion ID.
7. **Harden the parser:** disable DTD processing and external entities, and use the same parser instance for verification and extraction.
8. **Defense in depth:** require MFA at the IdP (and check `AuthnContextClassRef` if needed) and step-up for SP admin actions.

### Phase 3 — Roll out

- **Pilot:** upgrade and enable strict mode on a non-critical SP; test with each IdP and both SSO initiation modes.
- **Broad:** apply to all SPs; for vendor SaaS acting as SP, confirm patch status with the vendor.
- **Enforce:** CI fails on vulnerable SAML library versions; automated negative tests run on every release.
- **Compatibility risks:** some IdPs sign only the response or only the assertion, and IdP-initiated flows lack `InResponseTo`; agree signing settings with the IdP before enforcing. **Rollback:** keep the previous library version available, but treat rollback as an accepted risk with compensating monitoring.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| SP and library inventory | AppSec / identity team | S |
| Library upgrades and strict config | Application developers | M |
| Custom code refactor to verified-node consumption | Application developers | M |
| IdP signing alignment and metadata pinning | Identity team | S |
| Negative test suite in CI | AppSec / QA | M |
| IdP–SP login correlation detection | SOC | M |

## 7. Verification and testing

- **Negative test suite:** maintain fixtures of malformed responses (unsigned assertion, two assertions, signature referencing a different ID, comment inside `NameID`, expired, wrong audience) generated in a test environment with a test IdP key, and assert each is rejected.

```python
import pytest

MALFORMED = ["unsigned_assertion.xml", "two_assertions.xml", "ref_id_mismatch.xml",
             "nameid_with_comment.xml", "wrong_audience.xml", "expired.xml"]

@pytest.mark.parametrize("fixture", MALFORMED)
def test_sp_rejects_malformed_response(fixture, acs_client):
    resp = acs_client.post_saml_response(load_fixture(fixture))
    assert resp.status_code in (400, 401, 403)
    assert "session" not in resp.cookies
```

- **SCA gate:** CI fails on SAML/XML libraries with known CVEs.
- **Config review:** confirm `wantAssertionsSigned` (or equivalent) is true and the IdP certificate is pinned.
- **Authorized testing:** include SAML response manipulation in in-scope pentests (for example with the SAML Raider extension for Burp Suite) against staging.

## 8. Detection and monitoring

**Log sources:** SP authentication logs (assertion ID, NameID, issuer, validation result), IdP sign-in logs (Microsoft Entra ID `SigninLogs`, Okta System Log, AD FS events), WAF logs at the ACS endpoint.

**Key signals:**
- An SP session for a user with no corresponding IdP sign-in for that user and application in the preceding minutes.
- Validation failures mentioning multiple assertions, ID mismatch or schema errors.
- A single source posting SAML responses for many different users.

```kql
// Placeholder table: SpSamlLogins (custom SP log with UserPrincipalName and AppId)
SpSamlLogins
| where Result == "success"
| join kind=leftanti (
    SigninLogs
    | where ResultType == 0
    | project UserPrincipalName, AppId, IdpTime = TimeGenerated
  ) on UserPrincipalName, AppId
| project TimeGenerated, UserPrincipalName, AppId, SourceIp, AssertionId
```

(Refine the anti-join with a time window, for example IdP sign-in within 10 minutes before the SP login.)

**Expected false positives:** IdP session reuse where no new sign-in event is logged, clock skew between systems, and log ingestion delays.

## 9. Incident response playbook

1. **Triage:** identify SP logins without matching IdP authentication or with structural anomalies; determine affected accounts, especially admins.
2. **Contain:** revoke SP sessions and API tokens for affected accounts; temporarily disable SAML login or restrict the ACS endpoint to known IdP-initiated paths while patching.
3. **Scope:** review actions taken by forged sessions — admin changes, new users, keys, data exports.
4. **Eradicate:** patch or replace the SAML library, enable strict validation, and fix custom extraction code.
5. **Recover:** remove attacker-created users and credentials, restore altered configuration, and notify affected tenants or users.
6. **Lessons learned:** add the exploited structure to the negative test suite and subscribe to advisories for every SAML dependency.

## 10. Implementation checklist

- [ ] All SAML service providers and library versions inventoried
- [ ] SAML and XML security libraries patched; SCA gate in CI
- [ ] Signed assertions required; unsigned or partially signed messages rejected
- [ ] Identity read only from the verified element
- [ ] Exactly one assertion; duplicate IDs and reference mismatches rejected
- [ ] Schema validation and allowed transforms enforced
- [ ] IdP signing certificate pinned from metadata
- [ ] Audience, Recipient, Destination, InResponseTo and validity window checked
- [ ] Replay cache keyed on assertion ID
- [ ] DTDs and external entities disabled in the XML parser
- [ ] Negative SAML test suite runs on every release
- [ ] Detection correlates SP logins with IdP sign-in events
- [ ] IR playbook covers session revocation and SP audit

## 11. References

- OWASP SAML Security Cheat Sheet
- OASIS Security Assertion Markup Language (SAML) V2.0 — Core and Profiles specifications
- W3C XML Signature Syntax and Processing Version 1.1 — Security Considerations
- MITRE CWE-347: Improper Verification of Cryptographic Signature
- Somorovsky, Mayer, Schwenk, Kampmann, Jensen — "On Breaking SAML: Be Whoever You Want to Be" (USENIX Security 2012)
- ruby-saml security advisory for CVE-2024-45409
- OWASP XML External Entity Prevention Cheat Sheet
- NIST SP 800-63C — Federation and Assertions
