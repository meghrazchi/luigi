# LDAP injection

> **Category:** Web application · **Part:** Part II — Common · **Severity:** High · **Related:** [SQL injection](../08-web-application/01-sql-injection.md), [XPath injection](../08-web-application/29-xpath-injection.md), [LDAP and SMB null sessions](../10-network/23-ldap-and-smb-null-sessions.md), [Account enumeration](../09-authentication-session/16-account-enumeration.md), [ACL/DACL abuse in AD](../18-active-directory-identity/14-acl-dacl-abuse-in-ad.md)
> **Standards:** CWE-90 / MITRE ATT&CK T1190 / CAPEC-136 / OWASP Top 10 2021 A03 Injection

## 1. Summary

LDAP injection happens when an application builds an LDAP search filter or distinguished name (DN) from untrusted input without escaping, so special characters change the filter's logic. Because LDAP directories such as Active Directory and OpenLDAP often back authentication and authorization, the result can be login bypass, disclosure of directory attributes, or group-membership checks that pass when they should fail. The control that matters most is escaping every value with the correct encoder for its context (RFC 4515 for filters, RFC 4514 for DNs), ideally through an API that does this automatically. A least-privilege bind account limits what an injected search can reach.

## 2. How the attack works

LDAP filters are prefix-notation expressions such as `(&(uid=VALUE)(objectClass=person))`. If `VALUE` is inserted as raw text, characters with filter meaning (`*`, `(`, `)`, `\` and NUL) are interpreted as syntax rather than data.

In depth:
- **Filter logic tampering.** Injected parentheses can close the intended condition early and add new ones, turning an AND of two checks into a condition that is always true. In login flows that search for a user with a matching attribute, this can return a valid entry without knowing the right value.
- **Wildcard abuse.** An unescaped `*` turns an exact match into a presence or substring match. Combined with differences in the response (found vs not found), it lets an attacker enumerate users or infer attribute values one character at a time (blind LDAP injection).
- **Attribute disclosure.** Where the application returns search results or lets input influence the requested attributes, an attacker can read fields the feature was never meant to expose, such as email, phone, group membership or descriptions that sometimes hold secrets.
- **DN injection.** Input placed into a DN (for example `uid=VALUE,ou=people,dc=example,dc=com`) needs different escaping (commas, plus signs, equals, leading spaces and `#`). Mistakes can redirect binds or modifications to other entries.
- **Unauthenticated bind confusion.** Some directories treat a simple bind with a DN and an empty password as an unauthenticated bind that "succeeds". Applications that only check for a non-error response can be bypassed without any special characters.

It matters because directories hold the identity data for whole organizations, and LDAP-backed login and group checks are common in intranet apps, VPN portals, SSO bridges and appliances.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker submits input with filter metacharacters"] --> B["App concatenates input into LDAP filter or DN"]
    B --> C["Directory parses altered filter"]
    C --> D["Always-true match or wildcard enumeration"]
    D --> E["Login bypass or attribute disclosure"]
    E --> F["Directory reconnaissance and account takeover"]
    V["Input validation for usernames"] -.blocks.-> A
    X["RFC 4515 filter and RFC 4514 DN escaping"] -.blocks.-> B
    Q["Parameterized filter APIs"] -.blocks.-> B
    P["Reject empty passwords before bind"] -.blocks.-> E
    L["Least-privilege bind account and attribute ACLs"] -.blocks.-> F
    C --> D1["Directory search logging and Event 1644"]
    D --> D2["Wildcard search spike alerts"]
```

## 4. Threat model

- **Preconditions:** application code builds LDAP filters or DNs by string concatenation or formatting; user input reaches that code unescaped; response differences or returned attributes give the attacker feedback.
- **Assets at risk / impact:** authentication integrity, authorization decisions based on group membership, confidentiality of directory attributes (PII, organizational data), and, for write paths, integrity of directory entries.
- **Affected environments:** Java JNDI and Spring LDAP, .NET `System.DirectoryServices` and `System.DirectoryServices.Protocols`, Python `ldap3` and `python-ldap`, PHP `ldap_search`; Active Directory, OpenLDAP, 389 Directory Server and other LDAPv3 directories; appliances and portals with LDAP authentication.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Code | Escape filter values per RFC 4515 with a library encoder | Prevent | P1 |
| Code | Escape DN components per RFC 4514 | Prevent | P1 |
| Code | Use filter APIs with bound arguments (JNDI `filterArgs`, Spring `LdapQueryBuilder`) | Prevent | P1 |
| Code | Reject empty passwords before any bind; authenticate by bind, not by filter match | Prevent | P1 |
| Input | Allowlist validation for usernames and identifiers | Prevent | P2 |
| Directory | Dedicated least-privilege bind account, read access only to required attributes | Prevent | P1 |
| Directory | Require LDAPS or StartTLS and signing | Prevent | P2 |
| Code | Size and time limits on searches | Prevent | P3 |
| SDLC | SAST rules for LDAP injection in CI | Prevent | P2 |
| Monitoring | Directory search logging, wildcard and failure anomalies | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Find LDAP call sites: `DirContext.search`, `LdapTemplate.search`, `DirectorySearcher.Filter`, `SearchRequest`, `ldap3` `Connection.search`, `ldap.search_s`, PHP `ldap_search` and `ldap_bind`.
- For each, note whether the filter or DN is built with concatenation, `String.format`, f-strings or interpolation.
- Review how login is implemented: bind as the user (preferred) or search with a password attribute comparison (avoid); check empty-password handling.
- Identify the bind account each application uses and its effective read rights in the directory.
- Run SAST (CodeQL `java/ldap-injection`, `cs/ldap-injection`, `py/ldap-injection`; Semgrep LDAP rules) for a baseline.

### Phase 2 — Implement

1. **Use parameterized filters in Java JNDI.** `DirContext.search(name, filterExpr, filterArgs, controls)` substitutes `{0}`, `{1}` with values encoded as per RFC 4515.

```java
SearchControls sc = new SearchControls();
sc.setSearchScope(SearchControls.SUBTREE_SCOPE);
sc.setReturningAttributes(new String[] {"cn", "mail"});
sc.setCountLimit(10);
sc.setTimeLimit(3000);
NamingEnumeration<SearchResult> results = ctx.search(
    "ou=people,dc=example,dc=com",
    "(&(objectClass=person)(uid={0}))",
    new Object[] { username },          // escaped by the provider
    sc);
```

2. **Use Spring LDAP query builders**, which encode values automatically; use `LdapEncoder.filterEncode` and `LdapNameBuilder` when building strings is unavoidable.

```java
LdapQuery q = LdapQueryBuilder.query()
    .base("ou=people")
    .attributes("cn", "mail")
    .where("objectClass").is("person")
    .and("uid").is(username);           // value is filter-encoded
List<String> names = ldapTemplate.search(q,
    (AttributesMapper<String>) a -> (String) a.get("cn").get());
```

3. **Escape in Python.**

```python
from ldap3.utils.conv import escape_filter_chars

def find_user(conn, username: str):
    safe = escape_filter_chars(username)
    conn.search(
        search_base="ou=people,dc=example,dc=com",
        search_filter=f"(&(objectClass=person)(uid={safe}))",
        attributes=["cn", "mail"],
        size_limit=10,
        time_limit=3,
    )
    return conn.entries
```

With `python-ldap`, use `ldap.filter.filter_format` or `ldap.filter.escape_filter_chars`, and `ldap.dn.escape_dn_chars` for DN components.

4. **Escape in .NET.** `System.DirectoryServices` has no built-in filter encoder; use a vetted helper that maps `\` to `\5c`, `*` to `\2a`, `(` to `\28`, `)` to `\29` and NUL to `\00`, applying the backslash replacement first, and a separate DN escaper for RFC 4514 characters.
5. **Authenticate by bind, safely.** Resolve the user's DN with an escaped search, then bind as that DN with the supplied password; reject empty or whitespace-only passwords before the bind so an unauthenticated bind can never count as success.
6. **Validate identifiers.** Restrict usernames to the characters your directory actually permits (for example letters, digits, `.`, `-`, `_`) and a maximum length, as a second layer.
7. **Least-privilege bind account.** Use a dedicated service account that can read only the attributes the app needs; deny read of sensitive attributes through directory ACLs; never bind as a domain or directory administrator.
8. **Encrypt and limit.** Require LDAPS or StartTLS; set size and time limits on every search.
9. **SAST gate in CI** with the LDAP injection queries above, failing on new findings.

### Phase 3 — Roll out

- **Pilot:** login, password-reset and group-check code paths first, since bypass there has the highest impact.
- **Broad:** refactor remaining search features (people directories, admin consoles); move apps to dedicated bind accounts.
- **Enforce:** SAST blocking; directory ACL review for service accounts; reject plain LDAP binds from applications.
- **Compatibility risks:** escaping changes behavior for features that intentionally allowed wildcard search (offer an explicit, server-built prefix search instead); tighter bind account rights can break attribute reads. **Rollback:** revert the account permission change separately from code fixes; never roll back escaping.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Refactor filters and DNs to encoded APIs | Application developers | M |
| Safe bind-based authentication | Application developers | S |
| Bind accounts and directory ACLs | Identity / directory team | M |
| LDAPS enforcement | Identity / directory team | M |
| SAST rules in CI | AppSec / DevOps | S |
| Directory search monitoring | SOC / detection engineering | S |

## 7. Verification and testing

- **Unit tests:** pass `*`, `(`, `)`, `\` and NUL in usernames and assert they are escaped in the generated filter and match nothing.

```java
@Test
void usernameMetacharactersAreEscaped() {
    String f = LdapQueryBuilder.query()
        .where("uid").is("x*(y)").filter().encode();
    assertTrue(f.contains("\\2a"));     // * encoded
    assertTrue(f.contains("\\28"));     // ( encoded
    assertTrue(f.contains("\\29"));     // ) encoded
}
```

- **Integration tests:** against a test directory, confirm login with an empty password fails and a wildcard username returns no entry.
- **Account review:** confirm the bind account cannot read restricted attributes (for example with an authorized `ldapsearch` as that account in staging).
- **SAST:** a test branch with a concatenated filter fails the CI gate.
- **DAST:** authorized, in-scope scan of login and search endpoints in staging.

## 8. Detection and monitoring

**Log sources:** application authentication logs, OpenLDAP access logs (`olcLogLevel: stats`), Active Directory Directory Service event logs (Event ID 1644 when Field Engineering diagnostics logging is enabled), WAF logs.

**Key signals:**
- Searches from an application bind account whose filters contain unexpected wildcards or extra clauses on identity attributes.
- Spikes in result counts or searches per minute from the application account.
- Successful logins where the supplied username contains filter metacharacters.
- Binds with empty passwords from application servers.

```spl
index=app sourcetype=app:auth action=login
| eval suspicious=if(match(username, "[\*\(\)\\\\]"), 1, 0)
| where suspicious=1
| stats count values(result) AS results BY src_ip, username
| where count > 3
```

**Expected false positives:** legitimate directory search features that support wildcards, usernames with unusual but valid characters, and authorized scanners.

## 9. Incident response playbook

1. **Triage:** identify the endpoint, the filter produced and the entries returned; check directory logs for searches by the application account at the same time.
2. **Contain:** deploy the escaping fix or disable the feature; block offending sources; if login bypass is suspected, revoke sessions issued through the endpoint.
3. **Scope:** determine which accounts were logged into or enumerated and which attributes were returned; check for follow-on activity by those accounts.
4. **Eradicate:** fix all concatenated filters and DNs, add regression tests, and reduce the bind account's read rights.
5. **Recover:** reset passwords for accounts accessed through bypass, rotate the bind account credential, and notify affected users if personal data was exposed.
6. **Lessons learned:** add LDAP sinks to SAST custom rules and review checklists; confirm empty-password handling in every LDAP login.

## 10. Implementation checklist

- [ ] All LDAP search, bind and modify call sites inventoried
- [ ] Filter values escaped per RFC 4515 via library encoders or bound arguments
- [ ] DN components escaped per RFC 4514
- [ ] Login uses bind-as-user and rejects empty passwords
- [ ] Username allowlist validation and length limits
- [ ] Dedicated least-privilege bind account per application
- [ ] Directory ACLs restrict sensitive attributes from service accounts
- [ ] LDAPS or StartTLS required
- [ ] Size and time limits on every search
- [ ] SAST LDAP injection rules blocking in CI
- [ ] Directory search logging enabled and alerts on metacharacter usernames
- [ ] Incident playbook includes bind credential rotation and session revocation

## 11. References

- OWASP LDAP Injection Prevention Cheat Sheet
- OWASP Top 10 2021 — A03 Injection
- MITRE CWE-90: Improper Neutralization of Special Elements used in an LDAP Query
- MITRE CAPEC-136: LDAP Injection
- IETF RFC 4515 — LDAP String Representation of Search Filters
- IETF RFC 4514 — LDAP String Representation of Distinguished Names
- IETF RFC 4513 — LDAP Authentication Methods and Security Mechanisms (unauthenticated bind)
- Spring LDAP reference documentation — LdapQueryBuilder and LdapEncoder
