# Unicode normalization and case-mapping flaws

> **Category:** Web application · **Part:** Part II — Common · **Severity:** Medium · **Related:** [Account enumeration](../09-authentication-session/16-account-enumeration.md), [Password reset poisoning](../09-authentication-session/13-password-reset-poisoning.md), [Path traversal](../08-web-application/10-path-traversal.md), [Lookalike and typosquatted domains](../25-dns-domain/03-lookalike-and-typosquatted-domains.md), [Client-side path traversal (CSPT)](../08-web-application/33-client-side-path-traversal-cspt.md), [CSV and formula injection](../08-web-application/34-csv-and-formula-injection.md)
> **Standards:** CWE-176 / CWE-180 / CWE-178 / OWASP Top 10 2021 A03 Injection and A07 Identification and Authentication Failures

## 1. Summary

Unicode lets the same visible or logical text be written in several byte sequences, and different components (WAF, application, database, identity provider, file system) normalize, case-fold or compare those sequences differently. When validation happens before normalization, or two layers disagree on whether two strings are equal, attackers can slip filtered characters past input checks, register an account that collides with an existing one after case mapping, or receive another user's password reset. The control that matters most is a single canonical form per identifier (normalize, then case-fold, then validate) applied once at the trust boundary and used consistently by every component that compares it.

## 2. How the attack works

Unicode normalization forms (NFC, NFD, NFKC, NFKD) and case-mapping rules convert visually or semantically equivalent characters into one representation. Compatibility forms (NFKC/NFKD) map fullwidth letters, ligatures, superscripts and some symbols to ASCII equivalents, and case folding maps characters such as the Kelvin sign or dotted and dotless "i" variants to ordinary letters.

In depth:
- **Validate-then-normalize.** A filter checks input for dangerous ASCII characters (`<`, `'`, `/`, `.`), then a later layer applies NFKC, turning fullwidth or compatibility characters into exactly those ASCII characters. Input filters and WAFs are bypassed and injection or path traversal reappears behind them.
- **Identifier collisions.** The sign-up flow checks uniqueness on the raw string while login, password reset or SSO account linking compares a case-folded or normalized version (or the reverse). An attacker registers a username or email that differs in bytes but maps to the victim's, and a reset or link operation resolves to the wrong account.
- **Email and domain mismatches.** Mail providers, IdPs and applications disagree on case sensitivity and internationalized local parts, so a reset link meant for one address is delivered to a lookalike mailbox.
- **Database collation.** Case- and accent-insensitive collations make the database treat distinct application strings as equal, causing unique-index conflicts or wrong-row lookups.
- **Length and truncation.** Normalization can change string length; truncating after normalization can cut a multi-code-point sequence or bypass length checks.

Researchers have demonstrated account takeovers through case-mapping collisions in password reset and OAuth linking in several large web platforms, and WAF bypasses through compatibility normalization are a recurring finding in penetration tests.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker submits identifier or input with lookalike code points"] --> B["Input filter or uniqueness check on raw bytes"]
    B --> C["Later layer normalizes or case-folds"]
    C --> D["Filtered characters reappear or identifiers collide"]
    D --> E["Injection behind filter or wrong account reset or linked"]
    P1["Normalize then case-fold then validate at one boundary"] -.blocks.-> B
    P2["Store canonical identifier with unique index"] -.blocks.-> D
    P3["Restrict identifier character sets per UTS 39 profile"] -.blocks.-> A
    P4["Reset and linking keyed by immutable user ID"] -.blocks.-> E
    D1["Alert on canonical-form collisions at sign-up"] -.detects.-> D
```

## 4. Threat model

- **Preconditions:** components apply different normalization, case mapping or collation; validation precedes normalization; account lookups use mutable or non-canonical identifiers.
- **Assets at risk / impact:** user accounts (takeover via reset or SSO linking), filter and WAF effectiveness, file system path safety, data integrity of unique keys.
- **Affected environments:** sign-up, login, password reset and SSO account linking; WAF plus application stacks; file upload and download paths on case-insensitive file systems; databases with insensitive collations; internationalized email and domain handling.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Input | Normalize (NFKC for identifiers) and case-fold before any validation | Prevent | P1 |
| Identity | Store a canonical identifier column with a unique index | Prevent | P1 |
| Identity | Password reset, MFA and SSO linking keyed by immutable internal user ID | Prevent | P1 |
| Identity | Restrict usernames to a defined profile (RFC 8265 PRECIS, UTS 39 confusables) | Prevent | P2 |
| WAF | Normalize request data before rule evaluation; keep app and WAF decoding consistent | Prevent | P2 |
| Data | Explicit, documented database collation for identifier columns | Prevent | P2 |
| Files | Never build file paths from user names; use generated IDs | Prevent | P2 |
| Monitoring | Alert on sign-ups whose canonical form matches an existing account | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Map every place an identifier is compared: sign-up uniqueness, login, reset, email change, SSO linking, invitations, admin search.
- For each, record normalization form, case handling and collation in the application, database, IdP and mail system.
- Check input filters and WAF rules for whether they run before or after normalization and decoding.
- Query existing accounts for canonical-form collisions.

### Phase 2 — Implement

1. **One canonicalization function** used at every entry point.

```python
import unicodedata

def canonical_identifier(raw: str) -> str:
    text = unicodedata.normalize("NFKC", raw)
    text = text.casefold()
    text = unicodedata.normalize("NFKC", text)  # case folding can denormalize
    if not text.isprintable() or len(text) > 254:
        raise ValueError("invalid identifier")
    return text.strip()
```

2. **Canonical column and unique index.**

```sql
ALTER TABLE users ADD COLUMN login_canonical text;
UPDATE users SET login_canonical = app_canonical_identifier(login);  -- placeholder function
CREATE UNIQUE INDEX users_login_canonical_key ON users (login_canonical);
```

3. **Validate after canonicalization.** Run allowlist checks (character classes, length, confusable script mixing per UTS 39) on the canonical string, and run injection filters on decoded and normalized input.
4. **Immutable keys for sensitive flows.** Reset tokens, MFA enrollment and SSO account links store the internal user ID; the email or username is used only to find the ID at the start of the flow.
5. **Consistent decoding at the edge.** Configure WAF transformations (for example ModSecurity `t:utf8toUnicode`, `t:urlDecodeUni`, `t:lowercase`) to match the application's canonicalization so rules evaluate the same text the application uses.
6. **Files.** Generate storage names server-side; display user-chosen names only as metadata.

### Phase 3 — Roll out

- **Pilot:** compute canonical forms for existing accounts in a shadow column and report collisions before adding the unique index.
- **Broad:** switch lookups to the canonical column; resolve collisions with account owners through support.
- **Enforce:** add the unique index and reject new sign-ups that collide.
- **Compatibility risks:** existing users whose identifiers change under canonicalization, legitimate non-Latin usernames, and partner systems that compare raw strings. **Rollback:** keep the raw column and old lookup path behind a flag during migration.

### Owners and effort

| Task | Owner role | Effort (S/M/L) |
| --- | --- | --- |
| Identifier comparison inventory | AppSec / identity engineering | S |
| Canonicalization function and tests | Application developers | S |
| Canonical column migration and collision cleanup | Database engineers / support | M |
| Reset and linking by immutable ID | Identity engineering | M |
| WAF transformation alignment | Platform security | S |

## 7. Verification and testing

- **Property tests:** canonicalization is idempotent; fullwidth, compatibility and case variants of an existing identifier map to the same canonical value and are rejected at sign-up.

```python
from hypothesis import given, strategies as st

@given(st.text(min_size=1, max_size=40))
def test_canonical_is_idempotent(raw):
    try:
        once = canonical_identifier(raw)
    except ValueError:
        return
    assert canonical_identifier(once) == once
```

- **Integration tests:** sign up a test account, then attempt sign-up, reset and SSO linking with Unicode variants of its identifier; all must fail or resolve to the original account owner only.
- **WAF tests:** in a test environment, send compatibility-form variants of blocked characters and confirm rules still match.

## 8. Detection and monitoring

**Log sources:** sign-up and identity audit logs, password reset logs, SSO linking events, WAF logs.

**Key signals:** sign-up attempts whose canonical identifier matches an existing account; reset requests for identifiers containing non-ASCII code points where the stored account is ASCII; identifiers mixing scripts.

```sql
-- Accounts whose raw login differs from another account only after canonicalization
SELECT login_canonical, array_agg(login) AS raw_logins, count(*) AS accounts
FROM users
GROUP BY login_canonical
HAVING count(*) > 1;
```

**Expected false positives:** legitimate users who registered in different cases before canonicalization, and multilingual names.

## 9. Incident response playbook

1. **Triage:** find colliding accounts and any resets, email changes or SSO links performed through them.
2. **Contain:** lock the colliding attacker accounts; invalidate sessions and reset tokens for affected victims.
3. **Eradicate:** deploy canonical lookups and immutable-ID reset flows; fix filter ordering.
4. **Recover:** restore account ownership and credentials for victims; review actions taken in their accounts.
5. **Lessons learned:** add Unicode variant cases to the identity test suite and WAF regression tests.

## 10. Implementation checklist

- [ ] Every identifier comparison point inventoried
- [ ] One canonicalization function: normalize, case-fold, validate
- [ ] Canonical identifier column with unique index
- [ ] Reset, MFA and SSO linking keyed by immutable user ID
- [ ] Username profile restricts confusable characters
- [ ] WAF decoding aligned with application canonicalization
- [ ] File storage names generated server-side
- [ ] Collision detection report and sign-up alert

## 11. References

- Unicode Standard Annex #15 — Unicode Normalization Forms
- Unicode Technical Standard #39 — Unicode Security Mechanisms
- Unicode Technical Report #36 — Unicode Security Considerations
- IETF RFC 8265 — PRECIS Framework: Usernames and Passwords
- OWASP Input Validation Cheat Sheet
- MITRE CWE-176: Improper Handling of Unicode Encoding; CWE-180: Incorrect Behavior Order: Validate Before Canonicalize; CWE-178: Improper Handling of Case Sensitivity
