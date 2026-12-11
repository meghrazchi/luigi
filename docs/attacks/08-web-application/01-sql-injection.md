# SQL injection

> **Category:** Web application · **Part:** Part II — Common · **Severity:** Critical · **Related:** [Blind SQL injection](../08-web-application/02-blind-sql-injection.md), [OS command injection](../08-web-application/09-os-command-injection.md), [Server-side template injection (SSTI)](../08-web-application/16-server-side-template-injection-ssti.md), [Serverless injection](../14-cloud-container/07-serverless-injection.md), [Data exfiltration](../15-cryptography-data/07-data-exfiltration.md)
> **Standards:** CWE-89 / MITRE ATT&CK T1190 / CAPEC-66 / OWASP Top 10 2021 A03 Injection

## 1. Summary

SQL injection happens when untrusted input is concatenated into a SQL statement, so attacker text is parsed as SQL and changes the query's logic. It can read, alter or delete data, and often exposes the whole datastore at once, which makes it one of the most damaging web bugs. The control that matters most is binding every value through parameterized queries or prepared statements, so input is never parsed as code. Least-privilege database accounts limit the damage, and a WAF is only a backstop.

## 2. How the attack works

Untrusted input is concatenated into a SQL query, so attacker text is parsed as SQL and changes the query's logic to read, alter, or delete data.

In depth:
- **Logic tampering.** A login field containing a quote followed by an always-true condition (the classic `' OR '1'='1`) turns a `WHERE` clause always true, bypassing the intended filter or authentication check.
- **UNION-based extraction.** Injected text appends attacker-chosen columns from other tables to the legitimate result set, exfiltrating data through the normal page output.
- **Stacked queries.** Where the driver allows multiple statements, injected text can run entirely new statements (inserts, updates, drops).
- **Privilege amplification.** If the app connects as a highly privileged role, injection can reach database features such as file read/write or OS command execution (for example SQL Server `xp_cmdshell`, MySQL `FILE` privilege).

It remains one of the most damaging web bugs because a single vulnerable parameter often exposes the entire datastore. Common root causes are string concatenation or interpolation, raw-SQL ORM escape hatches, and dynamic identifiers (sort column, table name) that cannot be bound as parameters.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker submits crafted input"] --> B["App concatenates input into SQL string"]
    B --> C["Database parses input as SQL code"]
    C --> D["Query logic altered"]
    D --> E["Data read, modified or deleted"]
    E --> F["Bulk exfiltration or privileged DB actions"]
    W["WAF CRS 942xxx rules"] -.blocks.-> A
    P["Parameterized queries and ORM"] -.blocks.-> B
    V["Allowlist for dynamic identifiers"] -.blocks.-> B
    S["SAST gate in CI"] -.blocks.-> B
    L["Least-privilege DB role"] -.blocks.-> F
    C --> D1["DB syntax error alerts 42601 and 1064"]
    A --> D2["WAF 942100 alerts"]
```

## 4. Threat model

- **Preconditions:** a code path builds SQL from untrusted input (string concatenation, interpolation, raw-SQL ORM APIs); the input reaches that path without being bound as a parameter; for maximum impact, the app's DB role holds broad rights.
- **Assets at risk / impact:** confidentiality of the whole database (credentials, PII, payment data), integrity (record tampering, privilege escalation in app tables), availability (destructive statements), and possibly host compromise through DB features that touch the filesystem or OS.
- **Affected environments:** any app talking to a relational DB — Java/JDBC, Python DB-API, .NET ADO.NET/EF, Node `pg`/`mysql2`, PHP PDO; stored procedures that build dynamic SQL; reporting and search features; serverless functions and internal admin tools.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Code | Parameterized queries / prepared statements for every value | Prevent | P1 |
| Code | Allowlist mapping for dynamic identifiers (sort column, table) | Prevent | P1 |
| Code | ORM / query builder; ban raw-string APIs via review rules | Prevent | P1 |
| Database | Dedicated least-privilege role per app, no DDL/superuser | Prevent | P1 |
| Database | Separate migration credentials from runtime credentials | Prevent | P2 |
| SDLC | SAST in CI (CodeQL, Semgrep) failing on new findings | Prevent | P1 |
| Input | Type/format validation of parameters | Prevent | P2 |
| Edge | WAF with OWASP CRS 942xxx or managed SQLi rule group | Prevent/Detect | P2 |
| Monitoring | WAF hits and DB syntax-error spikes | Detect | P2 |
| Response | Credential rotation and data-access review playbook | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory every data-access layer: grep for `executeQuery(`, `createStatement`, `FromSqlRaw`, `ExecuteSqlRaw`, `cursor.execute(` with f-strings or `%` formatting, template literals passed to `query(`, and `EXEC`/`sp_executesql` in stored procedures.
- Run SAST across all repos (CodeQL `java/sql-injection`, `py/sql-injection`, `js/sql-injection`, `cs/sql-injection`; Semgrep `sqli` rules) to get a baseline.
- List every DB account used by applications and its grants (PostgreSQL `\du` and `information_schema.role_table_grants`; MySQL `SHOW GRANTS`; SQL Server `sys.database_permissions`).
- Identify features with dynamic identifiers: sortable tables, column pickers, report builders.
- Confirm whether a WAF fronts each internet-facing app and in what mode (detection vs blocking).

### Phase 2 — Implement

1. **Bind every value.** Use JDBC `PreparedStatement` with `?` placeholders, Python DB-API (`cursor.execute(sql, params)` with `%s`/`?`), .NET `SqlCommand.Parameters.Add`, Node `pg` `$1` placeholders.

```java
PreparedStatement ps = conn.prepareStatement(
    "SELECT id, name FROM users WHERE email = ? AND tenant_id = ?");
ps.setString(1, email);
ps.setLong(2, tenantId);
ResultSet rs = ps.executeQuery();
```

```python
# psycopg: values are sent separately from the SQL text
cur.execute(
    "SELECT id, name FROM users WHERE email = %s AND tenant_id = %s",
    (email, tenant_id),
)
rows = cur.fetchall()
```

2. **Allowlist dynamic identifiers.** For sort column, direction or table, map user input from a fixed allowlist; never pass it through.

```python
SORT_COLUMNS = {"name": "name", "created": "created_at", "email": "email"}

def build_order_by(sort_key: str, desc: bool) -> str:
    column = SORT_COLUMNS.get(sort_key, "created_at")  # unknown -> default
    return f" ORDER BY {column} {'DESC' if desc else 'ASC'}"
```

3. **Prefer an ORM / query builder** (Hibernate Criteria, SQLAlchemy Core, Entity Framework LINQ) and ban raw-string APIs (`FromSqlRaw` with interpolation, `Statement.executeQuery(String)`) via code review rules. In EF Core, `FromSqlInterpolated` / `FromSql` parameterize interpolated values; `FromSqlRaw` with string concatenation does not.

```csharp
var users = await db.Users
    .FromSql($"SELECT * FROM users WHERE email = {email}") // parameterized
    .Where(u => u.TenantId == tenantId)
    .ToListAsync();
```

4. **Least-privilege DB role.** Create a dedicated role per app with only the needed `SELECT/INSERT/UPDATE` on its schema; no `SUPERUSER`, `FILE`, `xp_cmdshell`, or DDL rights; separate migration credentials from runtime credentials.

```sql
CREATE ROLE app_rw LOGIN PASSWORD :'app_pw' NOSUPERUSER NOCREATEDB NOCREATEROLE;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA app TO app_rw;
GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA app TO app_rw;
ALTER DEFAULT PRIVILEGES IN SCHEMA app GRANT SELECT, INSERT, UPDATE ON TABLES TO app_rw;
-- DDL only via a separate app_migrator role used by the deploy pipeline
```

5. **SAST gate in CI.** Add CodeQL (`java/sql-injection` / `py/sql-injection`) and Semgrep `sqli` rules and fail the build on new findings.

```yaml
# .github/workflows/codeql.yml (excerpt)
- uses: github/codeql-action/init@v3
  with:
    languages: java, python, javascript
    queries: security-extended
- uses: github/codeql-action/analyze@v3
```

6. **Validate input types** before use: numeric IDs parsed as integers, enums checked against a list, length limits enforced. This reduces attack surface but is not the primary control.
7. **WAF backstop.** Deploy OWASP ModSecurity Core Rule Set (942xxx SQLi rules) or a cloud WAF managed SQLi rule group (for example AWS WAF `AWSManagedRulesSQLiRuleSet`).

### Phase 3 — Roll out

- **Pilot:** fix the highest-risk endpoints first (authentication, search, reporting, admin). Run the WAF in detection-only mode (CRS `SecRuleEngine DetectionOnly`) for 1–2 weeks to tune false positives.
- **Broad:** enable the SAST gate in warn mode on all repos, then blocking mode for new findings; migrate apps to least-privilege roles one at a time.
- **Enforce:** WAF to blocking at an appropriate CRS paranoia level; SAST blocking; DB grants audited quarterly.
- **Compatibility risks:** revoking privileges can break jobs that silently relied on DDL or cross-schema access; WAF rules can block legitimate SQL-like text (developer forums, code snippets). **Rollback:** keep the previous grant script and WAF mode as a one-line revert; add targeted rule exclusions rather than disabling the 942 family.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Refactor queries to parameterized/ORM | Application developers | L |
| Identifier allowlists | Application developers | S |
| Least-privilege DB roles and migration split | DBA / platform team | M |
| SAST gate in CI | AppSec / DevOps | S |
| WAF deployment and tuning | Security operations / network | M |
| Detection rules and dashboards | SOC / detection engineering | S |

## 7. Verification and testing

- **SAST:** CI reports zero SQL-injection findings; the gate fails a test branch that introduces a concatenated query.
- **DB grants:** an audit query (PostgreSQL `\du` / `information_schema.role_table_grants`) confirms the app role lacks superuser and DDL rights.

```sql
SELECT rolname, rolsuper, rolcreaterole, rolcreatedb
FROM pg_roles WHERE rolname = 'app_rw';           -- all false expected
SELECT privilege_type, table_schema, table_name
FROM information_schema.role_table_grants WHERE grantee = 'app_rw';
```

- **Unit/integration tests:** feed quote characters and SQL keywords into repository methods and assert they are treated as literal data (the row is not found, no error, no extra rows).
- **DAST:** confirm with an authorized, in-scope DAST scan (for example OWASP ZAP active scan) against staging.
- **WAF:** confirm in the WAF console that CRS 942 rules are loaded and in blocking mode.

## 8. Detection and monitoring

**Log sources:** WAF logs, DB server logs (PostgreSQL `log_min_error_statement`, MySQL error log), application error logs, DB audit logs (pgAudit, SQL Server Audit).

**Key signals:**
- WAF hits for CRS rule 942100 (libinjection SQLi) and the 942xxx family.
- Spikes of database syntax errors from the app role (PostgreSQL SQLSTATE `42601`, MySQL error 1064).
- Unusually large result sets or row counts per request; access to system catalogs (`information_schema`, `pg_catalog`) by the app role.

```spl
index=waf sourcetype=modsecurity rule_id=942*
| stats count dc(rule_id) AS rules values(uri) AS uris BY src_ip
| where count > 20
| sort - count
```

**Expected false positives:** legitimate text containing SQL keywords or quotes (names like O'Brien, technical content), authorized security scanners, and occasional syntax errors from developer changes in non-production.

## 9. Incident response playbook

1. **Triage:** correlate WAF hits with DB error spikes and the affected endpoint/parameter; determine whether queries succeeded (response sizes, DB audit logs).
2. **Contain:** add a targeted WAF block rule for the parameter or path, block source IPs, or disable the feature; if exploitation is confirmed, rotate the app DB credentials.
3. **Scope:** review DB audit logs and query history for tables accessed, rows returned and modifications; check for new DB users or changed grants.
4. **Eradicate:** ship the parameterized fix, add a regression test, and search the codebase for the same pattern.
5. **Recover:** restore tampered data from backup; reset user passwords or tokens if credential tables were read; meet breach-notification obligations if personal data was exposed.
6. **Lessons learned:** add the pattern to SAST custom rules, review why review/CI missed it, and tighten DB privileges further.

## 10. Implementation checklist

- [ ] All queries use bound parameters (JDBC `?`, DB-API params, `SqlParameter`, `$1`)
- [ ] Dynamic identifiers mapped from fixed allowlists
- [ ] Raw-string SQL APIs banned via review/lint rules
- [ ] Dedicated runtime DB role with no superuser, DDL, `FILE` or `xp_cmdshell`
- [ ] Migration credentials separated from runtime credentials
- [ ] CodeQL/Semgrep SQLi rules block new findings in CI
- [ ] Input type/format validation on parameters
- [ ] WAF with CRS 942xxx or managed SQLi rule group in blocking mode
- [ ] Alerts on CRS 942100 and DB syntax-error spikes (42601, 1064)
- [ ] Authorized DAST scan in the release pipeline
- [ ] Incident playbook includes DB credential rotation

## 11. References

- OWASP SQL Injection Prevention Cheat Sheet
- OWASP Query Parameterization Cheat Sheet
- OWASP Top 10 2021 — A03 Injection
- MITRE CWE-89: Improper Neutralization of Special Elements used in an SQL Command
- OWASP ModSecurity Core Rule Set documentation (REQUEST-942 SQLi rules)
- CIS Benchmarks for PostgreSQL, MySQL and Microsoft SQL Server
- NIST SP 800-53 Rev. 5 — SI-10 Information Input Validation
