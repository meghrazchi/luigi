# Remote file inclusion (RFI)

> **Category:** Web application · **Part:** Part II — Common · **Severity:** Critical · **Related:** [Local file inclusion (LFI)](../08-web-application/11-local-file-inclusion-lfi.md), [Server-side request forgery (SSRF)](../08-web-application/07-server-side-request-forgery-ssrf.md), [Path traversal](../08-web-application/10-path-traversal.md), [Supply-chain dependency attack](../14-cloud-container/08-supply-chain-dependency-attack.md)
> **Standards:** CWE-98 (Improper Control of Filename for Include/Require Statement) / MITRE ATT&CK T1190 / CAPEC-253 (Remote Code Inclusion) / OWASP Top 10 2021 A03 Injection

## 1. Summary

Remote file inclusion happens when an application includes a URL supplied by the attacker, so the server fetches and executes attacker-hosted code. It is instant remote code execution with the privileges of the web process. The control that matters most is to keep remote includes disabled at the runtime (`allow_url_include = Off`) and enforce it immutably, backed by an allowlist of local includable resources and default-deny egress from the web tier.

## 2. How the attack works

The application includes a remote URL supplied by the attacker, executing attacker-hosted code directly.

Where remote includes are enabled, a parameter such as `?page=` that accepts a full external URL makes the server fetch a file from an attacker-controlled host and execute it as code — instant RCE. This is why remote includes are disabled by default in modern stacks (`allow_url_include` has defaulted to Off since PHP 5.2). Exposure today usually comes from legacy applications, per-directory overrides that re-enable the setting, or custom loaders that fetch code or templates over HTTP.

RFI depends on three things lining up: a dynamic include sink, a runtime that permits URL includes, and outbound network access from the web server to the attacker's host. Removing any one of them breaks the attack.

## 3. Attack and defense diagram

```mermaid
flowchart TD
    A["Attacker sets include parameter to external URL"] --> B["App passes value to include or loader"]
    B --> C["Runtime permits URL include"]
    C --> D["Web server makes outbound request to attacker host"]
    D --> E["Fetched content executed as code"]
    E --> F["Web shell, data theft, lateral movement"]
    V["Input validation rejects schemes and protocol-relative values"] -.blocks.-> A
    K1["Allowlist of local resources by key"] -.blocks.-> B
    K2["allow_url_include Off, enforced by config management"] -.blocks.-> C
    K3["Default-deny egress firewall or security group"] -.blocks.-> D
    K4["Least-privilege web user and EDR"] -.blocks.-> F
    D1["Detect: WAF CRS 931xxx hits"] -.monitors.-> A
    D2["Detect: flow-log denials of outbound HTTP"] -.monitors.-> D
    D3["Detect: web user spawning shell"] -.monitors.-> E
```

## 4. Threat model

- **Preconditions:** a request value reaches `include`/`require` or a dynamic code/template loader; the runtime allows URL includes (`allow_url_include = On` in PHP, or a custom loader that fetches over HTTP/FTP); the web server can reach the attacker's host outbound.
- **Assets at risk / impact:** complete compromise of the web server process — source code, secrets, database credentials, session data; persistence via web shells; pivot to internal services and cloud metadata.
- **Affected environments:** legacy PHP applications and plugins, shared hosting with permissive per-directory settings (`.htaccess` `php_flag`, `.user.ini`), and any framework that loads modules, templates or scripts from a URL derived from input.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Runtime config | `allow_url_include = Off`; `allow_url_fopen = Off` where remote fetch is not needed | Prevent | P1 |
| Config management | Enforce settings immutably; block per-directory overrides (`.htaccess`, `.user.ini`) | Prevent | P1 |
| Code | Allowlist local includable resources by key; never build include paths from parameters | Prevent | P1 |
| Input validation | Reject values containing `http:`, `https:`, `ftp:`, `data:` or starting with `//` | Prevent | P2 |
| Network | Default-deny outbound internet from web servers; allow only required destinations | Prevent/Detect | P1 |
| Edge | WAF with OWASP CRS 931xxx (RFI) rules | Prevent/Detect | P2 |
| Monitoring | Alerts on external URLs in parameters and egress denials | Detect | P2 |
| Operations | IR playbook for web shell and RCE | Respond | P3 |

## 6. Implementation plan

### Phase 1 — Assess

- Audit every `php.ini` for remote-include settings and find per-directory overrides.

```bash
# audit all php.ini files for remote-include settings
grep -RHE '^\s*allow_url_(include|fopen)' /etc/php/
# find per-directory overrides inside web roots
grep -RlsE 'allow_url_(include|fopen)' /var/www --include=.htaccess --include=.user.ini
```

- Inventory dynamic include sinks in code (same search as for LFI) and any loader that fetches code or templates over the network.
- Review egress rules for web-tier subnets, security groups and host firewalls: is outbound `0.0.0.0/0` allowed?

### Phase 2 — Implement

1. **Disable remote includes.** Set `allow_url_include = Off` (default since PHP 5.2) and `allow_url_fopen = Off` where remote fetch is not needed. Lock with `php_admin_flag` so application code cannot override.

```ini
; /etc/php/8.3/fpm/pool.d/app.conf
php_admin_flag[allow_url_include] = off
php_admin_flag[allow_url_fopen]   = off
```

2. **Block per-directory overrides.** In Apache, set `AllowOverride None` (or exclude `Options`/PHP flags) for web roots; for PHP-FPM, set `user_ini.filename =` (empty) to ignore `.user.ini` files.

3. **Allowlist local resources by key; never build include paths from parameters.**

```php
<?php
$modules = ['report' => __DIR__ . '/modules/report.php',
            'export' => __DIR__ . '/modules/export.php'];
$m = $_GET['module'] ?? '';
if (!isset($modules[$m])) { http_response_code(404); exit; }
require $modules[$m];
```

4. **Reject external schemes at input validation** as defense in depth.

```php
<?php
function is_safe_key(string $v): bool {
    if (preg_match('#^[a-z][a-z0-9+.-]*:#i', $v)) return false; // any scheme
    if (str_starts_with($v, '//')) return false;               // protocol-relative
    return (bool) preg_match('/^[a-z0-9_-]{1,32}$/', $v);
}
```

5. **Default-deny egress from the web tier**, allowing only required destinations (package mirrors via proxy, payment APIs, etc.).

```hcl
resource "aws_security_group" "web" {
  name   = "web-tier"
  vpc_id = var.vpc_id
  egress {
    description     = "Only to egress proxy"
    from_port       = 3128
    to_port         = 3128
    protocol        = "tcp"
    security_groups = [var.egress_proxy_sg_id]
  }
}
```

6. **Enforce through configuration management** (Ansible, Puppet, Chef, or baked images) so drift is reverted; treat a change to these keys as a reviewed change.

### Phase 3 — Roll out

- **Pilot:** turn off `allow_url_fopen` and apply egress restrictions in staging; log egress denials for two weeks to discover legitimate dependencies.
- **Broad:** roll out per application with the discovered allowlist in the egress proxy.
- **Enforce:** switch WAF CRS 931 rules to blocking; make egress default-deny mandatory for new web subnets.
- **Compatibility risks:** code using `file_get_contents('https://...')` breaks when `allow_url_fopen` is off — migrate to cURL through the egress proxy. Egress blocking can break update checks, webhooks and license validation. **Rollback:** revert the pool file or security group rule; `allow_url_include` should never be rolled back to On.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| `php.ini` and override audit | Platform/SRE | S |
| Code refactor to key allowlist | Application developers | M |
| Egress default-deny and proxy | Network/cloud engineering | M |
| Config management enforcement | Platform/SRE | S |
| WAF and detection rules | Security operations | S |

## 7. Verification and testing

- `php -r 'var_dump(ini_get("allow_url_include"));'` returns empty/"0" for each SAPI config; for FPM, verify via a staging-only diagnostics page that is removed afterwards.
- `grep` audits above return no `On` values and no per-directory overrides.
- Egress rules show no default-allow outbound from the web tier; from a web host, an outbound connection to an arbitrary internet address fails while the egress proxy path succeeds.
- Unit tests assert `is_safe_key()` rejects scheme-bearing and protocol-relative values and accepts allowlisted keys.
- CI: Semgrep/CodeQL rule blocks non-literal include arguments.
- Authorized, in-scope DAST against staging reports no file inclusion findings.

## 8. Detection and monitoring

**Log sources:** WAF logs, web access logs, VPC flow logs or host firewall logs, egress proxy logs, EDR/Sysmon/auditd on web hosts.

**Key signals:**
- WAF CRS 931xxx (RFI) hits.
- Parameters containing external URLs (`http:`, `https:`, `ftp:`) on endpoints that never take URLs.
- Firewall/VPC flow-log denials of unexpected outbound HTTP from web servers.
- Web server user spawning shells after an outbound fetch.

```kql
AzureDiagnostics
| where Category == "ApplicationGatewayFirewallLog"
| where ruleId_s startswith "931"
| summarize hits = count(), uris = make_set(requestUri_s, 20) by clientIp_s, bin(TimeGenerated, 15m)
| where hits >= 3
```

**Expected false positives:** endpoints that legitimately accept URLs (webhook configuration, link previews — which belong under SSRF controls), and scanners. Scope rules per route.

## 9. Incident response playbook

1. **Triage:** identify the vulnerable parameter, the remote URL requested, and whether the outbound fetch succeeded (proxy/flow logs). A successful fetch means assume code execution.
2. **Contain:** isolate the host; block the attacker host at the egress layer; apply a WAF virtual patch; set `allow_url_include = Off` immediately if it was on.
3. **Eradicate:** hunt for web shells, cron entries, new users and modified files; fix the include sink and the configuration drift that allowed it.
4. **Recover:** rebuild from a known-good image; rotate every secret on the host; invalidate sessions and API tokens.
5. **Lessons learned:** find how the setting was enabled (override, legacy image); add drift detection and egress default-deny to the baseline.

## 10. Implementation checklist

- [ ] `allow_url_include = Off` on every SAPI, locked with `php_admin_flag`
- [ ] `allow_url_fopen = Off` wherever remote fetch is not required
- [ ] Per-directory overrides (`.htaccess`, `.user.ini`) disabled or audited
- [ ] All includes use a key allowlist
- [ ] Input validation rejects schemes and `//`
- [ ] Web-tier egress default-deny with an explicit proxy allowlist
- [ ] Config management enforces settings and reverts drift
- [ ] WAF CRS 931xxx enabled and blocking
- [ ] Alerts on external URLs in parameters and egress denials
- [ ] SAST rule in CI for dynamic includes
- [ ] IR playbook covers web shell hunting and secret rotation

## 11. References

- PHP Manual — Runtime Configuration: `allow_url_include`, `allow_url_fopen`
- OWASP Web Security Testing Guide — Testing for File Inclusion
- OWASP Input Validation Cheat Sheet
- OWASP Core Rule Set documentation (rule group 931)
- MITRE CWE-98; CAPEC-253
- NIST SP 800-41 Rev. 1 — Guidelines on Firewalls and Firewall Policy
- CIS Benchmark for the web server in use (Apache HTTP Server or NGINX)
