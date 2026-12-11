# Local file inclusion (LFI)

> **Category:** Web application · **Part:** Part II — Common · **Severity:** High · **Related:** [Path traversal](../08-web-application/10-path-traversal.md), [Remote file inclusion (RFI)](../08-web-application/12-remote-file-inclusion-rfi.md), [Server-side template injection (SSTI)](../08-web-application/16-server-side-template-injection-ssti.md), [OS command injection](../08-web-application/09-os-command-injection.md)
> **Standards:** CWE-98 (Improper Control of Filename for Include/Require Statement) / CWE-22 / MITRE ATT&CK T1190 / CAPEC-252 / OWASP Top 10 2021 A03 Injection

## 1. Summary

Local file inclusion occurs when a file path used in an `include`, `require` or template lookup is attacker-controlled, so the application loads a file the developer never intended. At minimum it exposes source code, credentials and configuration; combined with log poisoning, PHP stream wrappers or session files it becomes remote code execution. The control that matters most is to never build include paths from request data: map a fixed key to a fixed file through an allowlist.

## 2. How the attack works

A file path used in an include or template is attacker-controlled, exposing source and config, and sometimes leading to code execution.

Beyond reading sensitive files, LFI escalates to RCE in several ways, all of which turn a read primitive into execution:

- **Log poisoning:** the attacker gets content written into a log file (for example via a request header) that the application later includes and interprets as code.
- **PHP stream wrappers:** wrappers such as `php://`, `phar://` and `data:` change how the include target is read or interpreted.
- **Session files:** attacker-influenced values stored in server-side session files become includable code.

The root cause is the same as path traversal (untrusted input reaching a filesystem API), but the sink is an interpreter rather than a plain read, which raises the impact.

## 3. Attack and defense diagram

```mermaid
flowchart TD
    A["Attacker supplies page or template parameter"] --> B["App builds include path from input"]
    B --> C["Include resolves to unintended local file"]
    C --> D["Source, config or secrets disclosed"]
    C --> E["Writable file such as log or session is included"]
    E --> F["Included content executed as code"]
    W["WAF CRS 930xxx and 933xxx rules"] -.blocks.-> A
    K1["Fixed allowlist map of page keys to files"] -.blocks.-> B
    K2["open_basedir and read-only code directory"] -.blocks.-> C
    K3["Logs, uploads, sessions outside web root and basedir"] -.blocks.-> E
    K4["Unregister risky stream wrappers, allow_url_include Off"] -.blocks.-> F
    D1["Detect: open_basedir warnings in PHP error log"] -.monitors.-> C
    D2["Detect: wrapper strings in request logs"] -.monitors.-> A
    D3["Detect: web user spawning shell"] -.monitors.-> F
```

## 4. Threat model

- **Preconditions:** a request parameter, cookie or header flows into `include`/`require`/`include_once`/`require_once`, a template loader, or a dynamic file loader; no allowlist; filesystem visibility not restricted by `open_basedir` or OS permissions. For RCE escalation, a file the attacker can influence (log, upload, session) must be reachable and the interpreter must parse it.
- **Assets at risk / impact:** application source code, `.env` and config files with database and API credentials, OS files readable by the web user, session data of other users; with escalation, full code execution as the web/PHP-FPM user and pivot to databases and internal networks.
- **Affected environments:** primarily PHP (mod_php, PHP-FPM) applications and CMS plugins; also any stack with dynamic template or module loading from a user-supplied name (for example JSP includes, server-side template engines, Node `require` with a variable path).

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Code | Allowlist mapping of include/template keys to fixed files; never concatenate input into include paths | Prevent | P1 |
| Runtime config | `allow_url_include = Off`, `allow_url_fopen = Off` where not needed, `open_basedir` restricted | Prevent | P1 |
| Runtime config | Unregister unused stream wrappers (for example `phar`) at bootstrap; disable `expect` and other risky extensions | Prevent | P2 |
| Filesystem | Logs, uploads and session files outside web root and outside `open_basedir`; code directory read-only to web user | Prevent | P1 |
| Process | Per-app PHP-FPM pool users, least privilege | Prevent | P2 |
| Edge | WAF with OWASP CRS 930xxx (LFI) and 933xxx (PHP injection) rules | Prevent/Detect | P2 |
| Monitoring | Alerts on `open_basedir restriction in effect` warnings and wrapper strings in requests | Detect | P2 |
| Endpoint | Alert on web server processes spawning shells | Detect | P2 |
| Operations | IR playbook for file disclosure and credential rotation | Respond | P3 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory every `include`, `require`, `include_once`, `require_once`, `file_get_contents`, `readfile` and template-render call whose argument is not a literal. Use SAST (Semgrep PHP rules, CodeQL) plus `grep -RnE '(include|require)(_once)?\s*\(?\s*\$' src/`.
- Audit all `php.ini` files and pool configs per SAPI (`/etc/php/*/fpm/php.ini`, `/etc/php/*/cli/php.ini`, `pool.d/*.conf`) for `allow_url_include`, `allow_url_fopen`, `open_basedir`, `disable_functions`.
- Map where logs, uploads and session files live, and whether they sit under the web root or inside `open_basedir`.
- Check ownership: can the web user write to the code directory?

### Phase 2 — Implement

1. **Replace dynamic includes with an allowlist.** Map include/template names from a fixed allowlist and reject anything not in it.

```php
<?php
$pages = [
    'home'    => __DIR__ . '/pages/home.php',
    'about'   => __DIR__ . '/pages/about.php',
    'contact' => __DIR__ . '/pages/contact.php',
];
$key = $_GET['page'] ?? 'home';
if (!is_string($key) || !array_key_exists($key, $pages)) {
    http_response_code(404);
    exit;
}
require $pages[$key];
```

2. **Harden `php.ini`.** Apply per SAPI and enforce via configuration management, not per-directory overrides.

```ini
; php.ini
allow_url_include = Off
allow_url_fopen   = Off
open_basedir      = /var/www/app/:/var/lib/php/sessions/
expose_php        = Off
```

3. **Remove unused stream wrappers at bootstrap.**

```php
<?php
// bootstrap.php, loaded before any request handling
foreach (['phar'] as $w) {
    if (in_array($w, stream_get_wrappers(), true)) {
        stream_wrapper_unregister($w);
    }
}
```

4. **Separate code from writable data.** Keep logs, uploads and session files outside the web root and outside `open_basedir` (the session path in the example is included only because PHP itself must reach it; keep it non-executable and outside the document root), and make the code directory read-only to the web user.

```bash
chown -R deploy:deploy /var/www/app
find /var/www/app -type d -exec chmod 755 {} +
find /var/www/app -type f -exec chmod 644 {} +
install -d -o app-www -g app-www -m 750 /var/log/app /srv/app-uploads
```

5. **Isolate PHP-FPM pools.** Run each app under its own user and lock settings with `php_admin_value` so code cannot override them; disable `expect` and other risky extensions.

```ini
; /etc/php/8.3/fpm/pool.d/app.conf
[app]
user = app-www
group = app-www
php_admin_value[open_basedir] = /var/www/app/:/var/lib/php/sessions/
php_admin_flag[allow_url_include] = off
php_admin_flag[allow_url_fopen] = off
```

6. **Non-PHP stacks:** resolve template names through a registry (for example a dictionary of template IDs) and configure template loaders with a fixed root directory; reject names containing path separators.

### Phase 3 — Roll out

- **Pilot:** apply `open_basedir` and wrapper changes in staging; run the full functional suite and watch PHP error logs for `open_basedir restriction in effect` from legitimate code paths (libraries reading `/tmp`, CA bundles, etc.).
- **Broad:** deploy per application via config management; add any legitimately required paths explicitly.
- **Enforce:** move the WAF CRS 930/933 rules from detection-only to blocking once false positives are tuned.
- **Compatibility risks:** `allow_url_fopen = Off` breaks code that fetches remote URLs with `file_get_contents` (migrate to cURL with an allowlist); `open_basedir` can break composer autoload paths outside the app root and has a measurable performance cost. **Rollback:** revert the pool config file and reload PHP-FPM; keep the code allowlist in place regardless.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Inventory dynamic include sinks | AppSec engineer | M |
| Refactor to allowlist maps | Application developers | M |
| `php.ini` and FPM pool hardening | Platform/SRE | S |
| Filesystem layout and permissions | Platform/SRE | S |
| WAF rule tuning | Security operations | M |
| Detection rules and alerts | Detection engineering | S |

## 7. Verification and testing

- **Config check:** `php -i | grep -E 'allow_url|open_basedir'` (and a `phpinfo()` check in staging, then removed) shows the expected values for each SAPI. For FPM, verify through a staging-only endpoint or `php-fpm -tt` output.
- **Code review:** confirm no `include`/`require` takes request data; add a Semgrep rule to CI that fails on non-literal include arguments.
- **Unit test:** assert that the page router returns 404 for any key not in the allowlist, including keys containing `/`, `..`, `:` or null bytes.
- **Permissions check:** `sudo -u app-www test -w /var/www/app/index.php && echo WRITABLE` must print nothing.
- **Wrapper check:** `php -r 'print_r(stream_get_wrappers());'` run through the bootstrap shows `phar` removed.
- **Authorized scanning:** run a DAST scan (for example OWASP ZAP active scan) against staging, in scope and authorized, and confirm no file inclusion findings.

## 8. Detection and monitoring

**Log sources:** web server access logs, WAF logs (CRS 930xxx/933xxx), PHP error logs, EDR/Sysmon or auditd process events on web hosts.

**Key signals:**
- WAF CRS 930xxx (LFI) and 933xxx (PHP injection) hits.
- PHP `open_basedir restriction in effect` warnings in error logs.
- Requests containing `php://`, `phar://` or `data:` wrappers, or encoded traversal sequences in include-style parameters.
- Web server or PHP-FPM user spawning a shell or network utility.

```spl
index=web sourcetype=access_combined
| eval uq=urldecode(uri_query)
| where match(uq, "(?i)(php://|phar://|data:|\.\./)")
| stats count values(uri_path) as paths by src_ip
| where count > 5
```

**Expected false positives:** security scanners, legitimate content that mentions `data:` URIs (for example image editors posting base64), and monitoring probes. Allowlist known scanner sources and tune by parameter name.

## 9. Incident response playbook

1. **Triage:** confirm the vulnerable parameter and sink from WAF and access logs; determine which files were returned (response sizes, status codes) and whether any writable file (log, upload, session) was included.
2. **Contain:** add a WAF virtual patch for the parameter, or take the endpoint offline; if execution is suspected, isolate the host from the network while preserving memory and disk.
3. **Eradicate:** ship the allowlist fix; remove poisoned log entries, uploads or session files; hunt for web shells and unexpected files in the web root and writable directories.
4. **Recover:** rotate all secrets readable by the web user (database passwords, API keys, `.env` contents, framework signing keys); rebuild compromised hosts from known-good images; invalidate sessions.
5. **Lessons learned:** add the pattern to SAST rules, extend hardening baselines to all PHP hosts, and review why writable data was reachable from the include path.

## 10. Implementation checklist

- [ ] All dynamic include/require and template sinks inventoried
- [ ] Every include uses a fixed allowlist map; unknown keys return 404
- [ ] `allow_url_include = Off` and `allow_url_fopen = Off` (where not needed) for every SAPI
- [ ] `open_basedir` set and locked with `php_admin_value`
- [ ] Unused stream wrappers such as `phar` unregistered at bootstrap; `expect` disabled
- [ ] Logs, uploads and sessions outside the web root
- [ ] Code directory read-only to the web user; per-app FPM pool users
- [ ] Semgrep/CodeQL rule in CI blocks non-literal include arguments
- [ ] WAF CRS 930xxx/933xxx enabled and in blocking mode
- [ ] Alerts on `open_basedir` warnings, wrapper strings and web-user shell spawns
- [ ] IR playbook includes secret rotation for web-readable credentials

## 11. References

- OWASP Web Security Testing Guide — Testing for File Inclusion
- OWASP File Upload Cheat Sheet and Input Validation Cheat Sheet
- PHP Manual — Runtime Configuration: `allow_url_include`, `allow_url_fopen`, `open_basedir`
- PHP Manual — `stream_wrapper_unregister`
- OWASP Core Rule Set documentation (rule groups 930 and 933)
- MITRE CWE-98 and CWE-22; CAPEC-252
- CIS Benchmark for the web server in use (Apache HTTP Server or NGINX)
