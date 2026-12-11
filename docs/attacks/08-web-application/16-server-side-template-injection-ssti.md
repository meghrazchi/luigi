# Server-side template injection (SSTI)

> **Category:** Web application · **Part:** Part II — Common · **Severity:** Critical · **Related:** [OS command injection](../08-web-application/09-os-command-injection.md), [Insecure deserialization](../08-web-application/15-insecure-deserialization.md), [Stored XSS](../08-web-application/04-stored-xss.md), [Server-side request forgery (SSRF)](../08-web-application/07-server-side-request-forgery-ssrf.md)
> **Standards:** CWE-1336 (Improper Neutralization of Special Elements Used in a Template Engine), CWE-94 (Code Injection) / MITRE ATT&CK T1190 (Exploit Public-Facing Application) / OWASP Top 10 2021 A03 Injection

## 1. Summary

Server-side template injection occurs when user input is evaluated by a server-side template engine as template source rather than as data, so template syntax executes inside the engine and often reaches full code execution on the server. Because modern engines (Jinja2, Twig, FreeMarker, Velocity, Thymeleaf and others) can reach language objects, a single flaw frequently becomes remote code execution. The control that matters most: never pass user input as template source — load templates only from trusted storage and pass user input exclusively as context variables.

## 2. How the attack works

User input is evaluated by a server-side template engine, so template syntax executes within the engine — often reaching code execution.

Input placed into a template string (not just template data) is interpreted. A trivial arithmetic expression wrapped in template delimiters, such as `{{7*7}}`, rendering as `49` confirms the flaw; engine-specific expressions then walk from template objects to Python or Java runtime objects and ultimately to the operating system.

Typical vulnerable patterns:

- Building a template by string concatenation or formatting with request data, then rendering it (for example Flask `render_template_string(user_text)`, Jinja2 `Template(user_input)`, Velocity `Velocity.evaluate` with request data).
- "Customizable" emails, invoices, or notification templates that tenants or users can edit, rendered with a full-featured, unsandboxed engine.
- Error pages or preview features that echo user input back through the template engine.

The difference from XSS is where execution happens: SSTI executes on the server, with the privileges of the rendering process.

## 3. Attack and defense diagram

```mermaid
flowchart TD
    A1["Attacker submits input containing template syntax"] --> A2["App concatenates input into template source"]
    A2 --> A3["Engine parses and evaluates expression"]
    A3 --> A4["Expression reaches runtime objects"]
    A4 --> A5["OS command or file access from web process"]
    C1["Templates loaded only from trusted files"] -.blocks.-> A2
    C2["Sandboxed or logic-less engine"] -.blocks.-> A4
    C3["Least privilege and no outbound network"] -.blocks.-> A5
    C4["Input validation and auto-escaping"] -.blocks.-> A1
    D1["Detect: template delimiters in unexpected fields"] -.monitors.-> A1
    D2["Detect: SecurityError and engine errors in logs"] -.monitors.-> A3
    D3["Detect: web process spawns shell"] -.monitors.-> A5
```

## 4. Threat model

- **Preconditions:** user-controlled data reaches the template *source* (not just the render context); the engine exposes object attribute access, method calls, or helper functions; no sandbox, or a sandbox with an escape path.
- **Assets at risk / impact:** remote code execution as the web application user; reading of configuration files, secrets and environment variables; database credentials; lateral movement and SSRF from the host; data exfiltration; defacement.
- **Affected environments:** any stack with server-side templating — Python (Jinja2, Mako, Django templates), Java (FreeMarker, Velocity, Thymeleaf), PHP (Twig, Smarty), Ruby (ERB), Node.js (Pug, EJS, Nunjucks, Handlebars), .NET (Razor). Highest risk in CMS, marketing/email builders and multi-tenant SaaS that allow user-authored templates.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Code | Never pass user input as template source; pass it only as data | Prevent | P1 |
| Code | Logic-less engine or sandboxed environment where users author templates | Prevent | P1 |
| Code | Auto-escaping enabled for all variables | Prevent | P2 |
| Engine config | FreeMarker `ALLOWS_NOTHING_RESOLVER`, `?api` disabled | Prevent | P1 |
| Runtime | Least-privilege service account, no outbound network, read-only filesystem | Prevent | P2 |
| CI | Semgrep / code search for dangerous render APIs | Prevent | P1 |
| Edge | WAF rules for template delimiters in unexpected parameters | Detect | P3 |
| App logs | Alert on sandbox `SecurityError` and template parse errors | Detect | P2 |
| Host / EDR | Alert on web process spawning shells | Detect | P1 |
| Operations | IR playbook for suspected RCE via templates | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory every template engine in use per service (dependency manifests: `requirements.txt`, `pom.xml`, `package.json`, `composer.json`).
- Search code for dynamic template construction: `render_template_string`, `Template(`, `Environment().from_string`, `Velocity.evaluate`, `new Template(` (FreeMarker), Twig `createTemplate`, `ejs.render` with non-constant strings.
- Identify features that let users or tenants author templates (email builders, report designers, CMS snippets) — these need a sandbox or logic-less engine.
- Check engine configuration: autoescape settings, FreeMarker `new_builtin_class_resolver` and `api_builtin_enabled`, Jinja2 environment class.

### Phase 2 — Implement

1. Load templates only from files or trusted storage; pass user input exclusively as context variables (`render_template("page.html", name=name)`, not `render_template_string(user_text)`).

```python
# Vulnerable: user text becomes template source
# return render_template_string("Hello " + request.args["name"])

# Safe: fixed template file, user data passed as a variable
from flask import render_template, request

@app.route("/hello")
def hello():
    return render_template("hello.html", name=request.args.get("name", ""))
```

2. If users must author templates, use a logic-less engine (Mustache/Handlebars without helpers that expose objects) or Jinja2 `SandboxedEnvironment` / `ImmutableSandboxedEnvironment`.

```python
from jinja2.sandbox import ImmutableSandboxedEnvironment
env = ImmutableSandboxedEnvironment(autoescape=True)
tmpl = env.from_string(tenant_template)   # only where users must author templates
html = tmpl.render(name=user_name)       # user data passed as data
```

3. For FreeMarker, set `TemplateClassResolver.ALLOWS_NOTHING_RESOLVER` and disable `?api`.

```java
Configuration cfg = new Configuration(Configuration.VERSION_2_3_32);
cfg.setNewBuiltinClassResolver(TemplateClassResolver.ALLOWS_NOTHING_RESOLVER);
cfg.setAPIBuiltinEnabled(false);
cfg.setOutputFormat(HTMLOutputFormat.INSTANCE);  // auto-escaping for HTML
cfg.setTemplateLoader(new ClassTemplateLoader(getClass(), "/templates"));
```

4. Enable auto-escaping (`autoescape=True` / `select_autoescape()`) so variables are escaped by context.

```python
from jinja2 import Environment, FileSystemLoader, select_autoescape
env = Environment(
    loader=FileSystemLoader("templates"),
    autoescape=select_autoescape(["html", "xml"]),
)
```

5. Validate and contextually escape all variables; for user-authored templates, restrict the context to plain data (strings, numbers, simple dicts), never pass ORM objects, request objects or modules.
6. Run template-rendering services with least privilege and no outbound network (non-root container user, read-only root filesystem, egress denied by network policy).
7. Add a CI guard that fails builds on dangerous APIs with request data.

```yaml
rules:
  - id: flask-render-template-string-user-input
    languages: [python]
    severity: ERROR
    message: User input must not be used as template source
    patterns:
      - pattern: flask.render_template_string(...)
      - pattern-not: flask.render_template_string("...", ...)
```

### Phase 3 — Roll out

- **Pilot:** convert the highest-risk feature (user-editable templates) to a sandboxed or logic-less engine in staging; run existing tenant templates through it and record breakages.
- **Broad:** enable the Semgrep rule in warn mode across repositories, fix findings, then switch it to blocking.
- **Enforce:** make sandboxed environments the only factory available in shared libraries; remove unsandboxed `from_string` helpers.
- **Compatibility risks:** existing tenant templates that call methods or filters not allowed by the sandbox will fail; provide a migration report and a safe allowlisted set of filters. **Rollback:** keep the previous template rendering path behind a feature flag for a short window, never re-enabling it for untrusted authors.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Inventory engines and dynamic template calls | AppSec engineer | S |
| Refactor to file-based templates with context data | Application developers | M |
| Sandbox / logic-less migration for user-authored templates | Feature team + AppSec | L |
| Engine hardening config (FreeMarker, autoescape) | Application developers | S |
| Container least privilege and egress policy | Platform / SRE | M |
| CI Semgrep rule and detection rules | AppSec / Detection engineering | S |

## 7. Verification and testing

- Code search / Semgrep confirms no `render_template_string`, `Template(user_input)`, or `Velocity.evaluate` with request data.
- Unit tests assert sandboxed rendering rejects attribute access to internals.

```python
import pytest
from jinja2.exceptions import SecurityError
from jinja2.sandbox import ImmutableSandboxedEnvironment

def test_sandbox_blocks_internal_attributes():
    env = ImmutableSandboxedEnvironment(autoescape=True)
    tmpl = env.from_string("{{ obj.__class__ }}")
    with pytest.raises(SecurityError):
        tmpl.render(obj="x")

def test_user_input_rendered_as_data(client):
    resp = client.get("/hello", params={"name": "{{7*7}}"})
    assert "49" not in resp.text
```

- Configuration check: FreeMarker configuration in code review shows `ALLOWS_NOTHING_RESOLVER` and API built-ins disabled; Jinja2 environments have autoescape on.
- Authorized, in-scope DAST against staging with template-injection checks enabled confirms expressions are rendered literally.
- Confirm the container runs as non-root and egress is blocked (attempt an outbound connection from the pod in staging and expect failure).

## 8. Detection and monitoring

**Log sources:** application logs (template engine exceptions), web server / WAF logs (request parameters), EDR or auditd process telemetry on application hosts, container runtime security events.

**Key signals:**
- `jinja2.exceptions.SecurityError` and other template-engine errors in app logs.
- Requests containing template delimiters (`{{`, `${`, `<#`) in unexpected fields.
- Web processes spawning shells.

```yaml
title: Web application runtime spawning a shell
status: experimental
logsource:
  category: process_creation
  product: linux
detection:
  selection_parent:
    ParentImage|endswith:
      - '/python3'
      - '/java'
      - '/node'
      - '/php-fpm'
  selection_child:
    Image|endswith:
      - '/sh'
      - '/bash'
      - '/dash'
  condition: selection_parent and selection_child
level: high
```

**Expected false positives:** legitimate fields that accept template-like syntax (developer tools, documentation editors), maintenance scripts executed by the app runtime, and engines that log benign parse errors from malformed tenant templates. Tune with field and service allowlists.

## 9. Incident response playbook

1. **Triage:** confirm the alert — correlate the request containing template syntax with engine errors and any child process or outbound connection from the same host and time window; identify the endpoint and template code path.
2. **Contain:** disable the affected feature or route (feature flag or WAF block rule), isolate the host or pod, and block outbound traffic from it.
3. **Eradicate:** fix the code to pass input as data or move to a sandbox; redeploy from a clean image; rotate every secret available to the process (database credentials, API keys, cloud credentials, session signing keys).
4. **Recover:** restore service with the fix, monitor closely for repeat attempts, and review database and cloud audit logs for actions taken with exposed credentials.
5. **Lessons learned:** add a regression test and Semgrep rule for the specific pattern, extend the inventory to similar features, and document the root cause.

## 10. Implementation checklist

- [ ] Inventory all template engines and dynamic template construction sites
- [ ] Refactor all routes to load templates from files and pass user input as context variables
- [ ] Migrate user-authored templates to a logic-less engine or `ImmutableSandboxedEnvironment`
- [ ] Configure FreeMarker with `ALLOWS_NOTHING_RESOLVER` and `?api` disabled
- [ ] Enable auto-escaping in every template environment
- [ ] Restrict render context for user-authored templates to plain data
- [ ] Run rendering services as non-root with read-only filesystem and no outbound network
- [ ] Add blocking Semgrep rule for `render_template_string` and equivalents in CI
- [ ] Add unit tests asserting sandbox rejects internal attribute access
- [ ] Run authorized, in-scope DAST template-injection checks against staging
- [ ] Alert on template `SecurityError`, delimiters in unexpected fields, and shell spawns
- [ ] Document IR playbook including secret rotation steps

## 11. References

- OWASP Web Security Testing Guide — Testing for Server-side Template Injection
- OWASP Top 10 2021 — A03 Injection
- MITRE CWE-1336 and CWE-94
- Jinja2 documentation — Sandbox (`SandboxedEnvironment`, `ImmutableSandboxedEnvironment`) and autoescaping
- Apache FreeMarker documentation — Configuration settings `new_builtin_class_resolver` and `api_builtin_enabled`, FAQ on untrusted templates
- Semgrep rule registry — template injection rules for Python, Java and JavaScript
- NIST SP 800-53 Rev. 5 — SI-10 Information Input Validation
