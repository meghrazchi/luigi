# Security misconfiguration

> **Category:** Other common · **Part:** Part II — Common · **Severity:** High · **Related:** [Exposed storage bucket](../14-cloud-container/01-exposed-storage-bucket.md), [Kubernetes misconfiguration](../14-cloud-container/06-kubernetes-misconfiguration.md), [Default credentials](../09-authentication-session/12-default-credentials.md), [CORS misconfiguration](../08-web-application/20-cors-misconfiguration.md), [SaaS tenant misconfiguration](../28-saas-collaboration/08-saas-tenant-misconfiguration.md), [Use of components with known vulnerabilities](../17-other/09-use-of-components-with-known-vulnerabilities.md)
> **Standards:** CWE-16 (Configuration, category), CWE-209 (Generation of Error Message Containing Sensitive Information), CWE-489 (Active Debug Code), CWE-548 (Exposure of Information Through Directory Listing) / MITRE ATT&CK T1190 (Exploit Public-Facing Application) / OWASP Top 10 2021 A05 Security Misconfiguration

## 1. Summary

Security misconfiguration is any insecure setting in an application, framework, server, cloud service or device: defaults left in place, debug features enabled in production, unnecessary services exposed, overly permissive access, or missing hardening. It is one of the most common root causes of breaches because every layer of the stack has settings, and drift creeps in over time. The control that matters most is a version-controlled, automatically enforced hardened baseline (configuration as code with policy checks in CI), combined with continuous drift detection.

## 2. How the attack works

Attackers do not need a code flaw when a configuration already grants what they want. Internet-wide scanning finds misconfigured systems within hours of exposure.

In depth:
- **Insecure defaults.** Default accounts and passwords, sample applications, default admin consoles and permissive default policies shipped by vendors and left unchanged.
- **Debug and diagnostic features in production.** Framework debug modes, verbose stack traces, exposed management or actuator endpoints, and profilers reveal internals, secrets and sometimes allow code execution.
- **Unnecessary attack surface.** Services, ports, HTTP methods, directory listing and features that are enabled but not needed.
- **Overly permissive access.** Public cloud storage, wide-open security groups, anonymous binds, permissive CORS, and world-readable files.
- **Missing hardening.** Absent security headers, weak TLS settings, cookies without `Secure`/`HttpOnly`/`SameSite`, and unencrypted storage.
- **Inconsistency and drift.** Environments configured by hand differ from one another; emergency changes are never reverted; a new cloud service is launched outside the standard templates.

Well-known incidents include large data exposures from publicly readable cloud storage and databases deployed without authentication. The common thread is that nobody checked the effective configuration against a standard.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker scans for exposed services"] --> B["Finds default or debug configuration"]
    B --> C["Gains information or unauthenticated access"]
    C --> D["Reads data or changes settings"]
    D --> E["Pivots deeper into environment"]
    H["Hardened baseline images and templates"] -.blocks.-> B
    I["IaC policy checks in CI"] -.blocks.-> B
    N["Network exposure minimised"] -.blocks.-> A
    R["Least-privilege access policies"] -.blocks.-> D
    S["Segmentation"] -.blocks.-> E
    B --> D1["CSPM and drift alerts"]
    D --> D2["Audit log alerts on policy changes"]
```

## 4. Threat model

- **Preconditions:** a component runs with an insecure setting reachable by the attacker; no automated check compares running configuration against a baseline.
- **Assets at risk / impact:** data in exposed stores, credentials and secrets revealed through debug output, full system compromise through admin consoles, and reputational and regulatory impact from public exposures.
- **Affected environments:** web servers (nginx, Apache, IIS), application frameworks (Spring Boot, Django, ASP.NET Core, Express), databases, cloud IaaS/PaaS, Kubernetes, SaaS tenants, network devices and operating systems.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Governance | Documented hardening baselines per technology (CIS Benchmarks) | Prevent | P1 |
| Build | Golden images and templates built from the baseline | Prevent | P1 |
| SDLC | IaC scanning and policy-as-code gates in CI | Prevent | P1 |
| Application | Production profiles: debug off, generic errors, minimal endpoints | Prevent | P1 |
| Web tier | Security headers, no directory listing, version banners off | Prevent | P2 |
| Cloud | Organization guardrails (block public storage, enforce encryption) | Prevent | P1 |
| Network | Default-deny ingress, management interfaces off the internet | Prevent | P1 |
| Operations | CSPM / configuration compliance scanning and drift detection | Detect | P1 |
| Monitoring | Alerts on security-relevant configuration changes | Detect | P2 |
| Response | Auto-remediation for high-confidence findings | Respond | P3 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory technologies in use and select a baseline for each (CIS Benchmark, vendor hardening guide, DISA STIG).
- Run configuration assessment: CSPM for cloud accounts, CIS-CAT or OpenSCAP for hosts, `kube-bench` for Kubernetes, IaC scanners (Checkov, tfsec/Trivy config, KICS) for templates.
- Check internet-facing assets from the outside with an authorized external attack surface scan: open ports, admin consoles, directory listings, verbose errors, missing headers.
- Grep application config for debug flags and exposed management endpoints (`DEBUG = True`, `management.endpoints.web.exposure.include=*`, `app.UseDeveloperExceptionPage()` outside development).
- Record each finding with owner and severity.

### Phase 2 — Implement

1. **Framework production settings.** Disable debug, restrict hosts, harden cookies.

```python
# Django settings/production.py
DEBUG = False
ALLOWED_HOSTS = ["app.example.com"]
SESSION_COOKIE_SECURE = True
CSRF_COOKIE_SECURE = True
SESSION_COOKIE_HTTPONLY = True
SECURE_HSTS_SECONDS = 31536000
SECURE_HSTS_INCLUDE_SUBDOMAINS = True
SECURE_CONTENT_TYPE_NOSNIFF = True
SECURE_SSL_REDIRECT = True
X_FRAME_OPTIONS = "DENY"
```

```properties
# Spring Boot application-prod.properties
management.endpoints.web.exposure.include=health,info
management.endpoint.health.show-details=never
server.error.include-stacktrace=never
server.error.include-message=never
server.error.whitelabel.enabled=false
```

2. **Web server hardening.** Hide version banners, disable directory listing, restrict methods, add headers.

```nginx
server_tokens off;
autoindex off;
add_header X-Content-Type-Options "nosniff" always;
add_header Referrer-Policy "strict-origin-when-cross-origin" always;
add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
add_header Content-Security-Policy "default-src 'self'" always;

location / {
    limit_except GET POST { deny all; }
}
```

3. **Hardened images.** Build OS and container images from the CIS baseline with Packer or a Dockerfile pipeline; remove compilers, shells and package managers where possible; run as non-root.
4. **Policy-as-code in CI.** Fail pull requests that introduce public storage, open security groups or unencrypted volumes.

```rego
package terraform.security

deny[msg] {
  rc := input.resource_changes[_]
  rc.type == "aws_security_group_rule"
  rc.change.after.type == "ingress"
  rc.change.after.cidr_blocks[_] == "0.0.0.0/0"
  rc.change.after.from_port <= 22
  rc.change.after.to_port >= 22
  msg := sprintf("%s opens SSH to the internet", [rc.address])
}
```

```yaml
# CI step: scan IaC with Checkov
- name: IaC security scan
  run: |
    pip install checkov
    checkov -d infra/ --framework terraform --compact --quiet
```

5. **Cloud guardrails.** Enable account-level S3 Block Public Access, Azure Policy and GCP Organization Policy constraints (for example `constraints/storage.publicAccessPrevention`); deny disabling of encryption and logging.
6. **Remove defaults.** Change or disable all default accounts, delete sample apps and default pages, and disable unused services and ports.
7. **Generic error handling.** Return a correlation ID to the user and log details server-side only.
8. **Drift detection.** Run CSPM and host compliance scans daily; use AWS Config rules, Azure Policy compliance or equivalent; feed findings into the ticketing system with SLAs.

### Phase 3 — Roll out

- **Pilot:** apply baselines to one application stack and its environments; run policy checks in warn mode and tune exceptions.
- **Broad:** migrate workloads to golden images and templates; switch CI policy checks to blocking for new resources; remediate legacy findings by severity.
- **Enforce:** organization guardrails on; exceptions require a documented, time-limited waiver.
- **Compatibility risks:** strict headers (CSP) can break front-end features; disabling methods or endpoints can break integrations and monitoring; benchmark items may conflict with vendor support requirements. **Rollback:** configuration in version control allows reverting a single change; roll out CSP in `Content-Security-Policy-Report-Only` first.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Select and tailor baselines | Security architecture | M |
| Golden images and templates | Platform engineering | M |
| Framework and web server hardening | Application developers | S |
| Policy-as-code in CI | DevSecOps | M |
| Cloud guardrails and CSPM | Cloud security team | M |
| Drift remediation SLAs | Service owners | L |

## 7. Verification and testing

- **Compliance scans:** CIS-CAT/OpenSCAP and CSPM scores meet target per environment; trend tracked over time.
- **Header and banner checks:** an automated test requests key URLs and asserts headers are present and no `Server` version is disclosed.

```bash
curl -sI https://app.example.com/ | grep -Ei \
  'strict-transport-security|x-content-type-options|content-security-policy'
curl -s -o /dev/null -w '%{http_code}\n' https://app.example.com/actuator/env  # expect 404
```

- **Unit tests:** load the production settings module and assert `DEBUG is False` and cookie flags are set.
- **CI policy tests:** a deliberately non-compliant fixture template must fail the pipeline.
- **External verification:** an authorized, in-scope external scan confirms no admin consoles, directory listings or verbose errors are reachable.

## 8. Detection and monitoring

**Log sources:** cloud audit logs (CloudTrail, Azure Activity Log, Google Cloud Audit Logs), CSPM findings, configuration management reports, web server logs, Kubernetes audit logs.

**Key signals:**
- Changes that weaken posture: storage made public, security groups opened to `0.0.0.0/0`, encryption or logging disabled.
- New resources created outside the IaC pipeline (console or ad-hoc CLI).
- Requests hitting debug or management endpoints in production.

```spl
index=cloudtrail eventSource IN ("s3.amazonaws.com","ec2.amazonaws.com")
  eventName IN ("PutBucketAcl","PutBucketPolicy","DeletePublicAccessBlock",
                "AuthorizeSecurityGroupIngress")
| search requestParameters="*0.0.0.0/0*" OR eventName="DeletePublicAccessBlock"
   OR requestParameters="*AllUsers*"
| table _time userIdentity.arn eventName requestParameters.bucketName sourceIPAddress
```

**Expected false positives:** intentionally public assets (static websites, public datasets) — tag them and exclude by tag; approved break-glass changes during incidents.

## 9. Incident response playbook

1. **Triage:** confirm the misconfiguration, when it was introduced (audit logs, IaC history) and whether it was reachable from the internet.
2. **Contain:** revert the setting (remove public access, close the port, disable debug) through the pipeline or an emergency change.
3. **Scope:** review access logs for the exposure window — who accessed the resource, what data was read or changed; rotate any secrets that were exposed through debug output.
4. **Eradicate:** fix the template or image that produced the setting so redeployments do not reintroduce it; add a policy rule.
5. **Recover:** restore modified data and configuration; notify affected parties if personal data was exposed.
6. **Lessons learned:** identify why the guardrail or CI check did not catch it and close that gap.

## 10. Implementation checklist

- [ ] Hardening baseline selected per technology and documented
- [ ] Golden images and IaC templates built from the baselines
- [ ] Debug modes, stack traces and management endpoints disabled in production
- [ ] Default accounts, sample apps and unused services removed
- [ ] Security headers set; directory listing and version banners off
- [ ] IaC scanning and policy-as-code block non-compliant changes in CI
- [ ] Organization guardrails block public storage and disabled encryption
- [ ] Management interfaces not reachable from the internet
- [ ] Daily CSPM and host compliance scans with ticketed findings
- [ ] Alerts on posture-weakening configuration changes
- [ ] Time-limited waiver process for exceptions
- [ ] Authorized external attack surface scan on a schedule

## 11. References

- OWASP Top 10 2021 — A05 Security Misconfiguration
- OWASP HTTP Headers Cheat Sheet
- OWASP Error Handling Cheat Sheet
- CIS Benchmarks (operating systems, web servers, Kubernetes, cloud foundations)
- NIST SP 800-123 Guide to General Server Security
- NIST SP 800-128 Guide for Security-Focused Configuration Management of Information Systems
- NIST SP 800-70 National Checklist Program for IT Products
- DISA Security Technical Implementation Guides (STIGs)
- Django deployment checklist; Spring Boot Actuator documentation
