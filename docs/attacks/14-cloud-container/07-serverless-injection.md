# Serverless injection

> **Category:** Cloud & container · **Part:** Part II — Common · **Severity:** High · **Related:** [SQL injection](../08-web-application/01-sql-injection.md), [OS command injection](../08-web-application/09-os-command-injection.md), [Insecure deserialization](../08-web-application/15-insecure-deserialization.md), [Over-permissioned IAM](../14-cloud-container/02-over-permissioned-iam.md), [Supply-chain / dependency attack](../14-cloud-container/08-supply-chain-dependency-attack.md), [Resource exhaustion](../16-denial-of-service/03-resource-exhaustion.md)
> **Standards:** CWE-20 / CWE-74 / CWE-89 / CWE-78 / MITRE ATT&CK T1190 (Exploit Public-Facing Application) / OWASP Top 10 A03:2021 Injection

## 1. Summary
Serverless functions (AWS Lambda, Azure Functions, Google Cloud Functions/Cloud Run) are triggered by many event sources — HTTP, queues, storage uploads, stream records, email — and each field in each event is untrusted input. An unvalidated field that reaches a SQL query, shell, `eval`, template, or another service call becomes an injection; the function's execution role then defines the blast radius. The single most important control is strict schema validation at the function entry point for every event source, combined with parameterized sinks and a per-function least-privilege role.

## 2. How the attack works
Untrusted event data (HTTP, queue, storage event) injects into function logic or downstream calls.

Functions process many event sources, so an unvalidated field can inject into a database, command, or another service; over-broad function roles then widen the blast radius. Developers often treat non-HTTP events as "internal" and trusted — yet an S3 object key, an SQS message body, a DynamoDB stream record, or an email subject may be fully attacker-controlled. Injected data can reach SQL/NoSQL queries, OS commands via helper binaries, dynamic code evaluation, deserialization, or be forwarded into another function, propagating the injection. Because functions often carry environment-variable secrets and a role with broad resource access, a successful injection can read secrets, call cloud APIs as the function, or exhaust concurrency and run up cost.

## 3. Attack and defense diagram
```mermaid
flowchart LR
    A1["Attacker controls event field - HTTP, queue, object key"] --> A2["Function trusts field without validation"]
    A2 --> A3["Field reaches sink - SQL, shell, eval, downstream call"]
    A3 --> A4["Code or query executes with function role"]
    A4 --> A5["Data access, secret theft, lateral cloud calls"]
    C1["API Gateway validators + schema validation in handler"] -.blocks.-> A2
    C2["Parameterized queries, no shell or eval"] -.blocks.-> A3
    C3["Per-function least-privilege role"] -.blocks.-> A5
    C4["Secrets in Secrets Manager, not env vars"] -.blocks.-> A5
    C5["Reserved concurrency and timeouts"] -.blocks.-> A4
    D1["Validation-error spikes in logs"] -.detects.-> A2
    D2["GuardDuty Lambda Protection + CloudTrail unusual APIs"] -.detects.-> A5
```

## 4. Threat model
- **Preconditions:** a function consumes an event field an attacker can influence; the field flows to a dangerous sink without validation or parameterization; the function role grants useful permissions.
- **Assets at risk / impact:** databases and data stores the function touches, secrets in the function environment, other cloud resources reachable via the role, cost (denial of wallet) and availability.
- **Affected environments:** AWS Lambda, Azure Functions, Google Cloud Functions / Cloud Run functions, Cloudflare Workers, any FaaS; Python, Node.js, Java, .NET, Go runtimes.

## 5. Defensive controls
| Layer | Control | Type | Priority |
|---|---|---|---|
| Entry | Schema validation per event type; reject unknown fields | Prevent | P1 |
| Gateway | API Gateway request validators / WAF | Prevent | P2 |
| Code | Parameterized queries, SDK calls; no `eval`/shell/dynamic import | Prevent | P1 |
| Identity | One execution role per function, scoped to resource ARNs | Prevent | P1 |
| Runtime | Reserved concurrency, timeouts, memory limits | Prevent | P2 |
| Secrets | Secrets Manager / Parameter Store instead of plaintext env vars | Prevent | P2 |
| Pipeline | Code signing, SAST, dependency scanning | Prevent | P2 |
| Monitoring | Validation-error alerts, GuardDuty Lambda Protection, CloudTrail anomalies | Detect | P1 |

## 6. Implementation plan
### Phase 1 — Assess
- Inventory functions, their triggers and execution roles (`aws lambda list-functions`, `aws lambda list-event-source-mappings`).
- Flag roles shared across functions or containing wildcards (IAM Access Analyzer, Cloudsplaining).
- Run SAST (Semgrep/CodeQL) with taint tracking from `event`/`req` to SQL, shell, `eval`, deserialization sinks.
- List functions with secrets in plaintext environment variables.

### Phase 2 — Implement
1. Validate every event against a schema at the function entry point (API Gateway request validators, JSON Schema, pydantic/zod) and reject unknown fields.
2. Use parameterized queries and SDK calls; never pass event data to `eval`, shell (`subprocess` with `shell=True`, `child_process.exec`), or dynamic import.
```python
from pydantic import BaseModel, ConfigDict, constr
class Order(BaseModel):
    model_config = ConfigDict(extra="forbid")
    order_id: constr(pattern=r"^[A-Z0-9]{10}$")
def handler(event, ctx):
    o = Order.model_validate_json(event["body"])
    cur.execute("SELECT * FROM orders WHERE id = %s", (o.order_id,))
```
3. Node.js equivalent with zod and argument-array process execution:
```javascript
import { z } from "zod";
import { execFile } from "node:child_process";
const Evt = z.object({ key: z.string().regex(/^uploads\/[\w-]{1,64}\.png$/) }).strict();
export const handler = async (event) => {
  const { key } = Evt.parse(JSON.parse(event.body));
  // argument array, no shell interpolation
  execFile("/opt/bin/thumbnail", ["--input", key], { shell: false }, () => {});
};
```
4. Treat non-HTTP triggers the same way: validate S3 object keys (URL-decoded), SQS bodies, and stream records before use.
5. Give each function its own execution role scoped to specific resource ARNs; set reserved concurrency and timeouts to cap abuse.
```yaml
# AWS SAM
OrdersFn:
  Type: AWS::Serverless::Function
  Properties:
    Timeout: 10
    ReservedConcurrentExecutions: 50
    Policies:
      - DynamoDBReadPolicy: { TableName: !Ref OrdersTable }
```
6. Enable Lambda code signing, dependency scanning (Dependabot/Snyk/Trivy) in the deploy pipeline, and keep secrets in Secrets Manager rather than plain env vars (fetch and cache at cold start, or use the Parameters and Secrets Lambda extension).
7. Return generic errors to callers; log validation failures with a correlation ID but without echoing raw payloads.

### Phase 3 — Roll out
- **Pilot:** add validation in log-only mode on one high-traffic function to measure rejection rate before enforcing.
- **Broad:** split shared roles into per-function roles; add SAST gates for all serverless repos.
- **Enforce:** API Gateway validators on all routes; code-signing configuration set to `Enforce`.
- **Compatibility risks:** strict schemas rejecting legitimate older clients; reduced concurrency causing throttling. **Rollback:** relax schema version, raise reserved concurrency, revert to prior function version/alias.

### Owners and effort
| Task | Owner role | Effort |
|---|---|---|
| Function and role inventory | Cloud security engineer | S |
| Schema validation and sink fixes | Application developers | M |
| Per-function IAM roles | Platform / DevOps | M |
| SAST, dependency scanning, code signing | AppSec / DevOps | S |
| Alerting | Security operations | S |

## 7. Verification and testing
- SAST (Semgrep/CodeQL) in CI shows no injection sinks fed by `event`; IAM Access Analyzer shows no wildcard actions on function roles.
- Unit tests feed malformed, oversized and unknown-field events for every trigger type and assert rejection with a generic error.
- Integration test confirms a function role cannot call APIs outside its scope (`aws iam simulate-principal-policy`).
- `aws lambda get-function-code-signing-config` shows enforcement for production functions.
- Authorized, in-scope DAST against API Gateway endpoints in staging.

## 8. Detection and monitoring
- **Log sources:** CloudWatch Logs (function and API Gateway access logs), CloudTrail, GuardDuty Lambda Protection, WAF logs, X-Ray traces.
- **Signals:** spikes of validation errors; GuardDuty Lambda Protection network findings (calls to unusual destinations); CloudTrail calls from a function role to APIs it never normally uses; sudden concurrency/duration increases.

```
# CloudWatch Logs Insights - validation failure spike per source IP
fields @timestamp, requestId, sourceIp, errorType
| filter errorType = "ValidationError"
| stats count(*) as failures by sourceIp, bin(5m)
| filter failures > 50
| sort failures desc
```
- **Expected false positives:** client releases with schema mismatches, integration tests, load tests.

## 9. Incident response playbook
1. **Triage:** identify the function, trigger, payload pattern and time window; check CloudTrail for API calls made with the function role.
2. **Contain:** set reserved concurrency to 0 to stop the function, or block the source via WAF; detach or restrict the role.
3. **Eradicate:** fix validation/sink; rotate secrets the function could access; remove resources created by the role.
4. **Recover:** deploy the patched version via the signed pipeline; restore concurrency; verify data integrity of touched stores.
5. **Lessons learned:** add the payload class to unit tests and SAST rules; review other functions sharing the code pattern.

## 10. Implementation checklist
- [ ] Inventory of functions, triggers and roles complete
- [ ] Schema validation with unknown-field rejection on every handler
- [ ] Non-HTTP triggers validated the same as HTTP
- [ ] No `eval`, shell execution or dynamic import fed by event data
- [ ] All queries parameterized
- [ ] One least-privilege execution role per function
- [ ] Reserved concurrency and timeouts set
- [ ] Secrets moved out of plaintext env vars
- [ ] Code signing enforced; dependency scanning in pipeline
- [ ] SAST taint rules gate merges
- [ ] Validation-error and GuardDuty Lambda alerts live
- [ ] Function-compromise runbook documented

## 11. References
- OWASP Serverless Top 10
- OWASP Injection Prevention Cheat Sheet and Query Parameterization Cheat Sheet
- AWS Lambda Developer Guide — "Security in AWS Lambda" and "Configuring code signing"
- AWS Well-Architected Serverless Applications Lens — Security pillar
- Microsoft — "Securing Azure Functions"
- MITRE ATT&CK T1190
