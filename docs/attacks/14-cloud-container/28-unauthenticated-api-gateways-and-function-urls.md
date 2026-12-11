# Unauthenticated API gateways and function URLs

> **Category:** Cloud & container · **Part:** Part II — Common · **Severity:** High · **Related:** [Serverless injection](../14-cloud-container/07-serverless-injection.md), [Broken function level authorization (BFLA)](../19-api-security/02-broken-function-level-authorization-bfla.md), [Shadow and zombie APIs](../19-api-security/07-shadow-and-zombie-apis.md), [Unrestricted resource consumption](../19-api-security/05-unrestricted-resource-consumption.md), [Cloud organization guardrail gaps (SCP and org policy)](../14-cloud-container/38-cloud-organization-guardrail-gaps-scp-and-org-policy.md)
> **Standards:** CWE-306 / MITRE ATT&CK T1190 (Exploit Public-Facing Application) / OWASP API Security Top 10 2023 API2 Broken Authentication and API9 Improper Inventory Management

## 1. Summary

Serverless and managed API front doors (Amazon API Gateway and Lambda function URLs, Azure API Management and Azure Functions HTTP triggers, Google Cloud Run, Cloud Functions and API Gateway) can be published to the internet with authentication set to "none" in a single setting. Internal tools, admin endpoints and test functions then become callable by anyone who finds the URL, often with powerful execution roles behind them. The control that matters most is requiring an identity-based authorizer (IAM, JWT/OIDC, Entra ID) on every route and function by default, enforced by organization guardrails that block anonymous invocation unless an explicit, reviewed exception exists.

## 2. How the attack works

Cloud platforms make it easy to expose a function or route publicly so developers can test with a browser or webhook provider. The same setting is often promoted to production, and nobody owns the inventory of what is reachable.

In depth:
- **Anonymous function endpoints.** Lambda function URLs with `AuthType: NONE`, Lambda resource policies granting `lambda:InvokeFunction` to `*`, Cloud Run or Cloud Functions services with `allUsers` holding `roles/run.invoker` or `roles/cloudfunctions.invoker` (the `--allow-unauthenticated` flag), and Azure Functions HTTP triggers with `authLevel: anonymous`.
- **Gateway routes without authorizers.** API Gateway REST methods with `authorizationType: NONE`, HTTP API routes without a JWT or Lambda authorizer, or API Management operations without `validate-jwt` or subscription requirements. Often only one route in an otherwise protected API is missing its authorizer.
- **Shared-secret "auth".** Azure function keys, API Gateway API keys and static headers are shared secrets meant for metering or identification; they leak into clients and are not user authentication.
- **Bypass of the intended front door.** The default `execute-api` endpoint, the `*.run.app` URL or the `*.azurewebsites.net` hostname remain reachable even though traffic is meant to pass through a CDN, WAF or private gateway.
- **Consequences.** Callers reach business logic or admin functions directly (see [BFLA](../19-api-security/02-broken-function-level-authorization-bfla.md)), inject into downstream calls (see [Serverless injection](../14-cloud-container/07-serverless-injection.md)), read data with the function's role, or drive invocation and egress costs ("denial of wallet").

It matters because function URLs and service hostnames are discoverable through certificate transparency logs, client bundles, DNS and scanning, and because serverless roles are frequently broad. This file covers the exposure and authentication layer; input handling inside the function is covered by [Serverless injection](../14-cloud-container/07-serverless-injection.md).

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker discovers function or API URL"] --> B["Route or function allows anonymous invoke"]
    B --> C["Request bypasses CDN or WAF via default endpoint"]
    C --> D["Business or admin logic executes"]
    D --> E["Data access with function role or cost abuse"]
    G1["SCP deny FunctionUrlAuthType NONE and org policy deny allUsers"] -.blocks.-> B
    G2["JWT, IAM or Entra authorizer on every route"] -.blocks.-> B
    G3["Disable default endpoints, internal ingress only"] -.blocks.-> C
    G4["Function-level authorization and least-privilege role"] -.blocks.-> E
    G5["Throttling, quotas and reserved concurrency"] -.blocks.-> E
    B --> D1["CSPM finding: public function or route without auth"]
    D --> D2["Invocation spike and 4xx pattern alerts"]
```

## 4. Threat model

- **Preconditions:** an HTTP-reachable route or function with no identity check; network ingress open to the internet; the backend performs sensitive actions or holds a useful role.
- **Assets at risk / impact:** data and services reachable by the function role, administrative operations, downstream systems, availability and cloud spend.
- **Affected environments:** AWS API Gateway (REST, HTTP, WebSocket), Lambda function URLs, AppSync; Azure API Management, Azure Functions, App Service, Container Apps; Google Cloud Run, Cloud Functions, API Gateway, Apigee; equivalent edge function platforms.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Organization | SCP denying function URLs with `lambda:FunctionUrlAuthType` = `NONE`; GCP `iam.allowedPolicyMemberDomains` blocks `allUsers` | Prevent | P1 |
| Organization | GCP `run.allowedIngress` and `cloudfunctions.allowedIngressSettings`; Azure Policy requiring authentication on Function and App Service apps | Prevent | P1 |
| Gateway | JWT/OIDC, IAM (SigV4) or Lambda authorizer on every route; APIM `validate-jwt` | Prevent | P1 |
| App | App Service Authentication / IAP / Cloud Run IAM invoker for internal tools | Prevent | P1 |
| Network | Disable `execute-api` default endpoint; private APIs and internal ingress | Prevent | P2 |
| App | Function-level authorization checks inside the handler | Prevent | P1 |
| Abuse | Throttling, usage plans, quotas, reserved concurrency, WAF rate rules | Prevent | P2 |
| Inventory | Continuous discovery of routes and endpoints with auth type | Detect | P1 |
| Monitoring | Alerts on anonymous exposure changes and invocation anomalies | Detect | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- AWS: `aws lambda list-function-url-configs --function-name <fn>` per function to find `AuthType: NONE`; `aws lambda get-policy` for `"Principal": "*"`; `aws apigateway get-resources --embed methods` and `aws apigatewayv2 get-routes` for `authorizationType` / `AuthorizationType` of `NONE`.
- Azure: scan function code for `authLevel: "anonymous"` (function.json, decorators, attributes) and list apps without App Service Authentication; review APIM APIs lacking `validate-jwt` or subscription requirement.
- GCP: `gcloud run services get-iam-policy` and `gcloud functions get-iam-policy` for `allUsers` / `allAuthenticatedUsers`; check service ingress settings.
- Correlate with CDN/WAF configuration to find default endpoints reachable directly.
- Map each public endpoint to an owner, data sensitivity and whether anonymous access is a real requirement (public webhooks, marketing forms).

### Phase 2 — Implement

1. **AWS guardrail on anonymous function URLs.**

```json
{ "Version": "2012-10-17",
  "Statement": [{ "Sid": "DenyPublicFunctionUrls", "Effect": "Deny",
    "Action": ["lambda:CreateFunctionUrlConfig","lambda:UpdateFunctionUrlConfig"],
    "Resource": "*",
    "Condition": {"StringEquals": {"lambda:FunctionUrlAuthType": "NONE"}} }] }
```

2. **JWT authorizer on HTTP APIs** and no default endpoint (Terraform).

```hcl
resource "aws_apigatewayv2_api" "orders" {
  name                         = "orders"
  protocol_type                = "HTTP"
  disable_execute_api_endpoint = true   # traffic only via custom domain behind WAF
}
resource "aws_apigatewayv2_authorizer" "oidc" {
  api_id           = aws_apigatewayv2_api.orders.id
  authorizer_type  = "JWT"
  identity_sources = ["$request.header.Authorization"]
  name             = "oidc"
  jwt_configuration {
    issuer   = "https://idp.example.com/"
    audience = ["orders-api"]
  }
}
```

Attach `authorization_type = "JWT"` and `authorizer_id` on every `aws_apigatewayv2_route`; for REST APIs use Cognito, Lambda or `AWS_IAM` authorizers, and private endpoints with a resource policy for internal APIs.

3. **Azure API Management** validates tokens and throttles before requests reach the backend.

```xml
<inbound>
  <base />
  <validate-jwt header-name="Authorization" failed-validation-httpcode="401" require-scheme="Bearer">
    <openid-config url="https://login.microsoftonline.com/TENANT_ID/v2.0/.well-known/openid-configuration" />
    <audiences><audience>api://orders-api</audience></audiences>
    <required-claims>
      <claim name="roles" match="any"><value>Orders.Read</value></claim>
    </required-claims>
  </validate-jwt>
  <rate-limit-by-key calls="100" renewal-period="60" counter-key="@(context.Request.IpAddress)" />
</inbound>
```

4. **Azure Functions:** enable App Service Authentication with Entra ID and "require authentication" (return 401 for unauthenticated requests); restrict inbound access to APIM or Front Door with access restrictions or private endpoints; treat function keys as secondary.
5. **Google Cloud Run and Cloud Functions:** deploy private by default, grant `roles/run.invoker` to specific service accounts or groups, and restrict ingress; front human-facing internal tools with IAP.

```bash
gcloud run deploy orders-api --image=REGION-docker.pkg.dev/PROJ/app/orders:1.4.2 \
  --no-allow-unauthenticated \
  --ingress=internal-and-cloud-load-balancing
gcloud run services add-iam-policy-binding orders-api \
  --member="serviceAccount:frontend@PROJ.iam.gserviceaccount.com" \
  --role=roles/run.invoker
```

6. **Enforce GCP org policies:** `iam.allowedPolicyMemberDomains` (blocks `allUsers` bindings; manage public exceptions in a dedicated folder), `run.allowedIngress`, `cloudfunctions.allowedIngressSettings`.
7. **Authorize inside the handler** per function and per object, even behind an authorizer (see [BFLA](../19-api-security/02-broken-function-level-authorization-bfla.md)).
8. **Limit abuse:** stage and route throttling or usage plans, APIM quotas, reserved concurrency, Cloud Run max instances, WAF rate-based rules, and budget alerts.
9. **Legitimate public endpoints** (webhooks) verify a signature on every request and do nothing else without it.

### Phase 3 — Roll out

- **Pilot:** apply authorizers to a staging API and run contract tests for every route; run the SCP and GCP constraints in a sandbox OU/folder.
- **Broad:** migrate internal tools to IAP / Easy Auth; move public webhooks to a dedicated, documented exception list.
- **Enforce:** guardrails at the organization root; CI fails IaC that defines routes without authorizers or functions with anonymous auth.
- **Compatibility risks:** third-party webhook senders that cannot present tokens, mobile apps that need a token flow, health checks from load balancers, and the `allowedPolicyMemberDomains` constraint blocking intentionally public sites. **Rollback:** per-route authorizer changes are reversible by redeploying the previous stage; GCP exceptions via a folder-level policy override.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Endpoint and auth-type inventory | AppSec / cloud security | M |
| Authorizers and identity integration | Application developers / identity team | M |
| SCP, org policy and Azure Policy guardrails | Cloud platform team | S |
| Ingress restrictions and default endpoint removal | Platform / network | S |
| Throttling, quotas and cost alerts | Platform / FinOps | S |
| Detection rules | Security operations | S |

## 7. Verification and testing

- Inventory scripts report zero function URLs with `AuthType: NONE`, zero routes with `NONE` authorization and zero `allUsers` invoker bindings outside the exception list.
- Creating a function URL with `AuthType NONE` in a test account fails with an explicit SCP deny; adding `allUsers` to a Cloud Run service in a constrained project fails.
- Integration tests call every route without a token and with a token missing the required scope or role, expecting 401 and 403.
- The default `execute-api` hostname and the `*.run.app` URL return errors or are unreachable when ingress is restricted.
- Authorized, in-scope API scan (for example OWASP ZAP with an OpenAPI definition) against staging confirms no route is anonymously callable.

## 8. Detection and monitoring

- **Log sources:** CloudTrail (Lambda, API Gateway control plane), API Gateway access logs, Azure Activity log and APIM gateway logs, Function and App Service logs, GCP Admin Activity audit logs (`SetIamPolicy` on Run and Functions), Cloud Run request logs, CSPM findings.
- **Key signals:** creation or update of function URLs with auth type `NONE`; `AddPermission` with principal `*`; gateway deployments where a route's authorizer was removed; `allUsers` added to invoker roles; sudden invocation spikes or high 401/403 ratios from a few sources.

```yaml
title: Lambda made anonymously invocable
logsource: { product: aws, service: cloudtrail }
detection:
  url_none:
    eventSource: lambda.amazonaws.com
    eventName|startswith:
      - CreateFunctionUrlConfig
      - UpdateFunctionUrlConfig
    requestParameters.authType: NONE
  public_perm:
    eventSource: lambda.amazonaws.com
    eventName|startswith: AddPermission
    requestParameters.principal: '*'
  condition: url_none or public_perm
falsepositives:
  - Documented public webhook functions deployed by the pipeline
level: high
```

- **Expected false positives:** intentionally public endpoints on the exception list; S3 or SNS triggers adding service-principal permissions (filter where the principal is an AWS service).

## 9. Incident response playbook

1. **Triage:** identify the endpoint, when it became anonymous, and the function role's permissions; pull access logs for the exposure window.
2. **Contain:** switch auth to `AWS_IAM` / remove the `allUsers` binding / enable authentication; restrict ingress; set reserved concurrency to zero for a function under active abuse.
3. **Scope:** review what callers did — data read through the function, downstream API calls in CloudTrail or audit logs made by the function's identity, and cost impact.
4. **Eradicate:** fix the IaC that defined the route, add the authorizer, and narrow the execution role; look for changes made by the function role during the window.
5. **Recover:** rotate secrets accessible to the function; restore tampered data; request provider billing review for abuse costs if applicable.
6. **Lessons learned:** add the route to inventory with an owner; promote the relevant guardrail from audit to deny; add an unauthenticated-call test to CI.

## 10. Implementation checklist

- [ ] Inventory of every API route and function endpoint with its auth type and owner
- [ ] SCP denies Lambda function URLs with auth type `NONE`
- [ ] GCP `allowedPolicyMemberDomains`, `run.allowedIngress` and Functions ingress constraints enforced
- [ ] Azure Policy requires authentication on Function and App Service apps
- [ ] JWT, IAM or Entra authorizer attached to every route
- [ ] Default `execute-api` endpoints disabled; internal services use internal ingress
- [ ] Function-level authorization checks inside handlers
- [ ] Throttling, quotas, concurrency limits and budget alerts configured
- [ ] Public webhooks documented and signature-verified
- [ ] CI blocks routes without authorizers and anonymous function definitions
- [ ] Alerts on anonymous exposure changes tested

## 11. References

- AWS Lambda Developer Guide — "Control access to Lambda function URLs" (`lambda:FunctionUrlAuthType`)
- Amazon API Gateway Developer Guide — Controlling and managing access to REST and HTTP APIs, JWT authorizers
- Microsoft Learn — Authentication and authorization in Azure App Service and Azure Functions; API Management `validate-jwt` policy
- Google Cloud Run — Authentication overview, ingress settings, and restricting ingress with organization policy
- OWASP API Security Top 10 2023 — API2 Broken Authentication, API9 Improper Inventory Management
- OWASP Serverless Top 10
- NIST SP 800-204 — Security Strategies for Microservices-based Application Systems
