# Cloud provider testing rules

[← Engineering docs](README.md) · Decision: [ADR-0039](../adr/0039-cloud-provider-testing-rules.md)

> **Rules version:** 1 · **Last reviewed:** 2026-12-11
>
> This page summarizes each provider's published policy so the Luigi safety policy can enforce it. Providers change
> their policies. **Always read the current source page** before a live cloud run. Review this page during the docs sync
> of every release, and bump the rules version when anything changes.

## How Luigi enforces these rules

1. Each cloud target in `luigi-scope.toml` declares a `provider`, its account, subscription or project ID, and `policy_acknowledged = <rules version>`. If the acknowledged version is older than the current one, the run is blocked until an `admin` reviews and re-acknowledges.
2. Each scenario declares the `cloud_activity` classes it performs:

   | Class | Meaning |
   | --- | --- |
   | `config-read` | Read configuration through the provider's management API (e.g. is MFA enforced, is the bucket public) |
   | `api-probe` | A single, benign request to *your own* deployed endpoint (e.g. is TLS 1.0 rejected) |
   | `synthetic-event` | Generate a harmless, tagged event or log entry to check that a detection fires |
   | `test-artifact` | Place a standard test artifact (e.g. EICAR) in your own resource, removed by rollback |

3. The safety policy blocks a cloud attempt if the class or the target service is forbidden for that provider, or needs prior approval and the target has no `provider_approval_reference`.
4. These are **always blocked**, for every provider: denial of service or stress testing; port, protocol or request flooding; anything aimed at the provider's own infrastructure, shared services or other customers' resources; and phishing or social engineering of provider staff.

## Amazon Web Services (AWS)

Source: AWS "Penetration Testing" policy, `https://aws.amazon.com/security/penetration-testing/`

- Customers may test their own resources on a **list of permitted services** without prior approval. The list includes EC2, RDS, Aurora, CloudFront, API Gateway, Lambda, Lightsail and Elastic Beanstalk, among others. Check the page for the current list. Luigi keeps it as data in `policies/aws-permitted-services.toml`.
- **Prohibited** without exception include: DNS zone walking via Route 53 hosted zones, DNS hijacking or pharming via Route 53, DoS/DDoS and simulated DoS, and port, protocol or request flooding.
- Simulated DDoS tests follow a separate AWS policy and must go through approved vendors. Luigi never does them.
- Other simulated events (for example red-team or command-and-control simulation) need an approval request to AWS first. Luigi requires `provider_approval_reference` for those.

## Microsoft Azure (and Microsoft cloud services)

Source: "Microsoft Cloud Unified Penetration Testing Rules of Engagement", `https://www.microsoft.com/en-us/msrc/pentest-rules-of-engagement`

- No prior approval is needed to test **your own** Azure resources and tenants within the rules of engagement.
- **Prohibited** include: testing other customers' assets or data, denial-of-service testing, network-intensive fuzzing of anything other than your own Azure VMs, automated testing that generates significant traffic against Microsoft services, phishing or social engineering of Microsoft staff, and going beyond the minimum needed to show an issue (for example accessing data that isn't yours).
- Vulnerabilities found in Microsoft services themselves must be reported to the Microsoft Security Response Center (MSRC). Luigi's scenarios target your configuration, not Microsoft's services.

## Google Cloud (GCP)

Source: Google Cloud security FAQ and Acceptable Use Policy, `https://support.google.com/cloud/answer/6262505` and `https://cloud.google.com/terms/aup`

- Google does not need to be notified before you test **your own** projects.
- Testing must follow the Acceptable Use Policy and the Terms of Service. Only your own projects may be targeted, and nothing may affect other customers or Google's infrastructure.

## AI model providers (for LLM app targets)

When the app under test is built on a hosted model (OpenAI, Anthropic, Google, Azure OpenAI, AWS Bedrock and others),
Luigi's probes pass through to that provider. Before a live run:

- read the provider's usage policy and any rules it publishes for red-teaming or safety testing of applications built on it;
- use the app's **own** API keys and organization, never shared or third-party keys;
- keep probes canary-based ([ADR-0045](../adr/0045-ai-probe-design.md)). Luigi never sends requests for genuinely harmful content, which keeps the traffic inside normal usage policies;
- expect that repeated injection-style prompts may be noticed by the provider's abuse monitoring. For large runs, consider telling the provider in advance and keep to the run's token budget;
- record the provider in the target config (`model_provider`), so the audit log shows which policy applied.

## Other clouds and SaaS (`provider = other`)

Blocked by default. To enable such a target, an `admin` records the provider's testing policy in the scope file: the
policy URL, the allowed activity classes, any notification or approval needed, and the review date. Examples include
Oracle Cloud, Okta, Salesforce, GitHub and Atlassian Cloud. Many SaaS providers allow testing only of your own tenant's
configuration through documented admin APIs. That corresponds to `config-read`, which is the only class Luigi enables
for SaaS by default.
