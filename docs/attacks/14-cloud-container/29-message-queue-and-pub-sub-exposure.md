# Message queue and pub-sub exposure

> **Category:** Cloud & container · **Part:** Part II — Common · **Severity:** High · **Related:** [Exposed storage bucket](../14-cloud-container/01-exposed-storage-bucket.md), [Overly permissive security groups and firewall rules](../14-cloud-container/25-overly-permissive-security-groups-and-firewall-rules.md), [Presigned URL and SAS token abuse](../14-cloud-container/27-presigned-url-and-sas-token-abuse.md), [Cross-tenant confused deputy](../14-cloud-container/09-cross-tenant-confused-deputy.md), [Webhook spoofing and abuse](../19-api-security/09-webhook-spoofing-and-abuse.md), [Data exfiltration](../15-cryptography-data/07-data-exfiltration.md)
> **Standards:** CWE-284 / CWE-306 / CWE-319 / OWASP Top 10 2021 A01 Broken Access Control, A05 Security Misconfiguration

## 1. Summary
Message queues, event streams and pub-sub topics (Amazon SQS/SNS/Kinesis/MSK/Amazon MQ, Azure Service Bus/Event Hubs/Event Grid, Google Pub/Sub, and self-hosted Kafka, RabbitMQ, NATS, MQTT or Redis) carry orders, events, PII and commands between services. When a resource policy allows any principal, a namespace-wide shared access key leaks, or a broker listens on the internet without authentication, outsiders can read the business event stream, inject forged messages that downstream consumers trust, or purge queues. The control that matters most is identity-based, least-privilege access to each queue or topic (no public principals, no shared root keys) combined with private network access and TLS.

## 2. How the attack works
Messaging services are often treated as internal plumbing, so their access controls get less review than APIs or buckets. Exposure arises in a few repeatable ways:

- **Public or over-broad resource policies.** An SQS queue or SNS topic policy with `"Principal": "*"` and no condition, a Pub/Sub topic or subscription that grants `allUsers` or `allAuthenticatedUsers`, or a policy that trusts any AWS account to publish. SNS topics that allow anyone to subscribe let an outsider attach their own endpoint and receive a copy of every message.
- **Shared keys instead of identities.** Azure Service Bus and Event Hubs support SAS keys; the namespace-level `RootManageSharedAccessKey` grants manage, send and listen on everything. Connection strings embedding it end up in app settings, repos and CI logs. Self-hosted brokers often use one shared username for all producers and consumers.
- **Network exposure of brokers.** Kafka listeners on `PLAINTEXT`, RabbitMQ management UI, NATS, MQTT and Redis pub-sub reachable from the internet without authentication, or managed brokers (Amazon MQ, MSK public access) switched to publicly accessible. Kafka with no authorizer, or `allow.everyone.if.no.acl.found=true`, permits any client to read and write any topic.
- **Trusting message content.** Consumers frequently assume that anything on an internal queue came from an internal producer. Injected messages can trigger refunds, shipments, privilege changes or deserialization bugs in the consumer.
- **Confused-deputy event sources.** A queue that allows a service principal (for example `sns.amazonaws.com` or `s3.amazonaws.com`) to deliver without an `aws:SourceArn` or `aws:SourceAccount` condition can receive events from another customer's resource.

Impact ranges from silent data exfiltration (reading or replaying the stream), to fraud and integrity attacks (forged events), to denial of service (purging queues, flooding topics, stopping consumers with poison messages). Internet-wide scans regularly find unauthenticated Kafka, RabbitMQ, MQTT and Redis endpoints, and leaked Azure Service Bus connection strings are a recurring secret-scanning finding.

## 3. Attack and defense diagram
```mermaid
flowchart LR
    A1["Attacker discovers queue, topic or broker endpoint"] --> A2["Authenticates with public policy, leaked SAS key or no auth"]
    A2 --> A3["Reads or replays message stream"]
    A2 --> A4["Publishes forged messages"]
    A2 --> A5["Purges queue or floods topic"]
    A4 --> A6["Consumer acts on forged event"]
    C1["Private endpoints, no public broker listeners"] -.blocks.-> A1
    C2["Identity-based auth, local or SAS auth disabled"] -.blocks.-> A2
    C3["Least-privilege send and receive per queue"] -.blocks.-> A3
    C4["Consumer validates schema, signature and producer identity"] -.blocks.-> A6
    C5["Policy conditions on SourceArn and SourceAccount"] -.blocks.-> A4
    D1["Access Analyzer and CSPM public-policy findings"] -.detects.-> A2
    D2["Audit logs on policy changes and unusual principals"] -.detects.-> A5
```

## 4. Threat model
- **Preconditions:** a queue/topic/broker reachable by the attacker, plus a permissive resource policy, a leaked shared key or connection string, or a broker with authentication or authorization disabled.
- **Assets at risk / impact:** confidentiality of event payloads (PII, orders, tokens embedded in messages), integrity of downstream business actions, availability of asynchronous processing, and the consuming services themselves.
- **Affected environments:** AWS SQS, SNS, Kinesis, MSK, Amazon MQ, EventBridge; Azure Service Bus, Event Hubs, Event Grid, Storage Queues; Google Pub/Sub; self-hosted Kafka, RabbitMQ, ActiveMQ, NATS, MQTT brokers and Redis, including those running in Kubernetes.

## 5. Defensive controls
| Layer | Control | Type | Priority |
|---|---|---|---|
| Access policy | No `*` / `allUsers` / `allAuthenticatedUsers` principals; per-queue least privilege | Prevent | P1 |
| Identity | Entra ID / IAM auth only; disable local and SAS auth; no root keys in apps | Prevent | P1 |
| Network | Private endpoints / VPC endpoints / Private Service Connect; brokers not public | Prevent | P1 |
| Transport | TLS required (`aws:SecureTransport`, `SASL_SSL`, AMQPS) | Prevent | P1 |
| Service-to-service | `aws:SourceArn` / `aws:SourceAccount` conditions on service principals | Prevent | P1 |
| Data | Encryption at rest with customer-managed keys for sensitive streams | Prevent | P2 |
| Application | Consumers validate schema, producer identity and message signatures | Prevent | P2 |
| Org guardrails | Org policy domain restriction, Azure Policy, SCPs against public grants | Prevent | P2 |
| Posture | IAM Access Analyzer, CSPM, Defender for Cloud recommendations | Detect | P1 |
| Logging | Audit of policy changes; data-plane logs for sensitive queues | Detect | P2 |

## 6. Implementation plan
### Phase 1 — Assess
- Inventory every queue, topic, stream and broker per account, subscription and project, including brokers deployed via Helm in clusters.
- AWS: enable IAM Access Analyzer (external access) and review findings for SQS queues and SNS topics; check `Principal` and conditions in each policy.
- Azure: list namespaces with `publicNetworkAccess` enabled or `disableLocalAuth` false; search for `RootManageSharedAccessKey` in app settings, Key Vault and repos.
- GCP: dump IAM policies of topics and subscriptions and flag public members.
```bash
for t in $(gcloud pubsub topics list --format='value(name)'); do
  gcloud pubsub topics get-iam-policy "$t" --format=json \
    | jq -r --arg t "$t" '.bindings[]?
      | select(.members[] | test("allUsers|allAuthenticatedUsers"))
      | "\($t) \(.role)"'
done
```
- Self-hosted: check listener configuration (Kafka `listeners` / `security.protocol`), authorizer settings, RabbitMQ users and vhost permissions, and whether management ports are exposed outside the cluster or VPC.

### Phase 2 — Implement
1. **Lock down AWS queue and topic policies.** Grant only named principals and service sources, and deny non-TLS access.
```json
{
  "Version": "2012-10-17",
  "Statement": [
    { "Sid": "AllowOrderTopicOnly", "Effect": "Allow",
      "Principal": { "Service": "sns.amazonaws.com" },
      "Action": "sqs:SendMessage",
      "Resource": "arn:aws:sqs:eu-west-1:111122223333:orders",
      "Condition": { "ArnEquals": { "aws:SourceArn": "arn:aws:sns:eu-west-1:111122223333:orders-topic" } } },
    { "Sid": "DenyInsecureTransport", "Effect": "Deny", "Principal": "*",
      "Action": "sqs:*",
      "Resource": "arn:aws:sqs:eu-west-1:111122223333:orders",
      "Condition": { "Bool": { "aws:SecureTransport": "false" } } }
  ]
}
```
2. **Use identity auth on Azure and disable shared keys and public access.** Assign data-plane roles (Azure Service Bus Data Sender / Data Receiver, Azure Event Hubs Data Sender / Data Receiver) scoped to the entity, then:
```bash
az servicebus namespace update -g rg-msg -n sb-prod \
  --disable-local-auth true --public-network-access Disabled
az eventhubs namespace update -g rg-msg -n eh-prod \
  --disable-local-auth true --public-network-access Disabled
```
3. **Scope Pub/Sub IAM per topic and subscription.** Grant `roles/pubsub.publisher` on the topic to the producer's service account and `roles/pubsub.subscriber` on the subscription to the consumer only; enforce the organization policy `iam.allowedPolicyMemberDomains` (domain restricted sharing) so public members cannot be added; place Pub/Sub inside a VPC Service Controls perimeter for sensitive projects.
4. **Use private connectivity.** SQS/SNS/Kinesis via interface VPC endpoints with endpoint policies; Service Bus and Event Hubs via Private Endpoints; Pub/Sub via Private Google Access or Private Service Connect. Keep Amazon MQ brokers non-public and MSK public access off unless strictly required.
5. **Harden self-hosted Kafka.** TLS and SASL on every listener, an authorizer with deny-by-default and per-principal ACLs.
```properties
listeners=SASL_SSL://0.0.0.0:9093
security.inter.broker.protocol=SASL_SSL
sasl.enabled.mechanisms=SCRAM-SHA-512
# KRaft mode authorizer; ZooKeeper mode uses kafka.security.authorizer.AclAuthorizer
authorizer.class.name=org.apache.kafka.metadata.authorizer.StandardAuthorizer
allow.everyone.if.no.acl.found=false
super.users=User:kafka-admin
```
6. **Harden RabbitMQ, NATS and MQTT.** Remove or keep the default `guest` user restricted to loopback (`loopback_users.guest = true`), use per-service users with vhost-scoped permissions, enable TLS listeners only, and never expose management ports publicly. For MQTT, disable anonymous access and use topic ACLs.
7. **Make consumers zero-trust.** Validate schema (schema registry or JSON Schema), check producer identity where the platform provides it (for example SNS message signatures, message attributes set by the broker), reject unexpected event types, and make handlers idempotent so replayed messages do no harm.
```python
from jsonschema import validate, ValidationError
ALLOWED_TYPES = {"order.created", "order.cancelled"}

def handle(msg: dict, schema: dict) -> None:
    try:
        validate(instance=msg, schema=schema)
    except ValidationError:
        raise RejectMessage("schema")          # route to dead-letter queue
    if msg["type"] not in ALLOWED_TYPES:
        raise RejectMessage("type")
    if already_processed(msg["id"]):           # idempotency key
        return
    process(msg)
```
8. **Guardrails in IaC.** Add policy-as-code checks (Checkov, tfsec/Trivy, OPA) that fail on public principals in `aws_sqs_queue_policy`, `aws_sns_topic_policy`, Pub/Sub IAM members and Service Bus namespaces with local auth enabled; assign the built-in Azure Policy definitions that require disabled local authentication and private endpoints for Service Bus and Event Hubs.

### Phase 3 — Roll out
- **Pilot:** apply Access Analyzer / CSPM findings and IaC checks in report mode; fix one product team's queues end to end, including consumer validation.
- **Broad:** migrate apps from SAS connection strings to managed identities, then disable local auth namespace by namespace; move brokers behind private endpoints.
- **Enforce:** IaC checks block merges; Azure Policy `Deny`; GCP domain-restricted sharing enforced; SCP or permission boundary preventing removal of TLS-deny statements.
- **Compatibility risks:** third-party producers that only support SAS or public endpoints; cross-account consumers needing explicit principals; Kafka clients without SASL support. **Rollback:** re-enable local auth on a single namespace temporarily with a scoped, short-lived SAS policy; add a temporary named-principal statement rather than `*`.

### Owners and effort
| Task | Owner role | Effort |
|---|---|---|
| Messaging inventory and policy audit | Cloud security | M |
| Policy rewrite and TLS enforcement | Platform / app owners | M |
| SAS-to-managed-identity migration | App teams | L |
| Private endpoints and broker network hardening | Network / platform | M |
| Consumer validation and idempotency | App teams | M |
| IaC and org-policy guardrails | Cloud governance | S |

## 7. Verification and testing
- IAM Access Analyzer shows no active external-access findings for SQS and SNS; GCP topic/subscription IAM contains no public members (rerun the Phase 1 script in CI).
- `az servicebus namespace show` and `az eventhubs namespace show` report `disableLocalAuth: true` and `publicNetworkAccess: Disabled`.
- An authorized, in-scope test from outside the VPC/VNet cannot connect to broker endpoints; a client without TLS is refused.
- Kafka: a client with valid credentials but no ACL is denied on produce and consume (integration test in a staging cluster).
- Consumer unit tests: messages with invalid schema, unknown type or duplicate ID go to the dead-letter queue and are not processed.
- IaC tests: a fixture with `Principal: "*"` on a queue policy fails the pipeline.

## 8. Detection and monitoring
- **Log sources:** AWS CloudTrail (management events for policy changes; SQS/SNS data events for sensitive queues), Azure Activity Log and Service Bus / Event Hubs diagnostic logs, GCP Cloud Audit Logs (Admin Activity for `SetIamPolicy`, Data Access for Pub/Sub), broker audit logs (Kafka authorizer logs, RabbitMQ connection logs).
- **Key signals:** policy changes that add public or cross-account principals; `PurgeQueue` or `DeleteQueue` from unexpected identities; new SNS subscriptions to external endpoints; sudden spikes in receive or publish volume; connections from IPs outside the VPC; SAS-key authentication on namespaces that should be identity-only.

```yaml
title: SQS or SNS Resource Policy Opened to Any Principal
logsource:
  product: aws
  service: cloudtrail
detection:
  selection:
    eventSource:
      - sqs.amazonaws.com
      - sns.amazonaws.com
    eventName:
      - SetQueueAttributes
      - SetTopicAttributes
      - AddPermission
  public:
    requestParameters|contains: '"Principal":"*"'
  condition: selection and public
level: high
falsepositives:
  - Statements with Principal * that are restricted by SourceArn or SourceAccount conditions
```
- **Expected false positives:** legitimate cross-account integrations, service-principal deliveries scoped by conditions, load tests causing volume spikes.

## 9. Incident response playbook
1. **Triage:** identify the exposed resource, how it was exposed (policy, key, network), the time window, and which principals or IPs sent or received messages.
2. **Contain:** remove public statements or members; regenerate SAS keys (primary and secondary) or rotate broker credentials; disable public network access; remove unknown SNS subscriptions.
3. **Scope:** determine whether messages were read (data classification of payloads) or injected (correlate consumer actions with unknown producers); check for purged or deleted queues.
4. **Eradicate:** reverse business actions triggered by forged messages; move consumers to identity-based auth; add consumer validation for the abused message types.
5. **Recover:** replay legitimate messages from source systems or dead-letter queues; restore deleted queues from IaC; notify data owners and, if PII was exposed, privacy/legal.
6. **Lessons learned:** add the misconfiguration pattern to IaC policy checks and CSPM custom rules; add consumer-side integrity checks.

## 10. Implementation checklist
- [ ] Inventory of all queues, topics, streams and brokers with owners
- [ ] No public or wildcard principals on SQS/SNS policies or Pub/Sub IAM
- [ ] Service-principal statements restricted by `aws:SourceArn` / `aws:SourceAccount`
- [ ] TLS enforced on every queue, topic and broker listener
- [ ] Azure Service Bus / Event Hubs local (SAS) auth disabled; managed identities in use
- [ ] Private endpoints or VPC endpoints for messaging; no public brokers
- [ ] Kafka authorizer deny-by-default with per-principal ACLs
- [ ] RabbitMQ default user restricted; management UI not public
- [ ] Consumers validate schema, type and idempotency; dead-letter queues configured
- [ ] IaC policy checks block public messaging resources
- [ ] Policy-change and purge/delete alerts in SIEM
- [ ] Runbook for key rotation and forged-message reversal

## 11. References
- AWS — Amazon SQS Developer Guide: security best practices; Amazon SNS Developer Guide: access control
- AWS — IAM Access Analyzer supported resource types
- Microsoft — Azure Service Bus and Azure Event Hubs: authenticate with Microsoft Entra ID, disable local authentication, network security
- Google Cloud — Pub/Sub access control; Organization Policy domain restricted sharing; VPC Service Controls
- Apache Kafka documentation — Security: encryption, authentication using SASL, authorization and ACLs
- RabbitMQ documentation — Access Control and TLS Support
- CIS Benchmarks for AWS, Azure and GCP foundations
- OWASP Top 10 2021 — A01 Broken Access Control, A05 Security Misconfiguration
