# Cloud & container

[← All categories](../README.md) · Part II — Common attacks · 42 attacks

Cloud attacks exploit misconfiguration, excessive permissions, and exposed secrets more
often than software bugs. A typical path turns one exposed entry point into stolen
credentials, then abuses broad IAM to move and exfiltrate.

```mermaid
flowchart LR
  E["Exposed entry (bucket / secret / SSRF)"] --> CR["Steal cloud credentials"]
  CR --> IAM["Abuse over-permissioned IAM"]
  IAM --> LAT["Lateral movement / data access"]
  LAT --> EX["Exfiltration / persistence"]
```

The plans fall into seven groups. **Identity and access** covers IAM misuse, privilege
escalation, trust relationships, keys, tokens and federation, and is where most cloud
breaches start. **Data exposure** covers storage, databases, snapshots, shareable links,
messaging and encryption keys. **Network and edge** covers security groups, unauthenticated
endpoints, peering and private connectivity. **Containers and Kubernetes** covers cluster
control plane, secrets, workload identity and east-west segmentation. **Compute and
serverless** covers metadata, function and image risks. **Detection evasion and
persistence** covers logging, disabled security services and backdoors. **Governance and
supply chain** covers organization guardrails, pipelines, IaC state and third-party images.

```mermaid
flowchart LR
  R["Cloud and container attacks"]
  R --> I["Identity and access"]
  R --> D["Data exposure"]
  R --> N["Network and edge"]
  R --> K["Containers and Kubernetes"]
  R --> C["Compute and serverless"]
  R --> P["Detection evasion and persistence"]
  R --> G["Governance and supply chain"]
  I --> I1["02 Over-permissioned IAM"]
  I --> I2["17 IAM privilege escalation paths"]
  I --> I3["18 Cross-account role trust"]
  I --> I4["19 Long-lived access keys"]
  I --> I5["20 Root and console takeover"]
  I --> I6["21 Federation trust abuse"]
  I --> I7["22 Managed identity token theft"]
  I --> I8["35 App and service principal credentials"]
  I --> I9["09 Cross-tenant confused deputy"]
  I --> I10["03 Exposed secrets and keys"]
  I --> I11["41 Unauthenticated identity pools"]
  D --> D1["01 Exposed storage bucket"]
  D --> D2["24 Public managed databases"]
  D --> D3["11 Public snapshots and images"]
  D --> D4["27 Presigned URL and SAS abuse"]
  D --> D5["29 Message queue exposure"]
  D --> D6["26 KMS key policy misconfiguration"]
  D --> D7["16 Exposed IaC state"]
  D --> D8["39 Shadow resources and bucket name squatting"]
  D --> D9["42 Cloud data warehouse account compromise"]
  N --> N1["25 Permissive security groups"]
  N --> N2["28 Unauthenticated API gateways"]
  N --> N3["37 Peering and private endpoint exposure"]
  K --> K1["05 Container escape"]
  K --> K2["06 Kubernetes misconfiguration"]
  K --> K3["12 Kubernetes RBAC escalation"]
  K --> K4["30 API server and kubelet exposure"]
  K --> K5["31 Kubernetes secrets exposure"]
  K --> K6["32 Workload identity misconfiguration"]
  K --> K7["33 Missing east-west segmentation"]
  C --> C1["04 SSRF to cloud metadata"]
  C --> C2["07 Serverless injection"]
  C --> C3["15 Cloud resource hijacking"]
  C --> C4["40 Cloud administration command abuse"]
  P --> P1["10 Cloud logging tampering"]
  P --> P2["34 Disabled security services"]
  P --> P3["23 Cloud persistence mechanisms"]
  P --> P4["14 Cloud ransomware"]
  G --> G1["38 Organization guardrail gaps"]
  G --> G2["13 CI/CD OIDC trust"]
  G --> G3["08 Supply chain dependency"]
  G --> G4["36 Malicious community images"]
```

More Kubernetes-specific attacks (privileged pods, admission webhooks, etcd, ingress controllers, GitOps, Helm, runtime drift and more) have their own category: [Kubernetes & container orchestration](../32-kubernetes/README.md).

## Attacks in this category

| Attack | Severity | Summary |
| --- | --- | --- |
| [Exposed storage bucket](01-exposed-storage-bucket.md) | High | Object storage (Amazon S3, Azure Blob Storage, Google Cloud Storage) that is publicly readable or writable leaks entire datasets or lets outsiders tamper with content served to users. |
| [Over-permissioned IAM](02-over-permissioned-iam.md) | High | Cloud identities (users, roles, service accounts, managed identities) routinely hold far more permission than their task needs. |
| [Exposed secrets / keys](03-exposed-secrets-keys.md) | Critical | Cloud access keys, API tokens, database passwords and private keys committed to repositories, baked into container images, or printed in CI logs are harvested — often by automated bots within minutes of a public push — and used directly against cloud APIs. |
| [SSRF to cloud metadata](04-ssrf-to-cloud-metadata.md) | Critical | Cloud instances expose a link-local metadata service (169.254.169.254) that hands out the instance role's temporary credentials. |
| [Container escape](05-container-escape.md) | Critical | Containers share the host kernel, so isolation depends on namespaces, cgroups, capabilities and LSM/seccomp filters being applied correctly. |
| [Kubernetes misconfiguration](06-kubernetes-misconfiguration.md) | High | Kubernetes is secure only when its many knobs are set correctly: an internet-exposed API server or dashboard, anonymous auth, broad RBAC bindings, auto-mounted service-account tokens, missing network policies and privileged pods each give an attacker a path from one foothold to the whole cluster. |
| [Serverless injection](07-serverless-injection.md) | High | Serverless functions (AWS Lambda, Azure Functions, Google Cloud Functions/Cloud Run) are triggered by many event sources — HTTP, queues, storage uploads, stream records, email — and each field in each event is untrusted input. |
| [Supply-chain / dependency attack](08-supply-chain-dependency-attack.md) | Critical | In a supply-chain attack the adversary does not attack you directly; they compromise something you trust — an open-source package, a maintainer account, a build tool, a CI action, or a vendor's update channel — so that your own pipeline pulls in and ships their code. |
| [Cross-tenant confused deputy](09-cross-tenant-confused-deputy.md) | High | A cross-tenant confused deputy happens when a trusted service or SaaS vendor that holds permissions in many customer accounts is tricked into using those permissions on behalf of the wrong tenant. |
| [Cloud logging tampering](10-cloud-logging-tampering.md) | High | Cloud logging tampering is an attacker with cloud credentials disabling, redirecting, filtering or deleting audit logs (CloudTrail, Azure Activity and diagnostic logs, Google Cloud Audit Logs) to hide what they do next. |
| [Public snapshots and machine images](11-public-snapshots-and-machine-images.md) | High | Disk snapshots, database snapshots and machine images (AMIs, managed images, custom images) are full copies of a server's storage. |
| [Kubernetes RBAC escalation](12-kubernetes-rbac-escalation.md) | High | Kubernetes RBAC escalation is gaining more cluster privilege than intended by abusing permissions that look harmless but are equivalent to admin: creating pods, reading secrets, binding roles, impersonating users or minting service account tokens. |
| [CI/CD OIDC trust misconfiguration](13-ci-cd-oidc-trust-misconfiguration.md) | High | CI/CD platforms such as GitHub Actions, GitLab CI and Azure Pipelines can exchange a short-lived OpenID Connect (OIDC) token for cloud credentials, removing the need for long-lived keys. |
| [Cloud ransomware](14-cloud-ransomware.md) | Critical | Cloud ransomware abuses the cloud provider's own APIs, rather than malware on hosts, to make data unavailable: objects are re-encrypted with keys the victim does not hold, keys are scheduled for deletion, backups and snapshots are deleted, and the data is often copied out first for extortion. |
| [Cloud resource hijacking](15-cloud-resource-hijacking.md) | High | Cloud resource hijacking is the use of a victim's cloud account to run the attacker's workloads: cryptocurrency mining on large or GPU instances, proxyware and bandwidth resale, spam and phishing infrastructure, or invoking paid AI model APIs ("LLMjacking"). |
| [Exposed infrastructure-as-code state](16-exposed-infrastructure-as-code-state.md) | High | Infrastructure-as-code tools such as Terraform, OpenTofu and Pulumi keep a state file that maps code to real resources. |
| [IAM privilege escalation paths](17-iam-privilege-escalation-paths.md) | Critical | An IAM privilege escalation path is a permission, or a chain of permissions, that lets a low-privileged cloud identity obtain the rights of a more powerful one: by editing its own policies, minting credentials for another principal, or making a cloud service run code as a privileged role. |
| [Cross-account role trust misconfiguration](18-cross-account-role-trust-misconfiguration.md) | High | Organizations run dozens or hundreds of accounts, subscriptions and projects, linked by roles that one environment can assume in another. |
| [Long-lived access key compromise](19-long-lived-access-key-compromise.md) | High | Long-lived cloud credentials (AWS IAM user access keys, GCP user-managed service account keys and HMAC keys, Azure storage account keys and service principal client secrets) remain valid until someone revokes them, carry no MFA, and work from anywhere on the internet. |
| [Root and console account takeover](20-root-and-console-account-takeover.md) | Critical | Every cloud estate has a handful of identities that sit above normal IAM: the AWS account root user, Microsoft Entra Global Administrators and billing account owners, and Google Cloud Identity or Workspace super administrators. |
| [Cloud identity federation trust abuse](21-cloud-identity-federation-trust-abuse.md) | Critical | Cloud platforms delegate authentication to external identity providers: a corporate IdP signs SAML assertions that AWS accepts, Entra ID trusts a federated domain's token service, GCP Workforce and Workload Identity Federation accept tokens from Okta, AWS or Azure, and AWS IAM Roles Anywhere trusts a certificate authority. |
| [Managed identity and service account token theft](22-managed-identity-and-service-account-token-theft.md) | High | Compute resources in the cloud carry an identity: an EC2 instance profile, ECS task role or Lambda execution role in AWS, a managed identity on an Azure VM, App Service or Function, or an attached service account on a GCP VM, Cloud Run service or Cloud Function. |
| [Cloud persistence mechanisms](23-cloud-persistence-mechanisms.md) | High | Cloud persistence is what an attacker does after the first compromise so that losing the original foothold (a rotated key, a reset password) does not end their access: extra access keys, new users, backdoored role trust policies, secrets added to app registrations, and scheduled or event-driven code that re-creates access. |
| [Publicly accessible managed databases](24-publicly-accessible-managed-databases.md) | High | Managed databases (Amazon RDS and Aurora, Redshift, DocumentDB, OpenSearch; Azure SQL, Azure Database for PostgreSQL/MySQL, Cosmos DB; Google Cloud SQL, AlloyDB, Memorystore) can be given a public endpoint with a single flag and a firewall rule. |
| [Overly permissive security groups and firewall rules](25-overly-permissive-security-groups-and-firewall-rules.md) | High | Cloud network filters (AWS security groups and network ACLs, Azure network security groups, Google Cloud VPC firewall rules) decide which sources can reach each workload. |
| [KMS key policy and encryption misconfiguration](26-kms-key-policy-and-encryption-misconfiguration.md) | High | Cloud key management services (AWS KMS, Azure Key Vault and Managed HSM, Google Cloud KMS) are only as strong as the policy on each key. |
| [Presigned URL and SAS token abuse](27-presigned-url-and-sas-token-abuse.md) | High | Presigned URLs (Amazon S3, Google Cloud Storage signed URLs) and shared access signatures (Azure Storage SAS) are bearer credentials embedded in a link: anyone holding the URL gets the access it encodes until it expires. |
| [Unauthenticated API gateways and function URLs](28-unauthenticated-api-gateways-and-function-urls.md) | High | Serverless and managed API front doors (Amazon API Gateway and Lambda function URLs, Azure API Management and Azure Functions HTTP triggers, Google Cloud Run, Cloud Functions and API Gateway) can be published to the internet with authentication set to "none" in a single setting. |
| [Message queue and pub-sub exposure](29-message-queue-and-pub-sub-exposure.md) | High | Message queues, event streams and pub-sub topics (Amazon SQS/SNS/Kinesis/MSK/Amazon MQ, Azure Service Bus/Event Hubs/Event Grid, Google Pub/Sub, and self-hosted Kafka, RabbitMQ, NATS, MQTT or Redis) carry orders, events, PII and commands between services. |
| [Kubernetes API server and kubelet exposure](30-kubernetes-api-server-and-kubelet-exposure.md) | Critical | The Kubernetes API server, the kubelet API on every node, and etcd are management planes: anyone who can reach them with a usable identity, or with anonymous access, can read cluster state and run commands in containers. |
| [Kubernetes secrets exposure](31-kubernetes-secrets-exposure.md) | High | A Kubernetes `Secret` is only base64-encoded, stored in etcd in plaintext unless encryption at rest is configured, and readable by anyone with `get` or `list` on secrets in its namespace. |
| [Kubernetes workload identity misconfiguration](32-kubernetes-workload-identity-misconfiguration.md) | High | Workload identity maps a Kubernetes service account to a cloud identity: IAM Roles for Service Accounts (IRSA) and EKS Pod Identity on AWS, Microsoft Entra Workload ID on AKS, and Workload Identity Federation for GKE. |
| [Missing east-west segmentation in clusters and service meshes](33-missing-east-west-segmentation-in-clusters-and-service-meshe.md) | High | Kubernetes networking is flat by default: every pod can reach every other pod, every Service, node ports, the kubelet, cluster DNS and often the cloud metadata service, across all namespaces. |
| [Disabling cloud security services and unused-region abuse](34-disabling-cloud-security-services-and-unused-region-abuse.md) | High | An attacker with privileged cloud access turns off the detection services that would catch them — GuardDuty, Security Hub, AWS Config, Microsoft Defender for Cloud, Google Security Command Center — and then operates in regions the organization never uses, where monitoring was never enabled in the first place. |
| [Cloud application and service principal credential abuse](35-cloud-application-and-service-principal-credential-abuse.md) | High | Cloud applications and service principals — Microsoft Entra ID app registrations and enterprise applications, Google Cloud service accounts, and the non-human identities behind OAuth integrations — authenticate with client secrets, certificates or keys rather than with a user password and MFA. |
| [Malicious community machine images and marketplace templates](36-malicious-community-machine-images-and-marketplace-templates.md) | High | Cloud providers host large catalogs of community machine images (AMIs, Azure Marketplace/Compute Gallery images, GCP public images) and marketplace deployment templates (CloudFormation, ARM/Bicep, Terraform modules, Deployment Manager). |
| [VPC peering and private endpoint over-exposure](37-vpc-peering-and-private-endpoint-over-exposure.md) | High | VPC peering, transit gateways, VNet peering and private-connectivity services (AWS PrivateLink, Azure Private Endpoint/Private Link, GCP Private Service Connect) extend a private network to other networks and accounts without touching the internet. |
| [Cloud organization guardrail gaps (SCP and org policy)](38-cloud-organization-guardrail-gaps-scp-and-org-policy.md) | High | Organization-level guardrails — AWS Service Control Policies (SCPs) and resource control policies, Azure Policy and management-group structure, and Google Cloud Organization Policy constraints — are the preventive backstop that stops even an account admin from doing dangerous things (disabling logging, leaving approved regions, making data public, deleting detection services). |
| [Shadow resources and predictable bucket name squatting](39-shadow-resources-and-predictable-bucket-name-squatting.md) | High | Object storage bucket names are global, so anyone can create a bucket with any free name. |
| [Cloud administration command and run command abuse](40-cloud-administration-command-and-run-command-abuse.md) | High | Cloud providers ship agents and APIs that let administrators run commands on virtual machines without network access: AWS Systems Manager Run Command and Session Manager, Azure Run Command and VM extensions, and Google Cloud OS Login, serial console and guest startup scripts. |
| [Unauthenticated identity pools and client credential vending](41-unauthenticated-identity-pools-and-client-credential-vending.md) | High | Mobile and web applications often obtain cloud credentials directly from a credential-vending service: Amazon Cognito identity pools, Firebase Authentication with Firestore, Realtime Database and Storage rules, or similar token brokers. |
| [Cloud data warehouse account compromise](42-cloud-data-warehouse-account-compromise.md) | High | Cloud data warehouses and analytics platforms (Snowflake, Google BigQuery, Amazon Redshift, Azure Synapse, Databricks) concentrate an organization's most valuable data behind an internet-reachable login. |

## How to use these plans

Each plan follows the same structure: summary, how the attack works, an attack-and-defense diagram, threat model, defensive controls, a phased implementation plan (assess → implement → roll out), verification, detection, an incident-response playbook, and a checklist. Start with the P1 controls of the Critical and High items.
