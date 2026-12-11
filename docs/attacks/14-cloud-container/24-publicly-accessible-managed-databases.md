# Publicly accessible managed databases

> **Category:** Cloud & container · **Part:** Part II — Common · **Severity:** High · **Related:** [Overly permissive security groups and firewall rules](../14-cloud-container/25-overly-permissive-security-groups-and-firewall-rules.md), [Public snapshots and machine images](../14-cloud-container/11-public-snapshots-and-machine-images.md), [VPC peering and private endpoint over-exposure](../14-cloud-container/37-vpc-peering-and-private-endpoint-over-exposure.md), [Backup and data store exposure](../30-privacy-data/05-backup-and-data-store-exposure.md), [Default credentials](../09-authentication-session/12-default-credentials.md), [Password brute force](../09-authentication-session/02-password-brute-force.md)
> **Standards:** CWE-668 / MITRE ATT&CK T1190 (Exploit Public-Facing Application) / T1078.004 (Valid Accounts: Cloud Accounts) / OWASP Top 10 2021 A05 Security Misconfiguration

## 1. Summary

Managed databases (Amazon RDS and Aurora, Redshift, DocumentDB, OpenSearch; Azure SQL, Azure Database for PostgreSQL/MySQL, Cosmos DB; Google Cloud SQL, AlloyDB, Memorystore) can be given a public endpoint with a single flag and a firewall rule. Once the listener is reachable from the internet, only the database password stands between scanners and the data. The control that matters most is a preventive guardrail that keeps database endpoints private (no public IP, public network access disabled, private endpoints only), enforced at the organization level and backed by identity-based database authentication.

## 2. How the attack works

A managed database becomes internet-facing when two settings line up: the instance has a public address or public network access enabled, and its network filter (security group, server firewall rule, authorized network) admits the source. Defaults vary by service and by how the instance was created, and "temporary" access for a developer laptop or a BI tool is a common origin.

In depth:
- **Public endpoint flags.** RDS and Redshift `PubliclyAccessible=true`, Azure `publicNetworkAccess=Enabled`, Cloud SQL instances with an assigned public IPv4 address, OpenSearch domains deployed outside a VPC.
- **Over-wide network rules.** Security groups or authorized networks allowing `0.0.0.0/0` on 3306, 5432, 1433, 27017, 6379 or 9200; the Azure SQL rule "Allow Azure services and resources to access this server" (start and end IP `0.0.0.0`), which admits any Azure customer's resources, not only yours.
- **Weak authentication.** Static master passwords, shared admin logins, no TLS requirement, or engines whose access control is off by default (older Redis, search clusters with security plugins disabled).
- **Version and protocol attack surface.** Once reachable, unpatched minor versions and pre-authentication protocol bugs become exploitable, and password spraying against the admin user is constant.

Internet-wide scanners index open database ports within hours, and automated campaigns wipe exposed databases and leave ransom notes. It matters because the database is usually the system of record; a public endpoint turns a credential leak or a weak password into a full data breach. This file covers the endpoint and network exposure of the database service itself; storage buckets, snapshots and generic network rules are covered by [Exposed storage bucket](../14-cloud-container/01-exposed-storage-bucket.md), [Public snapshots and machine images](../14-cloud-container/11-public-snapshots-and-machine-images.md) and [Overly permissive security groups and firewall rules](../14-cloud-container/25-overly-permissive-security-groups-and-firewall-rules.md).

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Internet scanner finds open DB port"] --> B["Endpoint has public IP or public network access"]
    B --> C["Network rule admits any source"]
    C --> D["Password spraying or known engine bug"]
    D --> E["Authenticated DB session"]
    E --> F["Data theft, wipe or ransom note"]
    G1["Org policy: no public IP on DB instances"] -.blocks.-> B
    G2["Private endpoints and Private Service Connect only"] -.blocks.-> B
    G3["No 0.0.0.0/0 rules - deny by policy"] -.blocks.-> C
    G4["IAM or Entra DB auth, no static master password"] -.blocks.-> D
    G5["Encryption in transit and least-privilege DB roles"] -.blocks.-> F
    B --> D1["Config rule rds-instance-public-access-check"]
    D --> D2["Failed-login spike alert"]
```

## 4. Threat model

- **Preconditions:** the instance has a public address or public network access; a network rule admits untrusted sources; authentication relies on a guessable, reused or leaked password, or the engine has an unpatched pre-authentication flaw.
- **Assets at risk / impact:** all data in the database (PII, credentials, payment data), integrity of records, availability (destructive wipe and extortion), and onward access through credentials stored in tables.
- **Affected environments:** AWS RDS, Aurora, Redshift, DocumentDB, Neptune, OpenSearch Service, ElastiCache; Azure SQL Database and Managed Instance, Azure Database for PostgreSQL and MySQL flexible server, Cosmos DB, Azure Cache for Redis; Google Cloud SQL, AlloyDB, Memorystore, Bigtable; self-managed databases on cloud VMs behave the same way.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Organization | GCP `sql.restrictPublicIp` and `sql.restrictAuthorizedNetworks`; Azure Policy deny public network access; SCP or Config rule for RDS public access | Prevent | P1 |
| Network | Private subnets, Private Link / private endpoints / Private Service Connect | Prevent | P1 |
| Network | No `0.0.0.0/0` database rules; Azure "Allow Azure services" off | Prevent | P1 |
| Identity | RDS IAM authentication, Entra-only auth for Azure SQL, Cloud SQL IAM database auth | Prevent | P1 |
| Secrets | Master password managed in Secrets Manager / Key Vault with rotation | Prevent | P2 |
| Transport | TLS required (`rds.force_ssl`, `require_secure_transport`, Cloud SQL SSL mode) | Prevent | P2 |
| Patching | Auto minor version upgrade and maintenance windows | Prevent | P2 |
| Access path | Cloud SQL Auth Proxy, SSM port forwarding or bastion for humans | Prevent | P2 |
| Monitoring | CSPM rules, DB audit logs, failed-login alerts, threat detection for databases | Detect | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory every managed database across accounts and regions (AWS Config aggregator, Azure Resource Graph, Cloud Asset Inventory) with endpoint type and network rules.
- AWS: `aws rds describe-db-instances --query "DBInstances[?PubliclyAccessible].DBInstanceIdentifier"`; repeat for Redshift clusters and OpenSearch domains without VPC options.
- Azure: query Resource Graph for SQL servers and flexible servers with `publicNetworkAccess == 'Enabled'` and for firewall rules named `AllowAllWindowsAzureIps` or with start IP `0.0.0.0`.
- GCP: `gcloud sql instances list --format="table(name,ipAddresses)"`, then check `settings.ipConfiguration.authorizedNetworks` for `0.0.0.0/0`.
- Classify the data each instance holds and identify the client paths that rely on the public endpoint (developer laptops, SaaS BI tools, partners).

### Phase 2 — Implement

1. **AWS: make instances private** and enable IAM authentication; place them in DB subnet groups that contain only private subnets.

```bash
aws rds modify-db-instance --db-instance-identifier orders-db \
  --no-publicly-accessible \
  --enable-iam-database-authentication \
  --manage-master-user-password \
  --apply-immediately
aws rds modify-db-parameter-group --db-parameter-group-name orders-pg16 \
  --parameters "ParameterName=rds.force_ssl,ParameterValue=1,ApplyMethod=immediate"
```

2. **Azure: disable public network access** on SQL servers, remove the "Allow Azure services" rule, enable Entra-only authentication, and connect through private endpoints.

```bash
az sql server update -g rg-data -n sql-orders --enable-public-network false
az sql server firewall-rule delete -g rg-data -s sql-orders -n AllowAllWindowsAzureIps
az sql server ad-only-auth enable -g rg-data -n sql-orders
az network private-endpoint create -g rg-data -n pe-sql-orders \
  --vnet-name vnet-app --subnet snet-data \
  --private-connection-resource-id "$SQL_ID" \
  --group-id sqlServer --connection-name sql-orders-pe
```

3. **GCP: enforce org constraints** and move instances to private IP with the Cloud SQL Auth Proxy or connectors for clients.

```bash
gcloud resource-manager org-policies enable-enforce \
  constraints/sql.restrictPublicIp --organization=ORG_ID
gcloud resource-manager org-policies enable-enforce \
  constraints/sql.restrictAuthorizedNetworks --organization=ORG_ID
gcloud sql instances patch orders-db --network=projects/PROJ/global/networks/app-vpc \
  --no-assign-ip --ssl-mode=ENCRYPTED_ONLY
```

4. **Codify secure defaults** in IaC modules so a public database cannot be declared.

```hcl
resource "aws_db_instance" "orders" {
  identifier                          = "orders-db"
  engine                              = "postgres"
  publicly_accessible                 = false
  db_subnet_group_name                = aws_db_subnet_group.private.name
  vpc_security_group_ids              = [aws_security_group.db_from_app.id]
  iam_database_authentication_enabled = true
  manage_master_user_password         = true
  storage_encrypted                   = true
  auto_minor_version_upgrade          = true
  deletion_protection                 = true
}
```

5. **Restrict network rules** so the database security group only admits the application security group (source = security group ID, not a CIDR), per [Overly permissive security groups and firewall rules](../14-cloud-container/25-overly-permissive-security-groups-and-firewall-rules.md).
6. **Give humans a private path**: SSM Session Manager port forwarding, Azure Bastion, IAP or the Cloud SQL Auth Proxy, with SSO and short sessions; remove "my home IP" rules.
7. **Least-privilege database roles**: application roles without admin rights; the master account used only by automation.
8. **Turn on detection**: AWS Config `rds-instance-public-access-check`, `redshift-cluster-public-access-check`; Azure Policy built-ins for public network access on SQL and flexible servers; Security Command Center findings for public Cloud SQL; GuardDuty RDS Protection and Defender for SQL / Defender for open-source relational databases.

### Phase 3 — Roll out

- **Pilot:** convert one non-production database; validate application connectivity through private endpoints and DNS resolution of the private zone.
- **Broad:** migrate client paths (BI tools to private connectivity or a gateway in the VNet, developers to proxies) before closing each public endpoint.
- **Enforce:** set org constraints and Azure Policy to `Deny`; add an SCP or Config remediation for RDS; CI blocks IaC with `publicly_accessible = true`.
- **Compatibility risks:** SaaS tools that only connect over the internet, private DNS mistakes that break name resolution, and changes that require an instance restart. **Rollback:** re-enable public access temporarily with a single allowed source IP, time-boxed and ticketed, never `0.0.0.0/0`.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Database exposure inventory | Cloud security engineer | S |
| Private connectivity and DNS | Network / platform team | M |
| IAM / Entra DB authentication migration | DBA and application owners | M |
| Org policies and IaC module defaults | Cloud platform team | S |
| Detection and DB audit logging | Security operations | S |

## 7. Verification and testing

- `aws rds describe-db-instances` returns no instance with `PubliclyAccessible: true`; Config rules report compliant across the organization.
- `az sql server show --query publicNetworkAccess` returns `Disabled`; no firewall rule with start IP `0.0.0.0` remains.
- `gcloud sql instances describe orders-db --format="value(settings.ipConfiguration.ipv4Enabled)"` returns `False`; creating a public instance in a test project fails on the org constraint.
- CI: Checkov or tfsec fails a test module that sets `publicly_accessible = true`.
- Authorized, in-scope check: from an external host, the database DNS name resolves to a private address or the port is unreachable.
- Confirm that password login for the master user is not used by applications (DB audit logs show IAM or Entra principals).

## 8. Detection and monitoring

- **Log sources:** CloudTrail (RDS, Redshift, OpenSearch APIs), Azure Activity log and SQL auditing, GCP Admin Activity audit logs, database engine logs, GuardDuty RDS Protection, Defender for SQL, Security Command Center.
- **Key signals:** `ModifyDBInstance` or `CreateDBInstance` with `publiclyAccessible=true`; `AuthorizeSecurityGroupIngress` on database ports from `0.0.0.0/0`; Azure firewall rule writes; Cloud SQL `cloudsql.instances.update` changing authorized networks; spikes in failed logins from public IPs.

```kql
// Azure SQL server firewall changes opening access
AzureActivity
| where OperationNameValue =~ "MICROSOFT.SQL/SERVERS/FIREWALLRULES/WRITE"
    or OperationNameValue =~ "MICROSOFT.SQL/SERVERS/WRITE"
| where ActivityStatusValue =~ "Success"
| extend props = parse_json(Properties)
| project TimeGenerated, Caller, ResourceGroup, _ResourceId, OperationNameValue, props
| order by TimeGenerated desc
```

- **Expected false positives:** approved IaC deployments and DBA changes; time-boxed exceptions for migrations. Filter on the deployment identity and require a ticket reference.

## 9. Incident response playbook

1. **Triage:** confirm exposure window from configuration history; review engine and audit logs for successful logins from unexpected IPs, unusual queries and large result sets.
2. **Contain:** disable public access or remove the open rule; rotate the master password and any application credentials; terminate active sessions.
3. **Eradicate:** check for new database users, changed grants, malicious stored procedures or triggers, and ransom tables; patch the engine version.
4. **Recover:** restore from point-in-time recovery or snapshots taken before the intrusion; validate data integrity; rotate secrets that were stored in the database.
5. **Lessons learned:** add the missing org constraint or policy; replace the legitimate need that drove the public endpoint with a private path; assess breach-notification duties.

## 10. Implementation checklist

- [ ] Inventory of all managed databases with endpoint and network exposure
- [ ] No RDS, Redshift or OpenSearch resource publicly accessible
- [ ] Azure SQL and flexible servers have public network access disabled and no "Allow Azure services" rule
- [ ] GCP `sql.restrictPublicIp` and `sql.restrictAuthorizedNetworks` enforced
- [ ] Private endpoints / Private Service Connect with working private DNS
- [ ] IAM, Entra-only or Cloud SQL IAM database authentication enabled
- [ ] Master passwords managed and rotated by Secrets Manager or Key Vault
- [ ] TLS required on every engine
- [ ] Human access through proxy, bastion or SSM with SSO
- [ ] IaC modules default to private; CI blocks public database declarations
- [ ] CSPM rules and database threat detection routed to SOC
- [ ] Alerts on public-access and firewall changes tested

## 11. References

- Amazon RDS User Guide — "Hiding a DB instance in a VPC from the internet" and IAM database authentication
- AWS Config managed rules — `rds-instance-public-access-check`, `redshift-cluster-public-access-check`
- Microsoft Learn — Azure SQL Database connectivity settings, "Deny public network access" and Private Link
- Google Cloud SQL — Private IP, Cloud SQL Auth Proxy and organization policy constraints
- CIS AWS, Azure and Google Cloud Foundations Benchmarks — database services sections
- OWASP Database Security Cheat Sheet
- NIST SP 800-53 Rev. 5 — SC-7 Boundary Protection
