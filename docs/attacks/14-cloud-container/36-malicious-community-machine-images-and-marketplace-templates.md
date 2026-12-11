# Malicious community machine images and marketplace templates

> **Category:** Cloud & container · **Part:** Part II — Common · **Severity:** High · **Related:** [Public snapshots and machine images](../14-cloud-container/11-public-snapshots-and-machine-images.md), [Supply chain dependency attack](../14-cloud-container/08-supply-chain-dependency-attack.md), [Exposed infrastructure-as-code state](../14-cloud-container/16-exposed-infrastructure-as-code-state.md), [Malicious package / typosquatting](../17-other/02-malicious-package-typosquatting.md), [Cloud resource hijacking](../14-cloud-container/15-cloud-resource-hijacking.md)
> **Standards:** CWE-494 / MITRE ATT&CK T1195.001 / MITRE ATT&CK T1195.002 / MITRE ATT&CK T1525 / MITRE ATT&CK T1078.004

## 1. Summary

Cloud providers host large catalogs of community machine images (AMIs, Azure Marketplace/Compute Gallery images, GCP public images) and marketplace deployment templates (CloudFormation, ARM/Bicep, Terraform modules, Deployment Manager). An attacker can publish an image or template that looks like a popular free appliance but ships with a backdoor, a miner, hard-coded credentials, or an over-permissive IAM role baked into the stack (ATT&CK T1195 supply chain compromise; T1525 implant internal image). Whoever launches it runs attacker code in their account from the first boot. The control that matters most is sourcing images and templates only from trusted, verified publishers through a curated internal catalog, and scanning everything before it is allowed to launch.

## 2. How the attack works

Infrastructure is increasingly assembled from shared building blocks. Engineers search a marketplace for "free hardened Nginx" or copy a one-click template from a blog, and trust is implied by a familiar name, a high launch count or a logo. That trust is the attack surface.

In depth:
- **Backdoored community images.** An image with an extra SSH key, a cron job, a reverse shell, a miner, or a modified system binary that calls out to the attacker on boot (ATT&CK T1195.001/.002). Because the image is a full disk, the payload runs with whatever role the instance is given.
- **Typosquatted or impersonating publishers.** A publisher name or image title that mimics a well-known vendor, counting on users not verifying the owner/account ID.
- **Credentials and over-broad roles baked into templates.** A CloudFormation/ARM/Terraform template that creates an instance profile or role with wildcard permissions, opens a security group to the world, or includes hard-coded attacker credentials or a provisioning script that pulls remote code.
- **Hidden callbacks in user-data / provisioning scripts.** Template `UserData`, `cloud-init`, custom-script extensions or `remote-exec` provisioners that download and execute code from an attacker-controlled URL at launch.
- **Compromised legitimate publisher.** A trusted publisher's build pipeline is compromised and a tainted version is pushed (overlaps with [supply chain dependency attack](../14-cloud-container/08-supply-chain-dependency-attack.md)).

Why it matters: the payload executes inside the victim's account with the instance's identity, enabling resource hijacking, data access and persistence. Root causes are launching from untrusted catalogs, no owner/publisher verification, no scanning of images or template IAM, and no internal golden-image pipeline.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker publishes backdoored image or template"] --> B["Engineer searches marketplace and selects it"]
    B --> C["Launches image or deploys template"]
    C --> D["Payload runs with instance role at boot"]
    D --> E["Hijack, data access or persistence"]
    F["Curated internal catalog of approved images"] -.blocks.-> B
    G["Allowed-publisher and owner-ID restriction"] -.blocks.-> B
    H["Scan images and template IAM before launch"] -.blocks.-> C
    I["Least-privilege instance role and egress control"] -.blocks.-> D
    B --> D1["Alert on launch from non-approved image owner"]
    C --> D2["Alert on boot-time egress to unknown host"]
```

## 4. Threat model

- **Preconditions:** engineers can launch images or deploy templates from public/community sources without allowlisting; no scanning or IAM review of the artifact; instances receive broad roles and unrestricted egress.
- **Assets at risk / impact:** full compromise of launched instances and their identities, data reachable by the instance role, account-wide persistence and cost from hijacking, and tainted golden images that propagate across the fleet.
- **Affected environments:** AWS community AMIs and AWS Marketplace, CloudFormation templates and Service Catalog; Azure Marketplace, Compute Gallery and ARM/Bicep templates; GCP public images and Marketplace/Deployment Manager; Terraform Registry modules used across all three.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Sourcing | Curated internal image catalog from trusted publishers only | Prevent | P1 |
| Governance | Restrict launches to approved image owner/publisher IDs | Prevent | P1 |
| Pipeline | Scan community images in isolation before approval | Prevent | P1 |
| IaC | Review/scan template IAM, security groups and user-data before use | Prevent | P1 |
| Identity | Least-privilege instance roles so a payload gains little | Prevent | P1 |
| Network | Restrict instance egress so boot-time callbacks fail | Prevent | P2 |
| Supply chain | Pin and verify Terraform modules and template sources | Prevent | P2 |
| Monitoring | Alert on launches from non-approved images and boot-time egress | Detect | P2 |
| Response | Quarantine and credential-rotation runbook | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- AWS: list running instances and their AMI IDs and owners; flag any AMI whose owner is not self or an approved account (`aws ec2 describe-images --image-ids <id> --query 'Images[].OwnerId'`).
- Inventory CloudFormation/ARM/Terraform templates and modules in use and their sources; note any referencing external script URLs in user-data/provisioners.
- Azure/GCP: identify VMs launched from Marketplace or public images and which publishers they came from.
- Review instance roles for wildcard permissions and instances with unrestricted egress.
- Confirm whether an internal golden-image pipeline and an approved-publisher list exist.

### Phase 2 — Implement

1. **Curated internal catalog.** Build golden images with Packer / EC2 Image Builder / Azure Compute Gallery from trusted bases, scanned and signed, and publish them through AWS Service Catalog, a shared Compute Gallery, or a GCP image family the org controls.
2. **Restrict launches to approved owners.** Deny `RunInstances` unless the AMI owner is on an allowlist, so community images cannot be launched directly.

```json
{
  "Sid": "OnlyApprovedAmiOwners",
  "Effect": "Deny",
  "Action": "ec2:RunInstances",
  "Resource": "arn:aws:ec2:*:*:instance/*",
  "Condition": {
    "StringNotEquals": {
      "ec2:Owner": ["self", "099720109477", "999988887777"]
    }
  }
}
```

3. **Scan before approval.** Mount/boot any candidate community image in an isolated, no-egress account and run malware, secret and configuration scanners; only approved, signed images enter the catalog.
4. **Review template IAM and scripts.** Gate IaC in CI with policy-as-code so templates cannot create wildcard roles, world-open security groups, or fetch remote scripts in user-data.

```hcl
# Terraform: pin module source and version; avoid remote-exec of external URLs
module "web" {
  source  = "app.terraform.io/acme/web/aws"
  version = "= 3.2.1"   # pin exact, verified version
}
```

```yaml
# Checkov / OPA style policy check in CI (conceptual)
rules:
  - id: no-wildcard-iam
    resource: aws_iam_policy
    deny_if: "statement.action contains '*'"
  - id: no-remote-exec-url
    resource: null_resource
    deny_if: "provisioner.remote-exec references http"
```

5. **Least-privilege instance roles.** Attach narrowly scoped instance profiles / managed identities so a backdoor cannot reach the rest of the account; never a wildcard admin role on general compute.
6. **Egress control.** Default instances to a security group / firewall policy that blocks arbitrary outbound and route through an egress proxy with an allowlist, so boot-time callbacks to attacker hosts fail.
7. **Verify module sources.** Use a private module registry; pin exact versions and verify checksums/signatures for Terraform modules and marketplace templates.

### Phase 3 — Roll out

- **Pilot:** stand up the internal catalog and approved-owner SCP in one account; migrate a few workloads to golden images.
- **Broad:** roll the SCP and IaC policy gates across OUs; replace community-image usage with catalog equivalents; move modules to the private registry.
- **Enforce:** block launches from non-approved owners and deployments that fail IaC policy; new accounts start with the catalog and egress controls.
- **Compatibility risks:** teams relying on a specific marketplace appliance need a vetting path to add it to the allowlist; egress controls can break legitimate package fetches. **Rollback:** a documented exception process to approve a publisher/image, and an egress allowlist entry, rather than disabling the controls.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Golden-image pipeline and internal catalog | DevOps / image engineering | L |
| Approved-owner SCP / policy | Cloud security | S |
| Isolated image scanning | Security / platform | M |
| IaC policy-as-code gates | AppSec / DevOps | M |
| Least-privilege instance roles and egress | Platform / network | M |
| Detection rules | Detection engineering | S |

## 7. Verification and testing

- **Owner restriction:** attempt to launch from a non-approved AMI owner in a sandbox and confirm the explicit deny.
- **Catalog:** confirm production workloads launch only from catalog/golden images (query running instances' AMI owners).
- **IaC gate:** a test PR adding a wildcard IAM role or a `remote-exec` of an external URL fails the policy check.
- **Scanning:** the image pipeline flags a planted test backdoor/secret and blocks approval.
- **Egress:** from a test instance, confirm outbound to an arbitrary host is blocked while allowlisted repos succeed.
- **Module pinning:** CI fails a module reference without a pinned version.

## 8. Detection and monitoring

**Log sources:** CloudTrail (`RunInstances`), Azure Activity Log, GCP Admin Activity logs, VPC flow logs / firewall logs, instance boot and provisioning logs, CSPM findings on IAM and security groups created by templates.

**Key signals:**
- `RunInstances` referencing an AMI whose owner is outside the approved list.
- Marketplace deployment creating roles with wildcard permissions or world-open security groups.
- Outbound connections from a freshly launched instance to an unknown host during the first minutes of boot.
- New instances in accounts/regions not expected to run compute, launched from public images.

```spl
index=cloudtrail eventName=RunInstances
| spath input=requestParameters output=ami path=imageId
| lookup approved_ami_owners ami_owner AS ami OUTPUT owner_ok
| search owner_ok=false
| table _time userIdentity.arn sourceIPAddress awsRegion ami
```

**Expected false positives:** approved marketplace appliances that have been vetted, base-OS vendor owner IDs (map them in the allowlist), and legitimate first-time compute in a new project.

## 9. Incident response playbook

1. **Triage:** identify the image/template source and owner, which instances launched from it, and the role each was given.
2. **Contain:** isolate affected instances (quarantine security group, no egress), snapshot for forensics, and deactivate the instance role sessions.
3. **Scope:** review CloudTrail/flow logs for what the instance role did and any outbound callbacks; check whether the image propagated into the internal catalog or other accounts.
4. **Eradicate:** terminate tainted instances, remove the image/template from any catalog, rotate credentials the instance could reach, and remove attacker persistence.
5. **Recover:** rebuild from a verified golden image; add the malicious owner/publisher to a blocklist; restore from clean backups where needed.
6. **Lessons learned:** tighten the approved-owner list, add the scanning gap to the pipeline, and brief engineers on sourcing rules.

## 10. Implementation checklist

- [ ] Internal curated catalog of scanned, signed golden images
- [ ] Launches restricted to an approved image owner/publisher allowlist
- [ ] Community images scanned in isolation before approval
- [ ] IaC policy gates block wildcard IAM, world-open SGs and remote-exec URLs
- [ ] Terraform modules and templates pinned and sourced from a private registry
- [ ] Least-privilege instance roles on general compute
- [ ] Egress restricted so boot-time callbacks fail
- [ ] Alert on launches from non-approved image owners
- [ ] Alert on boot-time egress to unknown hosts
- [ ] Quarantine and credential-rotation IR runbook
- [ ] Malicious publisher blocklist maintained

## 11. References

- AWS — Best practices for building AMIs and using AWS Marketplace responsibly
- Amazon EC2 Image Builder and AWS Service Catalog documentation
- Microsoft Learn — Azure Compute Gallery and Marketplace image publishing/consumption guidance
- Google Cloud — Trusted images organization policy (`compute.trustedImageProjects`)
- HashiCorp — Terraform module sources, version pinning and private registry
- MITRE ATT&CK T1195 Supply Chain Compromise and T1525 Implant Internal Image
- CIS Benchmarks for AWS, Azure and Google Cloud
- NIST SP 800-161 — Cybersecurity Supply Chain Risk Management
