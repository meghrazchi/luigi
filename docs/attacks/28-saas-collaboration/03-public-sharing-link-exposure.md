# Public sharing link exposure

> **Category:** SaaS & collaboration platforms · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Exposed storage bucket](../14-cloud-container/01-exposed-storage-bucket.md), [SaaS tenant misconfiguration](../28-saas-collaboration/08-saas-tenant-misconfiguration.md), [Data exfiltration](../15-cryptography-data/07-data-exfiltration.md), [Insider threat](../17-other/03-insider-threat.md), [Backup and data store exposure](../30-privacy-data/05-backup-and-data-store-exposure.md)
> **Standards:** CWE-552 Files or Directories Accessible to External Parties / MITRE ATT&CK T1213 Data from Information Repositories

## 1. Summary

Collaboration suites let users create "anyone with the link" URLs for files and folders. Those links need no sign-in, never expire by default on many platforms, and spread through email, tickets, chat and search-engine indexing, so sensitive documents end up readable by anyone who finds the URL. The control that matters most is a tenant policy that limits or disables anonymous links, sets the default link to internal-only, and forces expiry on any link that is allowed.

## 2. How the attack works

This is primarily a misconfiguration and oversharing problem rather than an exploit. Users share in good faith; the exposure comes from link types and defaults.

In depth:
- **Anonymous links.** OneDrive/SharePoint "Anyone" links, Google Drive "Anyone with the link", Box "People with the link" and Dropbox public links grant access to whoever holds the URL, with no identity and often no audit trail of who that person is.
- **Discovery.** Links leak through forwarded email, public tickets and forums, pasted chat transcripts, browser history sync, URL scanners and, occasionally, search engine indexing of pages that embed them. Short or guessable link formats in some products have also allowed enumeration.
- **Folder-level links.** A link to a folder exposes every file later added to it, so a link created for one harmless document may later expose payroll exports.
- **Edit links.** Anonymous edit access lets outsiders alter or replace files, for example swapping an invoice template or planting malware in a shared folder.
- **No expiry, no owner.** Links outlive projects, employees and vendor contracts; when the owner leaves, nobody reviews them.

It matters because exposure is silent: there is no breach event, just a URL in the wrong place. Regulators treat exposure of personal data through public links as a reportable incident.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["User creates anyone-with-link share"] --> B["Link copied into mail, tickets or chat"]
    B --> C["Link leaks or is indexed"]
    C --> D["Outsider opens file without sign-in"]
    D --> E["Sensitive data downloaded or altered"]
    T["Tenant policy disables or limits anonymous links"] -.blocks.-> A
    DF["Default link type set to internal"] -.blocks.-> A
    L["Sensitivity labels and DLP block sharing of labeled data"] -.blocks.-> A
    X["Mandatory link expiry and view-only"] -.blocks.-> D
    R["Periodic link review and auto-revoke"] -.blocks.-> C
    A --> D1["AnonymousLinkCreated alert on sensitive site"]
    D --> D2["AnonymousLinkUsed from unusual locations"]
```

## 4. Threat model

- **Preconditions:** the tenant permits anonymous or public links; a user shares sensitive content with one; the link reaches someone unintended.
- **Assets at risk / impact:** personal data, financial records, source code, credentials in documents, customer contracts; integrity of shared templates if edit links exist; regulatory fines and notification costs.
- **Affected environments:** Microsoft SharePoint Online and OneDrive, Google Drive and Shared Drives, Box, Dropbox, Notion and Confluence public pages, Figma, Atlassian and similar collaboration tools.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Tenant | Disable anonymous links or restrict to specific sites | Prevent | P1 |
| Tenant | Default link type set to internal or specific people | Prevent | P1 |
| Tenant | Mandatory expiry and view-only for anonymous links | Prevent | P1 |
| Data | Sensitivity labels that block external sharing of labeled content | Prevent | P2 |
| Data | DLP policies detecting sensitive data in shared items | Detect/Prevent | P2 |
| Governance | Scheduled reports of public links and auto-revocation | Detect/Respond | P2 |
| Monitoring | Alerts on public link creation on sensitive sites | Detect | P2 |
| Awareness | Teach "share with specific people" as the default habit | Prevent | P3 |

## 6. Implementation plan

### Phase 1 — Assess

- Export current tenant sharing settings (SharePoint admin center > Policies > Sharing; Google Admin > Apps > Drive and Docs > Sharing settings).
- Run a sharing report for links of type "Anyone" (SharePoint "Data access governance" reports, Google Drive audit or a DLP scan) and rank by site sensitivity.
- Identify sites and shared drives that hold regulated data and teams with a genuine need for public distribution (marketing, public docs).

```powershell
Connect-SPOService -Url https://contoso-admin.sharepoint.com   # placeholder tenant
Get-SPOTenant | Select-Object SharingCapability, DefaultSharingLinkType,
  RequireAnonymousLinksExpireInDays, FileAnonymousLinkType, FolderAnonymousLinkType
Get-SPOSite -Limit All | Where-Object SharingCapability -eq "ExternalUserAndGuestSharing" |
  Select-Object Url, SharingCapability
```

### Phase 2 — Implement

1. **Restrict at tenant level (SharePoint/OneDrive).** Allow guest sharing but not anonymous links, default to internal links.

```powershell
Set-SPOTenant -SharingCapability ExternalUserSharingOnly `
  -DefaultSharingLinkType Internal `
  -DefaultLinkPermission View
# If anonymous links must remain for some sites:
Set-SPOTenant -RequireAnonymousLinksExpireInDays 14 `
  -FileAnonymousLinkType View -FolderAnonymousLinkType View
```

2. **Per-site exceptions.** Keep `ExternalUserAndGuestSharing` only on designated public-distribution sites and set sensitive sites to `Disabled` or `ExistingExternalUserSharingOnly`.

```powershell
Set-SPOSite -Identity https://contoso.sharepoint.com/sites/Finance -SharingCapability Disabled
Set-SPOSite -Identity https://contoso.sharepoint.com/sites/PublicDocs `
  -SharingCapability ExternalUserAndGuestSharing
```

3. **Google Workspace.** In Drive and Docs > Sharing settings, restrict sharing outside the organization to allowlisted domains or turn it off; set "When sharing outside is allowed, warn"; set the default general access for new files to restricted. Apply stricter settings to OUs handling regulated data; for Shared Drives, disable sharing with non-members.
4. **Box and Dropbox.** Disable or limit "People with the link" in the admin console, require passwords and expiry for public links.
5. **Labels and DLP.** Publish sensitivity labels (for example "Confidential") whose container or file settings block external sharing; add DLP rules that detect credit-card numbers, national IDs and similar in items shared externally and remove access automatically.
6. **Lifecycle.** Schedule a monthly job that lists links older than the allowed age or owned by departed users and revokes them.
7. **User experience.** Configure the share dialog defaults and add a short banner explaining why "Anyone" is unavailable.

### Phase 3 — Roll out

- **Pilot:** change the default link type first (low friction), then enforce expiry; monitor helpdesk tickets.
- **Broad:** disable anonymous links on all sites except approved public ones; revoke existing anonymous links on sensitive sites with owner notification.
- **Enforce:** DLP in blocking mode; quarterly sharing attestation by site owners.
- **Compatibility risks:** external partners using anonymous links for collaboration, public download links embedded in websites, scripts relying on public URLs. **Rollback:** re-enable per site, not tenant-wide; previously revoked links cannot be restored, so notify owners before bulk revocation.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Sharing settings audit and exposure report | Collaboration platform admin | M |
| Tenant and site sharing policy | Collaboration platform admin | S |
| Sensitivity labels and DLP | Data protection / compliance | L |
| Link lifecycle automation | Platform engineering | M |
| Alerts | SOC / detection engineering | S |
| Communication and exceptions process | IT service management | S |

## 7. Verification and testing

- Read back `Get-SPOTenant` and confirm sharing capability, default link type and expiry match the policy.
- As a test user on a sensitive site, confirm the "Anyone" option is not offered; on a public site, confirm an anyone link shows the enforced expiry and view-only permission.
- Open a test anonymous link in a private browser after the expiry period and confirm access is denied.
- Place a test file containing synthetic sensitive data (for example a test card number) in a share and confirm DLP blocks external access and raises an alert.
- In Google Workspace, confirm with a test user in the restricted OU that sharing outside the organization is blocked.

## 8. Detection and monitoring

**Log sources:** Microsoft 365 unified audit log (SharePoint and OneDrive sharing events), Google Workspace Drive audit log, Box and Dropbox admin event logs, DLP alerts.

**Key signals:**
- `AnonymousLinkCreated` on sites tagged sensitive; `SharingSet` that opens a folder broadly.
- `AnonymousLinkUsed` from many distinct IPs or from unexpected countries, suggesting the link has spread.
- Google Drive visibility changes to "people with link" or "public on the web".
- Bulk downloads via anonymous access.

```kusto
OfficeActivity
| where OfficeWorkload in ("SharePoint", "OneDrive")
| where Operation in ("AnonymousLinkCreated", "AnonymousLinkUsed")
| summarize Created = countif(Operation == "AnonymousLinkCreated"),
            Used = countif(Operation == "AnonymousLinkUsed"),
            DistinctIPs = dcount(ClientIP)
          by Site_Url, bin(TimeGenerated, 1d)
| where Used > 50 or DistinctIPs > 20
```

**Expected false positives:** marketing collateral and public documentation sites, event registration files, links shared with large partner audiences by design.

## 9. Incident response playbook

1. **Triage:** identify the exposed item, its sensitivity, link creation date and creator, and whether `AnonymousLinkUsed` events show access by unknown parties.
2. **Contain:** revoke the link (or all anonymous links on the site), set the site to no external sharing temporarily, and remove cached copies where possible (request search engine removal if indexed).
3. **Scope:** review access logs for IPs, user agents and downloads; check for other links created by the same user or on the same site.
4. **Eradicate:** apply sensitivity labels, move data to a restricted site, fix tenant or site settings that allowed the exposure.
5. **Recover:** notify data owners; perform breach-notification assessment for personal data; rotate any secrets found in the exposed files.
6. **Lessons learned:** tighten defaults, extend DLP coverage, add the site to the sensitive-site watchlist.

## 10. Implementation checklist

- [ ] Tenant sharing settings documented and existing anonymous links reported
- [ ] Anonymous links disabled tenant-wide or limited to approved sites
- [ ] Default link type set to internal, default permission view
- [ ] Anonymous links forced to expire and view-only where allowed
- [ ] Sensitive sites and shared drives set to no external sharing
- [ ] Google Drive external sharing restricted by OU
- [ ] Box and Dropbox public links restricted or password plus expiry
- [ ] Sensitivity labels block external sharing of confidential content
- [ ] DLP policies for regulated data in shared items
- [ ] Monthly automated revocation of stale public links
- [ ] Alerts on anonymous link creation and heavy anonymous use
- [ ] Exposure playbook includes secret rotation and notification assessment

## 11. References

- Microsoft Learn — Manage sharing settings for SharePoint and OneDrive
- Microsoft Learn — Best practices for sharing files and folders with unauthenticated users
- Microsoft Learn — Use sensitivity labels to protect content in Microsoft Teams, Microsoft 365 groups, and SharePoint sites
- Google Workspace Admin Help — Manage external sharing for your organization
- CIS Microsoft 365 Foundations Benchmark (SharePoint and OneDrive section)
- CIS Google Workspace Foundations Benchmark (Drive and Docs section)
- MITRE CWE-552
