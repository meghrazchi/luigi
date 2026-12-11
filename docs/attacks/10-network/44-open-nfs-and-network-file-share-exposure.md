# Open NFS and network file share exposure

> **Category:** Network · **Part:** Part II — Common · **Severity:** High · **Related:** [LDAP and SMB null sessions](../10-network/23-ldap-and-smb-null-sessions.md), [SMB relay](../10-network/14-smb-relay.md), [Exposed storage bucket](../14-cloud-container/01-exposed-storage-bucket.md), [Backup and data store exposure](../30-privacy-data/05-backup-and-data-store-exposure.md), [Hardcoded secrets](../15-cryptography-data/02-hardcoded-secrets.md), [Ransomware](../11-malware-endpoint/01-ransomware.md)
> **Standards:** CWE-732, CWE-284 / MITRE ATT&CK T1135, T1039, T1080 / CIS Controls v8 3.3

## 1. Summary

Network file shares — NFS exports on Unix/Linux storage and SMB shares on Windows servers and NAS appliances — are frequently exported to everyone, writable by everyone, or trusting of whatever identity the client claims. An attacker or malicious insider on the network (or on the internet, when NFS or SMB is exposed) can then read sensitive data in bulk, harvest credentials from scripts and backups, plant malicious files that others will run, or encrypt the shares. The control that matters most is least-privilege share and filesystem permissions enforced with strong authentication: NFS exported only to named hosts with Kerberos (`sec=krb5p`) and root squashing, SMB shares without Everyone/guest write access, and neither protocol reachable from untrusted networks.

## 2. How the attack works

File shares are built for convenience, and their defaults and habits favour openness. Unlike SMB null sessions (anonymous enumeration of users and shares, covered in [LDAP and SMB null sessions](../10-network/23-ldap-and-smb-null-sessions.md)), the problem here is the data and write access the shares themselves grant.

In depth:
- **NFS trusts the client.** With NFSv3 and NFSv4 using `sec=sys` (AUTH_SYS), the server believes the numeric UID and GID the client sends. Anyone with root on any host the export allows can act as any non-root user on the share. Exports to `*` or to a whole subnet extend that trust to every machine an attacker might control.
- **`no_root_squash`.** Disabling root squashing means client root is root on the export, allowing ownership changes and setuid files that can lead to privilege escalation on hosts that mount the share.
- **Discoverable exports.** NFSv3 relies on `rpcbind` (111) and `mountd`, which advertise export lists to anyone who asks; NFS (2049) and rpcbind exposed to the internet have been widely observed in scan data.
- **Over-permissive SMB shares.** Shares and NTFS ACLs granting Everyone, Authenticated Users or Domain Users full control; "temporary" transfer shares; administrative data on departmental shares; guest access enabled on NAS appliances.
- **Sensitive content.** Scripts and configuration files with embedded passwords, database dumps, VM images and backups, HR and finance exports. Share crawling for keywords is a standard post-compromise step.
- **Writable shares as a weapon.** Writable shares used by many users allow planting malicious shortcuts, documents or binaries (tainting shared content), and are the primary blast radius for ransomware that encrypts every mapped drive.
- **Unencrypted transport.** NFS with `sec=sys` and SMB without encryption expose file content to anyone on path.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Discover share or export list"] --> B["Mount or connect"]
    B --> C["Read sensitive files and credentials"]
    B --> D["Write or plant malicious content"]
    B --> E["Bulk encryption by ransomware"]
    C --> F["Credential reuse and lateral movement"]
    P1["Firewall: no 111 or 2049 or 445 from untrusted networks"] -.blocks.-> A
    P2["Exports to named hosts with sec=krb5p and root_squash"] -.blocks.-> B
    P3["No Everyone or guest access, ABE enabled"] -.blocks.-> C
    P4["Read-only where possible, write by named group only"] -.blocks.-> D
    P5["Snapshots and offline backups"] -.blocks.-> E
    P6["Secrets removed from shares and rotated"] -.blocks.-> F
    C --> D1["Detect: one account touching many shares, 5140 and 5145"]
    E --> D2["Detect: mass rename or write rate on file server"]
```

## 4. Threat model

- **Preconditions:** an export or share reachable from the attacker's position; permissive export options or ACLs; NFS with `sec=sys`; sensitive data or writable locations on the share.
- **Assets at risk / impact:** bulk data theft (PII, IP, backups), credentials and keys in files, integrity of shared scripts and software, availability of all data on the share under ransomware.
- **Affected environments:** Linux/Unix NFS servers, NAS appliances, Windows file servers and DFS namespaces, Samba, cloud file services (Amazon EFS, Azure Files, Google Filestore) with permissive network rules.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Network | No NFS, rpcbind or SMB from the internet; internal access only from client subnets | Prevent | P1 |
| NFS | Exports to named hosts or netgroups, never `*`; `root_squash` (default) kept | Prevent | P1 |
| NFS | NFSv4 only with Kerberos `sec=krb5p` for sensitive exports | Prevent | P2 |
| SMB | Remove Everyone/Authenticated Users write; disable guest access; SMBv1 off | Prevent | P1 |
| SMB | Access-based enumeration and SMB encryption on sensitive shares | Prevent | P2 |
| Data | Data owner per share, periodic access review, secrets scanning of shares | Prevent/Detect | P1 |
| Resilience | Immutable snapshots and offline backups | Respond | P1 |
| Monitoring | Share access auditing (5140, 5145) and file activity monitoring | Detect | P2 |
| Response | Playbook for exposed data and mass-encryption events | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- List every file server, NAS and cloud file service; for each, its exports or shares, the networks allowed, and the data owner.
- On NFS servers, review `/etc/exports` and `/etc/exports.d/*`, and run `exportfs -v` to see effective options; flag `*`, broad subnets, `no_root_squash`, `insecure`, `sec=sys` on sensitive data.
- On Windows, export share and NTFS permissions for Everyone, Authenticated Users and Domain Users.

```powershell
Get-SmbShare | Where-Object { $_.Name -notmatch '\$$' } | ForEach-Object {
  $s = $_
  Get-SmbShareAccess -Name $s.Name |
    Where-Object { $_.AccountName -match 'Everyone|Authenticated Users|Domain Users' -and
                   $_.AccessRight -ne 'Read' } |
    Select-Object @{n='Share';e={$s.Name}}, @{n='Path';e={$s.Path}}, AccountName, AccessRight
}
Get-SmbServerConfiguration | Select-Object EnableSMB1Protocol, EncryptData, RejectUnencryptedAccess
```

- Run an authorized internal scan for hosts answering on 111, 2049 and 445 that are not in the file-server inventory, and an external scan to confirm none are public.
- Scan share contents for secrets and sensitive data classes with a data discovery or secrets-scanning tool.

### Phase 2 — Implement

1. **Restrict NFS exports.** Export only to named hosts or netgroups, keep `root_squash`, and use Kerberos for sensitive data:

```text
# /etc/exports
/srv/projects   app01.example.com(rw,sync,root_squash,sec=krb5p) app02.example.com(rw,sync,root_squash,sec=krb5p)
/srv/software   @build_hosts(ro,sync,root_squash,sec=krb5i)
# Never: /srv/data *(rw,no_root_squash)
```

   Apply with `exportfs -ra` and confirm with `exportfs -v`.
2. **Prefer NFSv4 only** so `rpcbind` and `mountd` need not be exposed:

```ini
# /etc/nfs.conf
[nfsd]
vers3=n
vers4.2=y
```

3. **Firewall file services.** Allow 2049 (and 111 only if NFSv3 remains) from client subnets only; block 445, 139, 111 and 2049 at the perimeter and in cloud security groups.
4. **Clean up SMB shares.** Replace Everyone/Domain Users write with named security groups per share, apply the same to NTFS ACLs, and enable access-based enumeration and encryption on sensitive shares:

```powershell
Revoke-SmbShareAccess -Name 'Finance' -AccountName 'Everyone' -Force
Grant-SmbShareAccess  -Name 'Finance' -AccountName 'CORP\GG-Finance-RW' -AccessRight Change -Force
Set-SmbShare -Name 'Finance' -FolderEnumerationMode AccessBased -EncryptData $true -Force
Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force
```

5. **Samba and NAS.** Disable guest mapping and old protocol versions, and restrict hosts:

```ini
# /etc/samba/smb.conf [global]
map to guest = Never
restrict anonymous = 2
server min protocol = SMB2_10
server smb encrypt = desired
hosts allow = 10.20.0.0/16
```

6. **Remove secrets from shares.** Move credentials into a secrets manager and rotate anything found during the scan.
7. **Ransomware resilience.** Enable immutable snapshots on NAS and file servers (or Volume Shadow Copy with protected backups) and keep offline or logically separated backups.
8. **Cloud file services.** Mount targets and private endpoints only in required subnets; security groups allow 2049/445 only from application subnets; Azure Files public network access disabled where private endpoints are used.

### Phase 3 — Roll out

- **Pilot:** change one department share and one NFS export; monitor access-denied events for a week.
- **Broad:** work share by share with data owners; enable auditing first so access-denied events reveal missing groups.
- **Enforce:** new shares only through a request with owner, group and classification; quarterly access reviews; recurring secrets scan.
- **Compatibility risks:** legacy clients needing NFSv3 or SMBv1, applications that rely on root access to exports, Kerberos keytab deployment on NFS clients, users losing access through broad group removal. **Rollback:** re-grant the specific group that broke (not Everyone) and keep the previous `/etc/exports` in version control.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Share and export inventory with data owners | Infrastructure / storage team | M |
| NFS export hardening and Kerberos | Linux / storage engineering | M |
| SMB share and NTFS ACL clean-up | Windows administrators with data owners | L |
| Secrets discovery and rotation | Security engineering | M |
| Snapshots and backups | Backup / storage team | S |
| Share auditing and detections | SOC / detection engineering | S |

## 7. Verification and testing

- **NFS:** `exportfs -v` shows no `*`, no `no_root_squash`, and `sec=krb5p` on sensitive exports; from an unlisted test host, a mount attempt is refused.
- **Protocol:** `cat /proc/fs/nfsd/versions` on the server shows `-3` when NFSv3 is disabled.
- **SMB:** the Phase 1 PowerShell report returns no rows; `Get-SmbServerConfiguration` shows SMBv1 disabled; a test account outside the share's group is denied.
- **Samba:** `testparm -s` shows the intended global settings; a guest connection attempt fails.
- **Network:** authorized internal and external scans find no unexpected listeners on 111, 2049 or 445.
- **Resilience:** restore a file from an immutable snapshot in a test.

## 8. Detection and monitoring

**Log sources:** Windows Security log with "Audit File Share" and "Audit Detailed File Share" enabled (5140 share accessed, 5145 detailed file share access check), file server or NAS audit logs, flow logs for 111/2049/445, EDR file activity, data security platform alerts.

**Key signals:**
- One account accessing an unusual number of distinct shares or files in a short window (share crawling).
- Access to shares from hosts or accounts that never used them; access from non-client subnets.
- Mass rename or write activity, or new file extensions appearing across a share.
- Connections to 2049 or 111 from unexpected sources.

```kql
SecurityEvent
| where EventID == 5140
| summarize Shares = dcount(ShareName), Servers = dcount(Computer), Events = count()
    by Account, IpAddress, bin(TimeGenerated, 30m)
| where Shares > 15 or Servers > 5
| order by Shares desc
```

**Expected false positives:** backup, indexing and antivirus service accounts, data migration jobs, vulnerability scanners. Exclude by named service account, not by host.

## 9. Incident response playbook

1. **Triage:** identify the share, the account or host involved, and whether access was read, write or encryption; determine the data classification.
2. **Contain:** remove the offending network access or export entry, disable the account, and for mass encryption disconnect the file server from client networks to stop further damage.
3. **Scope:** use share audit logs and file server logs to list files read or changed; check other shares for the same account and host.
4. **Eradicate:** fix the export options or ACLs, remove planted files, rotate any credentials found in exposed files.
5. **Recover:** restore modified or encrypted data from immutable snapshots or backups; verify integrity of shared scripts and software.
6. **Lessons learned:** assess notification obligations for exposed personal data; add the share to the access-review cycle and close the configuration gap that allowed it.

## 10. Implementation checklist

- [ ] Inventory of all exports and shares with named data owners
- [ ] No NFS, rpcbind or SMB reachable from the internet
- [ ] NFS exports restricted to named hosts with `root_squash`
- [ ] Sensitive NFS exports use `sec=krb5p`; NFSv3 disabled where possible
- [ ] No Everyone, Domain Users or guest write access on SMB shares
- [ ] SMBv1 disabled; encryption and ABE on sensitive shares
- [ ] Samba/NAS guest mapping disabled and hosts restricted
- [ ] Secrets removed from shares and rotated
- [ ] Immutable snapshots and offline backups tested
- [ ] File share auditing (5140/5145) forwarded to SIEM with alerts
- [ ] Quarterly share access review scheduled
- [ ] Incident playbook covers data exposure and mass encryption

## 11. References

- Linux `exports(5)` and `nfs.conf(5)` manual pages
- Red Hat and SUSE documentation: securing NFS and NFS with Kerberos
- Microsoft documentation: SMB security enhancements, access-based enumeration and SMB encryption
- Samba documentation: `smb.conf(5)` security parameters
- CIS Benchmarks for Linux distributions and Windows Server — file sharing sections
- CIS Controls v8 — Safeguard 3.3 Configure Data Access Control Lists
- MITRE ATT&CK T1135 Network Share Discovery, T1039 Data from Network Shared Drive, T1080 Taint Shared Content
