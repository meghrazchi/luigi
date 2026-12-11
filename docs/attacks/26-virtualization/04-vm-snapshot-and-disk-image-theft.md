# VM snapshot and disk image theft

> **Category:** Virtualization & hypervisor · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Hypervisor management plane compromise (ESXi, vCenter)](../26-virtualization/02-hypervisor-management-plane-compromise-esxi-vcenter.md), [Public snapshots and machine images](../14-cloud-container/11-public-snapshots-and-machine-images.md), [Backup and data store exposure](../30-privacy-data/05-backup-and-data-store-exposure.md), [DCSync](../18-active-directory-identity/02-dcsync.md), [Cold boot attacks](../04-firmware-hardware/06-cold-boot-attacks.md)
> **Standards:** MITRE ATT&CK T1003.003 (OS Credential Dumping: NTDS) / T1005 (Data from Local System) / T1578.001 (Create Snapshot)

## 1. Summary

A virtual machine is just a set of files: virtual disks, configuration, and, for some snapshots and suspended VMs, a copy of RAM. Anyone who can read those files, through the hypervisor management plane, a datastore, a backup repository or a storage share, can mount the disk offline or analyze the memory image and extract everything inside, including domain controller credential databases, without ever logging into the guest. The most important control is encrypting high-value VMs at the hypervisor layer (vSphere VM Encryption with a key provider, Hyper-V shielded VMs, encrypted KVM images) combined with tightly restricted rights to snapshot, clone, export or browse datastores.

## 2. How the attack works

The attacker does not need code execution in the target VM. They need read access to its storage or the ability to make a copy.

In depth:
- **Clone, snapshot or export.** With vCenter or hypervisor rights, an attacker snapshots or clones a VM, or exports it as OVF/OVA, then attaches the copied disk to a VM they control or downloads it. Guest-level controls and EDR never see this.
- **Domain controller targeting.** The highest-value target is a virtual domain controller: an offline copy of its disk contains `NTDS.dit` and the `SYSTEM` hive, giving every domain password hash, equivalent in impact to [DCSync](../18-active-directory-identity/02-dcsync.md). Recent intrusions (for example 2025 reporting on Scattered Spider) powered off or detached a DC's disk via vCenter for this purpose.
- **Memory artifacts.** Snapshots taken with memory, suspended VMs and swap files (`.vmsn`, `.vmem`, `.vswp`, Hyper-V `.vmrs`/`.bin`) contain RAM, which can hold cleartext credentials, Kerberos tickets and encryption keys, similar in effect to a [cold boot attack](../04-firmware-hardware/06-cold-boot-attacks.md).
- **Datastore and backup access.** NFS/iSCSI/SMB datastores reachable from non-management networks, storage array admin consoles, and backup repositories (which hold full disk images) offer the same data without touching the hypervisor. See [Backup and data store exposure](../30-privacy-data/05-backup-and-data-store-exposure.md).
- **Cloud equivalent.** In public cloud the same pattern is sharing or copying snapshots and machine images across accounts; see [Public snapshots and machine images](../14-cloud-container/11-public-snapshots-and-machine-images.md).

Why it matters: this is quiet, fast and bypasses all guest controls. Many organizations grant snapshot and clone rights broadly to backup and operations accounts.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Access to vCenter, datastore or backup repository"] --> B["Snapshot, clone or export target VM"]
    B --> C["Copy disk or memory file to attacker-controlled location"]
    C --> D["Mount disk offline or parse memory image"]
    D --> E["Extract NTDS.dit, secrets, data"]
    P1["Least-privilege roles without snapshot, clone, export, datastore browse"] -.blocks.-> B
    P2["Isolated storage and backup networks"] -.blocks.-> A
    P3["VM encryption with key provider, vTPM, shielded VMs"] -.blocks.-> D
    P4["Tier-0 VMs on dedicated restricted cluster"] -.blocks.-> B
    P5["Encrypted backups with separate keys"] -.blocks.-> C
    B --> D1["Snapshot or clone of Tier-0 VM alert"]
    C --> D2["Datastore file download or OVF export alert"]
```

## 4. Threat model

- **Preconditions:** attacker holds vCenter/Hyper-V/KVM privileges that include snapshot, clone, export, disk attach or datastore browse; or network access to datastores or backup repositories; VM files are not encrypted at the hypervisor layer.
- **Assets at risk / impact:** domain credential databases (full AD compromise), application secrets and private keys, databases and file contents, memory-resident secrets; also regulatory exposure for personal data.
- **Affected environments:** VMware vSphere, Hyper-V (including clustered shared volumes), KVM/libvirt and Proxmox (qcow2/raw images), Nutanix, VDI golden images, backup appliances, and cloud IaaS snapshots.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Encryption | vSphere VM Encryption (standard KMS or native key provider) for Tier-0 and sensitive VMs | Prevent | P1 |
| Encryption | vTPM plus guest BitLocker/LUKS as a second layer | Prevent | P2 |
| Encryption | Hyper-V shielded VMs with Host Guardian Service; KVM LUKS-encrypted qcow2 | Prevent | P1 |
| Access | Custom roles without snapshot, clone, export, datastore browse or low-level file operations | Prevent | P1 |
| Access | Restrict "Cryptographic operations" privileges to a small key-admin group | Prevent | P1 |
| Architecture | Tier-0 VMs on a dedicated cluster and datastores with Tier-0-only admins | Prevent | P1 |
| Network | Storage (NFS/iSCSI) and backup networks isolated from user and server VLANs | Prevent | P1 |
| Hygiene | No memory snapshots of DCs; snapshot age limits | Prevent | P2 |
| Backup | Backup encryption with keys outside the backup admin's reach | Prevent | P2 |
| Hardware | Confidential VMs (AMD SEV-SNP, Intel TDX) for memory protection | Prevent | P3 |
| Monitoring | Alerts on snapshot, clone, export, disk attach and datastore downloads for Tier-0 VMs | Detect | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- List all roles and principals holding Virtual machine > Snapshot management, Virtual machine > Provisioning (clone, allow disk access, allow virtual machine download), Datastore > Browse datastore and Datastore > Low level file operations.
- Identify Tier-0 VMs (domain controllers, PKI, identity providers, PAM vaults, backup servers) and their cluster, datastore and backup location.
- Report which VMs are encrypted and which have stale or memory-inclusive snapshots.
- Map network reachability of NFS/iSCSI/SMB datastores and backup repositories.

```powershell
# Encryption status and snapshots for Tier-0 folder
Get-Folder 'Tier0' | Get-VM | ForEach-Object {
  [pscustomobject]@{
    VM        = $_.Name
    Encrypted = [bool]$_.ExtensionData.Config.KeyId
    vTPM      = [bool]($_.ExtensionData.Config.Hardware.Device |
                  Where-Object { $_ -is [VMware.Vim.VirtualTPM] })
    Snapshots = (Get-Snapshot -VM $_ | Measure-Object).Count
    MemSnaps  = (Get-Snapshot -VM $_ | Where-Object PowerState -eq 'PoweredOn').Count
  }
}
```

### Phase 2 — Implement

1. **Set up a key provider.** In vSphere configure a standard key provider (external KMIP KMS) or the vSphere Native Key Provider (7.0 U2+); back up the native key provider and store it offline.
2. **Encrypt sensitive VMs.** Apply the VM Encryption storage policy to Tier-0 and sensitive VMs (and their disks); add a vTPM so guests can use BitLocker/LUKS with measured boot. Enable encrypted vMotion as "Required" for those VMs.

```powershell
$policy = Get-SpbmStoragePolicy -Name 'VM Encryption Policy'
foreach ($vm in Get-Folder 'Tier0' | Get-VM) {
  @($vm) + @(Get-HardDisk -VM $vm) | Set-SpbmEntityConfiguration -StoragePolicy $policy
}
```

3. **Hyper-V.** Deploy a Host Guardian Service and run DCs and other Tier-0 VMs as shielded VMs (encrypted disks and state, no console or PowerShell Direct access from fabric admins).
4. **KVM/libvirt.** Use LUKS-encrypted qcow2 images with secrets held by libvirt, and restrict access to image directories.

```bash
# Create a LUKS-encrypted qcow2 image; key supplied via a libvirt/QEMU secret object
qemu-img create -f qcow2 \
  --object secret,id=sec0,file=/etc/libvirt/secrets/vm01.key \
  -o encrypt.format=luks,encrypt.key-secret=sec0 \
  /var/lib/libvirt/images/vm01.qcow2 80G
chmod 600 /etc/libvirt/secrets/vm01.key
```

5. **Least-privilege roles.** Create operator and backup roles that exclude disk download, clone and datastore browse; grant backup accounts snapshot rights only on the VMs they protect; deny all non-Tier-0 principals on the Tier-0 folder, cluster and datastores. Restrict Cryptographic operations privileges (for example decrypt, clone encrypted VMs) to key administrators.
6. **Dedicated Tier-0 cluster and datastores.** Place DCs and other Tier-0 VMs on hosts and datastores administered only by Tier-0 admins; backup them with a Tier-0 backup chain.
7. **Snapshot hygiene.** Do not take memory snapshots of DCs; enforce a maximum snapshot age (for example 72 hours) via a scheduled report; set the VMware advanced setting for encrypted swap/core dumps as appropriate for your version.
8. **Isolate storage and backup networks**, and encrypt backup repositories with keys held outside the backup administrator's control.
9. **Confidential computing.** Where available, run the most sensitive workloads as AMD SEV-SNP or Intel TDX guests so host-side memory capture yields ciphertext.

### Phase 3 — Roll out

- **Pilot:** encrypt a few non-critical VMs; validate backup (most backup tools need specific privileges to back up encrypted VMs), replication, vMotion and restore.
- **Broad:** encrypt Tier-0 VMs, then sensitive application VMs; roll out new roles and remove broad Administrator assignments.
- **Enforce:** storage policy compliance reports; alerting on unencrypted VMs in Tier-0 folders.
- **Compatibility risks:** loss of key provider means loss of VMs (back up keys; KMS high availability); some backup/replication products need updates for encrypted VMs; shielded VMs limit console troubleshooting. **Rollback:** VMs can be decrypted by key admins; keep a documented, approved decryption procedure.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Key provider and KMS operations | Virtualization team / crypto key custodians | M |
| VM encryption and vTPM rollout | Virtualization team | M |
| Role redesign and Tier-0 scoping | Virtualization team / IAM | M |
| Hyper-V HGS and shielded VMs | Windows infrastructure | L |
| Storage and backup network isolation | Network / storage team | M |
| Detections | SOC / detection engineering | S |

## 7. Verification and testing

- Rerun the Phase 1 report: all Tier-0 VMs show `Encrypted = True`, vTPM present, no memory snapshots, and no snapshots older than the limit.
- Log in with an operator and a backup account and confirm they cannot clone, export, download disks or browse Tier-0 datastores (expect permission errors).
- Authorized, in-scope test: copy an encrypted VM's disk file from the datastore in a lab and confirm it cannot be mounted without the key.
- Confirm shielded VM status with `Get-VM | Get-VMSecurity` (Shielded and TpmEnabled true) on Hyper-V.
- Check that storage and backup ports are unreachable from user VLANs.

## 8. Detection and monitoring

**Log sources:** vCenter events and tasks, ESXi `hostd.log` (file transfers and NFC sessions), Hyper-V VMMS and Hyper-V-Worker logs, backup console audit logs, storage array audit logs, KMS audit logs.

**Key signals:**
- Snapshot creation, clone, OVF export or reconfiguration attaching a disk from another VM, where the target is a Tier-0 VM and the actor is not the backup service account.
- Datastore browser downloads of `.vmdk`, `.vmem` or `.vmsn` files.
- Tier-0 VM powered off unexpectedly or a disk detached.
- Key provider operations: decrypt, key export, new KMS trust.

```kql
// Placeholder table: vCenter events forwarded to Sentinel as VCenterEvents_CL
VCenterEvents_CL
| where VmName_s in~ ("dc01", "dc02", "pki01")   // Tier-0 watchlist
| where TaskName_s in ("CreateSnapshot_Task", "CloneVM_Task",
                       "ExportVm", "ReconfigVM_Task", "PowerOffVM_Task")
| where UserName_s !in~ ("VSPHERE.LOCAL\\svc-backup-t0")
| project TimeGenerated, UserName_s, VmName_s, TaskName_s, SourceIp_s
```

**Expected false positives:** scheduled backup snapshots (excluded by account), approved maintenance clones, and patching that powers off VMs. Use a watchlist and change ticket correlation.

## 9. Incident response playbook

1. **Triage:** identify the VM copied, the method (snapshot, clone, export, datastore download), the account and the destination; check whether the VM was encrypted.
2. **Contain:** disable the account, revoke sessions, delete attacker-created clones and snapshots after capturing evidence, and block the destination host or share.
3. **Scope:** if a DC disk or memory was exposed, assume all domain hashes are compromised; check for other copies in backups or datastores.
4. **Eradicate:** for AD exposure, reset `krbtgt` twice (with replication between resets), reset privileged and service account passwords, and rotate secrets and certificates from other exposed VMs.
5. **Recover:** encrypt the affected VMs, tighten roles, and verify no unauthorized VMs or disks remain (see [Rogue and unmanaged VMs](../26-virtualization/06-rogue-and-unmanaged-vms.md)).
6. **Lessons learned:** remove the privilege path used, add the VM to the Tier-0 watchlist, and extend encryption coverage.

## 10. Implementation checklist

- [ ] Key provider configured, backed up and highly available
- [ ] Tier-0 and sensitive VMs encrypted with vTPM where supported
- [ ] Encrypted vMotion required for encrypted VMs
- [ ] Hyper-V Tier-0 VMs shielded via HGS; KVM images LUKS-encrypted
- [ ] Roles exclude clone, export, disk download and datastore browse for non-Tier-0 principals
- [ ] Cryptographic operations privileges limited to key admins
- [ ] Tier-0 VMs on a dedicated cluster and datastores
- [ ] No memory snapshots of DCs; snapshot age limit enforced
- [ ] Storage and backup networks isolated; backups encrypted
- [ ] Alerts on snapshot, clone, export and disk attach for Tier-0 VMs
- [ ] AD compromise playbook (krbtgt reset) ready for DC disk exposure

## 11. References

- VMware vSphere Security documentation — Virtual Machine Encryption, vSphere Native Key Provider, vTPM
- VMware vSphere Security Configuration Guide (Broadcom)
- Microsoft — Guarded fabric and shielded VMs overview (Host Guardian Service)
- Microsoft — Securing Domain Controllers and virtualized DC guidance (Active Directory security best practices)
- QEMU documentation — Disk image encryption (LUKS) and secret objects
- AMD SEV-SNP and Intel TDX technical documentation
- NIST SP 800-125 — Guide to Security for Full Virtualization Technologies
- MITRE ATT&CK T1003.003, T1005, T1578.001
