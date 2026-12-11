# Operating system / kernel

[← All categories](../README.md) · Part I — Low-level attacks · 14 attacks

The kernel runs with the highest software privilege, so a bug there is especially valuable:
it typically turns a limited foothold into full control of the machine. Much kernel attack
surface is reached through system calls, device drivers, and IOCTLs.

## Attacks in this category

| Attack | Severity | Summary |
| --- | --- | --- |
| [Kernel buffer overflows and use-after-free](01-kernel-buffer-overflows-and-use-after-free.md) | Critical | Kernel buffer overflows and use-after-free bugs are the same memory-corruption classes found in user space, but they occur inside the component that enforces every security boundary on the host. |
| [Race conditions / TOCTOU](02-race-conditions-toctou.md) | High | A time-of-check to time-of-use (TOCTOU) flaw lets an attacker change a resource between the moment a privileged program validates it and the moment it acts on it — classically swapping a checked file for a symlink before a privileged write. |
| [Syscall / IOCTL fuzzing and abuse](03-syscall-ioctl-fuzzing-and-abuse.md) | High | System calls and driver IOCTLs are where untrusted user-space data crosses into the kernel. |
| [Driver vulnerabilities](04-driver-vulnerabilities.md) | High | Device drivers run in the kernel yet are written by many vendors and reviewed far less than core kernel code. |
| [eBPF abuse](05-ebpf-abuse.md) | High | eBPF lets user space load small programs that run inside the kernel for networking, observability and security, with a verifier that must prove each program safe. |
| [SUID / sudo privilege-escalation misconfiguration](06-suid-sudo-privilege-escalation-misconfiguration.md) | High | A setuid binary runs with its owner's privileges (usually root), and sudo grants users the right to run commands as root. |
| [Container escape](07-container-escape.md) | Critical | Containers share the host kernel and rely on namespaces, cgroups, capabilities and LSM profiles for isolation. |
| [DLL search-order hijacking and side-loading](08-dll-search-order-hijacking-and-side-loading.md) | High | DLL search-order hijacking and DLL side-loading abuse the way Windows locates libraries: when a program loads a DLL by name rather than by full path, a malicious DLL placed earlier in the search order, or next to a legitimate signed executable, is loaded and runs inside that trusted process. |
| [PATH and LD_PRELOAD hijacking](09-path-and-ld-preload-hijacking.md) | High | PATH hijacking and dynamic-linker hijacking (`LD_PRELOAD`, `/etc/ld.so.preload`, `LD_LIBRARY_PATH`, and macOS `DYLD_INSERT_LIBRARIES`) abuse how Unix-like systems find programs and shared libraries. |
| [Token impersonation (Potato-class)](10-token-impersonation-potato-class.md) | High | Token impersonation of the "Potato" class lets a process that holds a Windows impersonation privilege coerce a privileged service (often SYSTEM) into authenticating back to a local listener, then capture and impersonate that service's access token. |
| [UAC bypass](11-uac-bypass.md) | Medium | A UAC bypass lets an attacker running as a member of the local Administrators group silently elevate from the default medium-integrity token to a high-integrity (full administrator) token without the consent prompt the user would normally see. |
| [Scheduled task and cron abuse](12-scheduled-task-and-cron-abuse.md) | High | Scheduled task and cron abuse covers two related problems: an attacker creating a new scheduled job to persist or run code as a privileged account, and an attacker tampering with the target of an existing privileged job (a writable script, a writable binary, or a writable directory on the job's path) so that the scheduler runs attacker code at elevated privilege. |
| [Linux capabilities misconfiguration](13-linux-capabilities-misconfiguration.md) | High | Linux capabilities split the historically all-or-nothing root privilege into distinct units (for example `CAP_NET_BIND_SERVICE`, `CAP_SYS_ADMIN`, `CAP_DAC_OVERRIDE`). |
| [Writable service binaries and unquoted service paths](14-writable-service-binaries-and-unquoted-service-paths.md) | High | Services on Windows run under privileged accounts (often SYSTEM) and start automatically. |

## How to use these plans

Each plan follows the same structure: summary, how the attack works, an attack-and-defense diagram, threat model, defensive controls, a phased implementation plan (assess → implement → roll out), verification, detection, an incident-response playbook, and a checklist. Start with the P1 controls of the Critical and High items.
