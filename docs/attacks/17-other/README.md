# Other common

[← All categories](../README.md) · Part II — Common attacks · 11 attacks

A grab-bag of high-frequency issues that cut across categories.

## Attacks in this category

| Attack | Severity | Summary |
| --- | --- | --- |
| [Local privilege escalation](01-local-privilege-escalation.md) | High | Local privilege escalation is how a low-privilege foothold becomes admin or root: the attacker abuses a kernel bug, a misconfiguration, or a weak permission on something that runs with higher privilege. |
| [Malicious package / typosquatting](02-malicious-package-typosquatting.md) | High | Attackers publish packages to public registries (npm, PyPI and others) with names close to popular ones, or hijack legitimate packages, so that developers or CI install them. |
| [Insider threat](03-insider-threat.md) | High | An insider threat is a trusted user — employee, contractor or partner — who misuses legitimate access to steal, sabotage or leak, whether maliciously or through negligence. |
| [API key / token abuse](04-api-key-token-abuse.md) | High | API keys and tokens that leak through client code, repositories, logs or CI output are harvested and used directly against APIs to read data or run up cost. |
| [Application race condition (TOCTOU)](05-application-race-condition-toctou.md) | High | Application race conditions exploit the gap between checking a condition and acting on it. |
| [Email spoofing](06-email-spoofing.md) | High | SMTP lets any sender claim any "From" address, so without enforced sender authentication anyone can send mail that appears to come from your domain. |
| [Security logging and monitoring failures](07-security-logging-and-monitoring-failures.md) | High | Security logging and monitoring failures are gaps that let an intrusion proceed unseen: security-relevant events are never recorded, logs are kept locally where an attacker can erase them, nobody reviews alerts, or retention is too short to reconstruct what happened. |
| [Security misconfiguration](08-security-misconfiguration.md) | High | Security misconfiguration is any insecure setting in an application, framework, server, cloud service or device: defaults left in place, debug features enabled in production, unnecessary services exposed, overly permissive access, or missing hardening. |
| [Use of components with known vulnerabilities](09-use-of-components-with-known-vulnerabilities.md) | High | Modern applications are mostly third-party code: open-source libraries, frameworks, runtimes, base container images and embedded products. |
| [Unsafe software update and patching gaps](10-unsafe-software-update-and-patching-gaps.md) | High | This weakness has two halves: patching gaps, where systems run with security fixes that were available but not applied (or are end-of-life and receive none), and unsafe update mechanisms, where software fetches and installs updates without verifying their authenticity. |
| [Shadow admin and orphaned accounts](11-shadow-admin-and-orphaned-accounts.md) | High | Shadow admins are identities that hold administrative power without being in the obvious admin groups — through delegated permissions, ACLs, nested groups or cloud policies that allow them to grant themselves more rights. |

## How to use these plans

Each plan follows the same structure: summary, how the attack works, an attack-and-defense diagram, threat model, defensive controls, a phased implementation plan (assess → implement → roll out), verification, detection, an incident-response playbook, and a checklist. Start with the P1 controls of the Critical and High items.
