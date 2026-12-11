# Software supply chain & CI/CD

[← All categories](../README.md) · Part III — Specialized domains · 10 attacks

Software supply chain and CI/CD attacks compromise what an organization builds, ships or installs instead of attacking the finished system head-on: the dependencies it pulls, the pipelines and build hosts that turn source into artifacts, the keys that sign those artifacts, the channels that deliver updates, and the trusted vendors and tools with standing access. They matter because one poisoned component or pipeline is distributed with full trust to every downstream user, so a single compromise can reach thousands of organizations at once, as SolarWinds, Codecov, 3CX and xz-utils showed. The common root cause is implicit trust in inputs and intermediaries: packages, images, extensions, runners, signing keys and providers are trusted by name or reputation rather than by verified identity, pinned version, provenance and least privilege.

```mermaid
flowchart TD
    ROOT["Software supply chain and CI/CD"]
    ROOT --> DEP["Third-party inputs"]
    ROOT --> PIPE["Pipelines and build systems"]
    ROOT --> TRUST["Signing and distribution"]
    ROOT --> PROV["Trusted providers and tools"]
    DEP --> D1["Dependency confusion"]
    DEP --> D2["Repository and package takeover - repojacking"]
    DEP --> D3["Container image and registry poisoning"]
    PIPE --> P1["Poisoned pipeline execution"]
    PIPE --> P2["CI/CD secret theft"]
    PIPE --> P3["Compromised build system or artifact tampering"]
    TRUST --> T1["Code signing key compromise"]
    TRUST --> T2["Compromised software update mechanism"]
    PROV --> V1["Malicious IDE extensions and plugins"]
    PROV --> V2["Managed service provider MSP compromise"]
```

## Attacks in this category

| Attack | Severity | Summary |
| --- | --- | --- |
| [Dependency confusion](01-dependency-confusion.md) | High | Dependency confusion (also called namespace confusion or substitution) happens when a package manager that can see both a private and a public registry resolves an internal package name to an attacker-published public package, usually because the public copy has a higher version number. |
| [Poisoned pipeline execution](02-poisoned-pipeline-execution.md) | Critical | Poisoned pipeline execution (PPE) is when someone who can change code in a repository, but should not control the build, gets their own commands run by the CI/CD system with the pipeline's privileges. |
| [CI/CD secret theft](03-ci-cd-secret-theft.md) | Critical | CI/CD secret theft is the extraction of credentials that pipelines hold at run time: cloud keys, registry and package publish tokens, signing access, deploy keys and the CI platform's own job tokens. |
| [Code signing key compromise](04-code-signing-key-compromise.md) | Critical | A code signing key compromise happens when an attacker obtains, or gains the ability to use, the private key an organization uses to sign software, drivers, containers, packages or firmware. |
| [Compromised software update mechanism](05-compromised-software-update-mechanism.md) | Critical | A compromised software update mechanism is when an attacker takes control of a vendor's trusted update channel (update servers, CDN origins, update metadata, or the keys that sign it) and uses it to push malicious code to every installed client at once. |
| [Malicious IDE extensions and plugins](06-malicious-ide-extensions-and-plugins.md) | High | IDE extensions and plugins (VS Code and its forks, JetBrains IDEs, Eclipse, Visual Studio) run with the full privileges of the developer who installs them, on the machine that holds source code, cloud credentials, SSH keys and package-publishing tokens. |
| [Container image and registry poisoning](07-container-image-and-registry-poisoning.md) | High | Container image poisoning is getting a workload to run an image the organization did not intend: a lookalike public image, a mutable tag silently repointed to new content, or a malicious image pushed into the organization's own registry. |
| [Repository and package takeover (repojacking)](08-repository-and-package-takeover-repojacking.md) | High | Repository and package takeover is when an attacker gains control of a name that other software already trusts: a GitHub `owner/repo` path left behind after a rename, an abandoned package, or a maintainer account recovered through an expired email domain or phished credentials. |
| [Compromised build system or artifact tampering](09-compromised-build-system-or-artifact-tampering.md) | Critical | A build system compromise lets an attacker change what is compiled or packaged without touching the reviewed source, so the shipped artifact differs from the code everyone audited, and it is often signed by the vendor's legitimate key. |
| [Managed service provider (MSP) compromise](10-managed-service-provider-msp-compromise.md) | Critical | Managed service providers (MSPs and MSSPs) hold standing administrative access to many customers at once, usually through remote monitoring and management (RMM) tools, remote access software and delegated cloud admin rights. |

## How to use these plans

Each plan follows the same structure: summary, how the attack works, an attack-and-defense diagram, threat model, defensive controls, a phased implementation plan (assess → implement → roll out), verification, detection, an incident-response playbook, and a checklist. Start with the P1 controls of the Critical and High items.
