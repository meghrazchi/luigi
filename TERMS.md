# Terms of use

> **Version:** 1.0 · **Effective:** 2026-12-11
>
> **Draft.** Have a qualified lawyer review these terms before the first public release ([ADR-0038](docs/adr/0038-license-and-terms.md)).

These terms apply to the use of Luigi, which includes the defensive knowledge base, the Luigi engine, its CLI, MCP server,
web UI and official builds. Luigi's source code is licensed under the [MIT License](LICENSE). These terms do not restrict
or change that license. They are the acceptable-use policy and disclaimer that apply when you use Luigi, and an
administrator accepts them for each team deployment during setup.

## 1. Purpose

Luigi helps defenders check that their security controls work. It is meant for defensive testing of systems you own, or
are explicitly authorized to test.

## 2. Authorized use only

You may run Luigi in **live mode** only against systems for which you hold **written authorization** from the system
owner, within the scope and time window of that authorization. You are solely responsible for:

- obtaining and keeping that authorization, and recording it accurately in the scope file;
- making sure every target in the scope file is correct and belongs to the authorized scope;
- following the rules of every cloud or SaaS provider involved. See the [cloud provider testing rules](docs/engineering/cloud-provider-testing-rules.md). Those rules apply even to resources in your own account;
- following all laws and regulations that apply to you, including computer-misuse, data-protection and export-control laws.

Luigi records the authorization reference you provide. It cannot verify that the authorization is genuine.

## 3. Prohibited uses

You must not use Luigi, or any modified version of it presented as Luigi, to:

- access, test or affect any system without authorization;
- disrupt availability (denial of service, flooding, resource exhaustion) of any system that isn't a disposable sandbox;
- break any provider's acceptable-use policy or penetration-testing rules;
- collect or process personal data beyond what the test strictly needs, or without a lawful basis;
- disable or bypass Luigi's safety controls (sandbox default, scope checks, approvals, rollback) in a deployment that others rely on.

## 4. Live mode

Live mode acts on real systems. Even read-only and reversible scenarios can have side effects: alerts, account lockouts,
log volume, or the load of rate-limited APIs. Before you run Luigi in live mode:

- tell the system owners and the security operations team;
- schedule live runs in agreed maintenance windows where possible;
- make sure you can reach someone who can stop the test.

## 5. Data

A team deployment stores run results and evidence in your own database and storage. The project does not collect
telemetry. If you enable the AI judge or other external integrations, redacted evidence is sent to the providers you
configure. Their terms then apply, and you are responsible for that transfer.

## 6. Knowledge base accuracy

The defensive plans are general guidance written from domain knowledge. Identifiers such as event IDs, configuration
keys and standard IDs may be wrong or out of date. Check them against current vendor documentation before relying on
them, and test every change in a non-production environment first.

## 7. No warranty and limitation of liability

Luigi is provided "as is", without warranty of any kind, as stated in the [MIT License](LICENSE). To the maximum extent
permitted by law, the authors and contributors are not liable for any damage, data loss, outage, legal claim or other
loss arising from the use or misuse of Luigi, including use in live mode.

## 8. Changes to these terms

These terms may be updated. The version and effective date at the top change with each update. Team deployments ask an
administrator to accept the new version after an upgrade.
