# ADR-0028: Target platform coverage: Linux sandbox and emulators first, Windows later

[← ADR index](README.md)

- **Status:** Accepted
- **Date:** 2026-12-11
- **Decider:** Project owner

## Context

Firecracker runs only Linux guests. Many plans need Windows, cloud, SaaS, hardware or radio targets. The owner decided to skip Windows for now and consider it later, because Windows guests need licenses.

## Decision

- **Order:** AI and LLM targets first (the MVP, [ADR-0044](0044-mvp-ai-security-testing.md)), then the other categories.
- **Now:** Linux guests, plus open-source **stand-ins** that run inside the sandbox: Samba AD (directory), Keycloak (identity provider), LocalStack (AWS APIs), Azurite (Azure storage), MinIO (S3), kind/k3s (Kubernetes), OpenPLC and Modbus simulators (OT), and a local chain such as Anvil (Web3).
- Targets that cannot be emulated (firmware, real cloud configuration, SaaS tenants, network devices) are checked in **live mode** with `read-only` scenarios only ([ADR-0004](0004-execution-modes.md)).
- Radio, wireless RF and physical security are **out of scope** for automated scenarios. Their plans stay checklists.
- **Windows is deferred.** It needs a QEMU/KVM sandbox type (Firecracker can't run Windows) and Windows licenses for guest images. To keep that path open, `ExecutionTargetPort` and the guest-agent protocol carry an `os_family` field, and the guest agent builds for Windows in CI from the start.
- The coverage of each category is tracked in [platform-coverage.md](../engineering/platform-coverage.md) and shown in the UI coverage stats.

## Alternatives considered

Windows now via QEMU (license cost and image management before the core works); live-only for everything (loses safe testing).

## Consequences

Some categories (AD on Windows, Windows EDR, Group Policy) can only be checked in live mode until Windows support lands. Emulators differ from the real products, so a scenario that passes on an emulator is labeled as such.

## History

- 2026-12-11: Set AI and LLM targets as the first platform (MVP).
- 2026-12-11: Created.
