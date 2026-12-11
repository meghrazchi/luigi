# <Attack title>

> **Category:** <Category name> · **Part:** <Part I — Low-level | Part II — Common | Part III — Specialized domains> · **Severity:** <Critical|High|Medium|Low> · **Related:** [<Other attack>](../<NN-category>/<NN-file>.md), ...
> **Standards:** CWE-xxx / MITRE ATT&CK Txxxx / CAPEC-xxx / OWASP item — only IDs you are sure of; omit a family rather than guess

<!--
Template for a new attack plan. Copy this file to docs/attacks/<NN-category>/<NN>-<slug>.md,
using the next free number in that folder, then fill in every section. Keep the 11 numbered
headings exactly as written: the indexes and checks rely on them.

Rules:
- Defensive only. Describe attack mechanics conceptually; no payloads, PoC code or attack-tool steps.
- Use real flag names, event IDs and config keys. If unsure, describe instead of inventing. Mark placeholder table names.
- Mermaid: quote every node label in double quotes, no ";" inside labels, one statement per line.
- Code blocks: language tag, 25 lines or fewer.
- Related links: relative paths to files that exist.
Delete this comment when done.
-->

## 1. Summary

2–4 sentences: what it is, why it matters, the one control that matters most.

## 2. How the attack works

Conceptual mechanism, variants, why it works, and real-world context.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker step 1"] --> B["Attacker step 2"]
    B --> C["Impact"]
    P["Preventive control"] -.blocks.-> B
    D["Detection point"] -.detects.-> C
```

## 4. Threat model

- **Preconditions:** what must be true for the attack to work.
- **Assets at risk / impact:**
- **Affected environments:**

## 5. Defensive controls

| Layer | Control | Type | Priority |
| --- | --- | --- | --- |
| <layer> | <control> | Prevent / Detect / Respond | P1 / P2 / P3 |

## 6. Implementation plan

### Phase 1 — Assess

How to find exposure: inventory, config audit, what to look for.

### Phase 2 — Implement

1. Step-by-step changes with exact settings, flags, code, policy or CLI.

### Phase 3 — Roll out

Pilot → broad → enforce; compatibility risks and rollback.

### Owners and effort

| Task | Owner role | Effort (S/M/L) |
| --- | --- | --- |
| <task> | <role> | <S/M/L> |

## 7. Verification and testing

How to prove each control works: config checks, commands, CI tests, authorized scans.

## 8. Detection and monitoring

Log sources, one concrete detection example (Sigma, KQL, SPL, auditd, Falco…), key signals and expected false positives.

## 9. Incident response playbook

1. **Triage:**
2. **Contain:**
3. **Eradicate:**
4. **Recover:**
5. **Lessons learned:**

## 10. Implementation checklist

- [ ] <concrete item>

## 11. References

Official docs and standards by name (OWASP cheat sheet, CIS Benchmark section, vendor hardening guide, NIST SP number).
