# ADR-0032: Reports, framework mapping and risk scoring

[← ADR index](README.md)

- **Status:** Accepted
- **Date:** 2026-12-11
- **Decider:** Engineering proposal, accepted by the project owner

## Context

Managers and auditors need results in terms they already use. The plans already map to CWE, MITRE ATT&CK, CAPEC and OWASP.

## Decision

- **Views:** for v1.0, a MITRE ATT&CK coverage heatmap (technique → verified / failed / not covered), plus the OWASP LLM Top 10 and ATLAS views from the MVP. CIS Controls and NIST CSF 2.0 views come after v1.0.
- **Risk score:** each open finding contributes plan severity weight (Critical 10, High 5, Medium 2, Low 1) × the asset criticality from the scope file × an exposure factor (live 1.0, sandbox 0.5). These weights are a starting point, to be tuned with the team. The formula is versioned and shown in the UI. A raw pass rate is never the headline number.
- **Exports:** JSON and CSV (all stats) and SARIF (findings, for code-scanning tools) in v1.0; a PDF executive summary after v1.0. They are generated server-side from the same queries as the UI.

## Alternatives considered

Pass rate only (misleading); custom framework per team (no comparability).

## Consequences

Mapping tables need maintenance when frameworks change.

## History

- 2026-12-11: Accepted by the project owner.
- 2026-12-11: Trimmed v1.0 to ATT&CK, OWASP LLM and ATLAS views and JSON/CSV/SARIF exports; risk weights marked for team tuning.
- 2026-12-11: Created.
