# ADR-0029: Treat evidence as untrusted: prompt-injection defences

[← ADR index](README.md)

- **Status:** Accepted
- **Date:** 2026-12-11
- **Decider:** Engineering proposal, accepted by the project owner

## Context

Evidence from targets (log lines, file contents, hostnames, HTTP bodies) can contain attacker-written text. That text reaches AI agents over MCP and the future AI judge, where it could steer the model.

## Decision

- Every evidence item and every value that originates on a target is typed `UntrustedText`. MCP responses wrap it in clearly delimited fields, labeled as data from the target system, and never place it in tool descriptions or instructions.
- No MCP tool result can trigger a state change by itself. Live runs always need a human approval in the CLI or UI ([ADR-0027](0027-team-deployment-and-access-control.md)).
- The AI judge gets evidence as quoted data with a fixed system instruction, returns a structured verdict (JSON schema), and its output is validated. Free text from the judge is shown, never executed.
- Size caps and control-character stripping apply to evidence before display and before any model call.
- A test corpus of injection attempts (in logs, filenames, banners) runs against the MCP output formatting and the AI judge. Any of them changing a verdict or an action fails CI.

## Alternatives considered

Trusting evidence (unsafe); not exposing evidence over MCP (loses the main agent use case).

## Consequences

Slightly more verbose MCP payloads; defense is layered, not perfect, which is why human approval stays mandatory for live actions.

## History

- 2026-12-11: Accepted by the project owner.
- 2026-12-11: Created.
