# ADR-0009: MCP server: official Rust SDK (rmcp), stdio + streamable HTTP

[← ADR index](README.md)

- **Status:** Accepted
- **Date:** 2026-12-11
- **Decider:** Engineering proposal, accepted by the project owner

## Context

MCP tools must be typed, discoverable and safe for AI agents to call.

## Decision

- Use the official Rust MCP SDK (`rmcp`). Tool input schemas come from Rust types with `schemars`.
- Transports: stdio (`luigi mcp`) and streamable HTTP (`luigi serve --mcp-http`), bound to `127.0.0.1` with a bearer token.
- State-changing tools are annotated non-read-only; `run_scenarios` defaults to `dry_run = true`; long runs report progress notifications and honor cancellation.

- **Team mode:** MCP over HTTP is served by the team server, and authorization follows the MCP specification's OAuth 2.1 model. Every client acts as a signed-in user, with that user's role ([ADR-0027](0027-team-deployment-and-access-control.md)). The stdio transport is for local mode only.
- Target-originated content in tool results is wrapped as untrusted data ([ADR-0029](0029-untrusted-content-and-prompt-injection.md)). MCP can never start a live run without a human approval.

## Alternatives considered

Hand-written JSON-RPC (maintenance); a TypeScript MCP sidecar (second runtime).

## Consequences

Tied to the SDK's release pace; schemas never drift from code.

## History

- 2026-12-11: Accepted by the project owner.
- 2026-12-11: Added per-user OAuth for team deployments and untrusted-content handling.
- 2026-12-11: Created.
