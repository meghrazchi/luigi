---
name: add-interface-feature
description: Expose a Luigi use case consistently on the CLI (clap), MCP server (rmcp tools) and web UI/HTTP API with identical vocabulary and generated references. Use when adding or changing any user-facing capability, command, MCP tool, API endpoint or UI screen.
---

# Add a feature across CLI, MCP and UI

All interfaces call the same application service in `luigi-core` (ADR-0007). Interface code only translates.

1. **Application service:** add the use case as a method on the application service with typed request and response structs (`serde` + `schemars`, `deny_unknown_fields`). Test it at 100% with fakes.
2. **CLI (`luigi-cli`):**
   - Add a subcommand with clap derive. Doc comments become `--help`, so write them for a first-time user.
   - Support `--format table|json|csv` for reads. Use the documented exit codes. Respect `NO_COLOR` and non-TTY.
   - Errors print what happened, why and what to do next.
   - Add insta snapshot tests for the human and JSON output.
3. **MCP (`luigi-mcp`):**
   - Add a tool with a verb_noun name (`get_stats`). Generate the input schema from the request type. Write a one-sentence description that says when to use it.
   - Mark tools that change state as non-read-only. Default anything that executes to `dry_run = true`.
   - For long operations, send progress notifications and support cancellation.
   - Add a contract test with the rmcp client.
4. **HTTP API + UI** (when it makes sense to the user):
   - Add an axum handler with a `utoipa` annotation, then regenerate the TypeScript client.
   - Follow the `ui-ux-review` skill for the screen. Add Vitest tests (100%) and a Playwright journey with axe.
5. **Parity check:** the same names, IDs and outcome values appear on all interfaces. If an interface intentionally lacks the feature, write the reason in the PR.
6. **Regenerate references:** `docs/reference/cli.md`, `docs/reference/mcp-tools.md` and the OpenAPI spec. CI checks they are current.
