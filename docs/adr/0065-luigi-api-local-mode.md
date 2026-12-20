# ADR-0065: The local HTTP API (`luigi-api`) and `luigi serve`

[← ADR index](README.md)

- **Status:** Accepted
- **Date:** 2026-12-16
- **Decider:** Project owner

## Context

Phase 6 of the [roadmap](../engineering/roadmap.md) starts with "`luigi-api` (axum, OpenAPI, SSE) and generated
TypeScript client; local single-user mode for the MVP". The web UI ([ADR-0014](0014-web-ui-stack.md),
[ADR-0015](0015-ux-principles.md)) reads everything through this API. Earlier decisions fix the parts around it:
[ADR-0060](0060-phase-5-mcp-server.md) put every use case in `luigi-app` so each interface calls the same code,
[ADR-0027](0027-team-deployment-and-access-control.md) gives each action a role and requires four-eyes approval for live
runs, [ADR-0004](0004-execution-modes.md) keeps live mode opt-in with its guardrails,
[ADR-0029](0029-untrusted-content-and-prompt-injection.md) marks target text as untrusted, and
[ADR-0047](0047-parallel-execution.md) requires parallel, independent tests. What they leave open:
the routes and their shapes, how a local server authenticates the browser, what live mode means over HTTP when only one
person is present, how run progress reaches the UI, the error format, paging, how the OpenAPI document is made, and how
the UI files are served.

## Decision

**(a) One crate, one route table.** `luigi-api` is an axum server under `/api/v1`. A single `Route` enum lists every
route with its method, path, operation ID, tag, summary, success status and required role; the router, the role check,
the metrics labels, the OpenAPI document and the authorization-matrix test are all built from it, so a route cannot
exist without a role. Each handler parses its input, runs exactly one `luigi-app` use case and answers with its output
as JSON. The role of a route is the `REQUIRED_ROLE` of its use case, so a route, its CLI command and its MCP tool always
need the same role. The routes and roles are listed in the [API reference](../reference/api.md).

**(b) Local single-user mode.** `luigi serve` binds `127.0.0.1` only (default port `7878`, `--port 0` picks a free one).
At every start it writes a new 256-bit token to `$XDG_STATE_HOME/luigi/api-token` (mode `0600`, the same helper as the
MCP HTTP token) and prints the file's path, never the token. Every `/api/*` request needs `Authorization: Bearer
<token>`; without it the answer is 401 before routing, so unknown paths do not leak. Requests whose `Host` is not
`127.0.0.1:<port>` or `localhost:<port>` (DNS rebinding) or that carry a foreign `Origin` are refused with 403. There
are no cookies, so there is no CSRF surface; the UI asks the person for the token once. The server acts for the local
user (`USER`), who holds every role; audit records name them as a `ui-session` actor with session `local-api`. The
team server with SSO keeps the same routes and adds real sessions later.

**(c) Live mode over the API: plan only, never start.** Live routes are off unless the configuration file says
`[api] allow_live = true` (default `false`, separate from `[mcp] allow_live`). With it, `POST /live-runs/plan` returns
the audited live dry run (plan hash, attempts, cost estimate, `LIVE` banner) and the exact CLI command that confirms it,
and the target routes (add, check, canaries) do what their CLI commands do. `POST /live-runs` is always refused with
403 `live-refused`, and the refusal is audited: four-eyes approval needs a second person, and the local single-user
server has none, so the API cannot confirm or start a live run. A person confirms in the CLI with
`luigi run --mode live --confirm-live <PLAN-HASH>`. No ADR-0004 guardrail changes; live is never the default.

**(d) Run events as server-sent events.** `GET /runs/{run_id}/events` streams `snapshot` (the run so far),
`attempt-finished`, `halted` and `completed` events; each event's `id` is the sequence number of the last stored event
it covers. A client that reconnects with `Last-Event-ID` gets only what came after. The stream polls the run's stored
events (every 500 ms), so it works for runs started by any process; it sends a comment every 15 s to keep proxies open,
holds at most 32 streams at once (the next gets 429), produces the next event only when the client has read the last
one (pull-based backpressure, no unbounded buffer), and ends with a `stream-error` event when the database fails or at
once when the server stops. Streams are exempt from the 30 s request timeout.

**(e) Problem details.** Every error is `application/problem+json` with `type` (`urn:luigi:problem:<slug>`), `title`,
`status`, `detail` and a `hint` that says what to do next. Each use-case error maps to one status: 400 invalid input,
401, 403 forbidden or `live-refused`, 404, 405, 409 conflict, 413 (bodies over 64 KiB), 415, 422, 429, 503 when the
database or a store is not ready, 504 on timeout, 500 only for faults.

**(f) Paging.** Lists that grow without bound use keyset cursors, never offsets: `GET /runs` returns `next_cursor` (the
last run's ID, newest first, at most 500 a page) and `GET /audit` returns the next sequence number. The store pages runs
with a `(started_at, run_id)` keyset.

**(g) OpenAPI from the same schemas.** The OpenAPI 3.1 document is built from the route table and the `schemars` schemas
the use cases already publish for MCP (JSON Schema 2020-12, the dialect of OpenAPI 3.1), with `x-required-role` on each
operation. It is served at `/api/v1/openapi.json` and committed as `crates/luigi-api/openapi.json`; a test fails when
they differ. We do not use `utoipa`: it would describe the same types a second time with its own derive, and the two
descriptions could drift.

**(h) Strict answers.** Every answer carries `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`,
`Referrer-Policy: no-referrer`, a same-origin CSP (`default-src 'self'`, `frame-ancestors 'none'`, no inline script),
or for a UI HTML file the policy of the UI build's `csp-manifest.json` (ADR-0064, below),
`Cross-Origin-Resource-Policy` and `Cross-Origin-Opener-Policy` `same-origin`, and `Cache-Control: no-store` unless the
handler set one. Request bodies are JSON with unknown fields refused.

**(i) The UI is built into the binary.** `build.rs` turns the static export in `ui/out` into a sorted table of
`include_bytes!` entries. Paths are served as the file, `<path>.html` or `<path>/index.html`, and other page paths get
`index.html` for the UI's router; missing assets are 404. Without `ui/out` every page is a short "UI not built" page
that says how to build it. A generated table instead of `rust-embed`: no extra dependency, the same behaviour in debug
and release builds, and no generated code that coverage cannot reach. `build.rs` also turns `ui/out/csp-manifest.json`
into a second sorted table (HTML file to policy), so the server parses no JSON, and does not serve the manifest. Each
policy must pass a page-policy check (`script-src` only `'self'` and hashes, never `'unsafe-inline'`, `'unsafe-eval'`, a
wildcard or another host; `frame-ancestors`, `base-uri` and `object-src` `'none'`; other directives `'self'` or
`'none'`, `style-src` also `'unsafe-hashes'` and hashes) or the build fails; the server runs the same check again
before it sends one. An HTML file without an entry, the "UI not built" page, other files and API answers get the fixed
policy.

**(j) Observability.** Each request runs in a tracing span with the operation ID; `GET /metrics` (role `admin`) exposes
`luigi_api_requests_total` by operation and status and `luigi_api_request_duration_seconds`. Writes are audited by their
use cases (abort request, live dry run, live refusal, target check).

## Alternatives considered

- **Start live runs over the API with a confirmation field.** Rejected: one local person would approve their own run,
  which ADR-0027 forbids; the CLI keeps the only confirmation path until the team server has a second approver.
- **Cookie sessions for the UI.** Rejected for local mode: a cookie needs CSRF defences and a login page; a bearer token
  read from a `0600` file is simpler and is the same as the MCP HTTP token.
- **WebSockets for progress.** Rejected: one-way updates fit SSE, which reconnects with `Last-Event-ID` on its own and
  passes through proxies as plain HTTP.
- **Push events from the run supervisor.** Rejected for now: polling the stored events also covers runs started by the
  CLI or MCP and needs no new channel; the poll interval is a constant to revisit if the database load matters.
- **`utoipa` or `aide` for OpenAPI.** Rejected as in (g).
- **Offset paging.** Rejected: pages shift while runs are added.

## Consequences

- The UI can be built against a stable, described API; the TypeScript client is generated from the committed
  `openapi.json` in the `ui/` work (not part of this change).
- A test matrix checks every route against every role, and every route answers 401 without the token.
- Live work in the UI is limited to planning and target setup until the team server can collect a second approval.
- Building the UI after Luigi needs a rebuild of `luigi-api` (`touch crates/luigi-api/build.rs`) when `ui/out` did not
  exist before, because Cargo had nothing to watch.

Owner decisions on the open questions (2026-12-17, "accept all as proposed"):

1. The TypeScript client is generated with `openapi-typescript` (types only, as ADR-0014 names) from the committed
   `openapi.json` and checked in under `ui/`; CI fails when it is stale.
2. Team mode (Phase 8): the second approver confirms a live plan from a pending-approvals list, the owner's
   `approvals_four_eyes` design. Until then the UI only plans live runs and sets up targets.
3. The default port stays `7878`.
4. `POST /targets` stays available over the API, behind `[api] allow_live`.
5. The UI asks for the token once per browser session (pasted, kept in session storage, never in local storage or a
   URL).

## History

Newest first. Add a line for every in-place change made before the decision is implemented.

- 2026-12-17: (h) and (i) detailed: UI HTML files get their own policy from `ui/out/csp-manifest.json`, built into a
  table by `build.rs` and checked at build time and before sending; everything else keeps the fixed policy.
- 2026-12-17: UI client details. `pnpm api-types` writes `ui/src/data/api-client/schema.gen.ts` (types only,
  `openapi-typescript` 7.13, Prettier-formatted, not linted); `pnpm api-types:check` fails CI when it is stale. The
  client is a small typed `fetch` wrapper over those types rather than `openapi-fetch`, to keep the first load small
  (about +2.6 KB gzip with the token screen). The token is checked with `GET /session` before it is kept, under the
  `sessionStorage` key `luigi.api-token` (in memory only if storage is blocked); a 401 clears it and the query cache.
  `EventSource` cannot send headers, so run events are read with `fetch` and a stream reader: the token goes in
  `Authorization`, a dropped stream reconnects after 3 s (or the server's `retry:`) with `Last-Event-ID`, 429 and
  502 to 504 are retried, a 401 or another refusal closes the stream, and `completed` or `stream-error` ends it.
  Queries retry once on network and 5xx errors only; writes are never retried.
- 2026-12-17: Accepted by the project owner, with the open questions answered as proposed.
- 2026-12-16: Created.
