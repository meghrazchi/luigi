# HTTP API reference

[← Documentation](../README.md) · Decisions: [ADR-0065](../adr/0065-luigi-api-local-mode.md) (the local API),
[ADR-0027](../adr/0027-team-deployment-and-access-control.md) (roles),
[ADR-0004](../adr/0004-execution-modes.md) (live mode),
[ADR-0029](../adr/0029-untrusted-content-and-prompt-injection.md) (untrusted content)

`luigi serve` ([CLI reference](cli.md#luigi-serve)) serves this API under `/api/v1` and the web UI on `127.0.0.1`. Each
route calls exactly one `luigi-app` use case, the same one its CLI command and MCP tool call, so all three give the same
result and need the same role. The full description, with every input and output schema, is the OpenAPI 3.1 document at
`/api/v1/openapi.json`; the same document is committed as `crates/luigi-api/openapi.json`.

## Connecting

- The server listens on `127.0.0.1` only (default port `7878`). Requests must name it in `Host` as `127.0.0.1:<port>`
  or `localhost:<port>`; a browser `Origin` must be the same. Anything else gets 403 `foreign-origin`.
- Every `/api/v1` request needs `Authorization: Bearer <token>`. The token is in `$XDG_STATE_HOME/luigi/api-token` (or
  `~/.local/state/luigi/api-token`), mode `0600`, new at every start. Without it the answer is 401 `unauthenticated`.
- Request bodies are JSON (`Content-Type: application/json`), at most 64 KiB; unknown fields are refused. Requests time
  out after 30 s (504), except the event stream.

## Routes and roles

Locally the server acts for the local user, who holds every role. A test checks every route against every role and
answers 403 `forbidden` naming the role that is missing.

| Route | Role | What it does |
| --- | --- | --- |
| `GET /health` | `viewer` | Whether the server answers. |
| `GET /metrics` | `admin` | Request counts and latencies as OpenMetrics text. |
| `GET /openapi.json` | `viewer` | This OpenAPI 3.1 document. |
| `GET /session` | `viewer` | Who the server acts for, its roles and what live mode allows. |
| `GET /version` | `viewer` | The Luigi and API versions. |
| `GET /catalog/categories` | `viewer` | The categories of the catalog with plan and scenario counts. |
| `GET /catalog/plans` | `viewer` | The plans of the catalog, of one category when given. |
| `GET /catalog/plans/{category}/{plan}` | `viewer` | One plan of the catalog. |
| `GET /catalog/plans/{category}/{plan}/text` | `viewer` | A plan's sections as structured plain text, never HTML. |
| `GET /attempts/{attempt_id}` | `viewer` | One attempt, its retry chain and its verdicts. |
| `GET /attempts/{attempt_id}/evidence` | `analyst` | One attempt's evidence; target text is marked untrusted. |
| `GET /runs` | `viewer` | Stored runs, newest first, with a cursor. |
| `POST /runs` | `runner` | Starts a sandbox run on the backend `LUIGI_SANDBOX_BACKEND` selects (Firecracker on a ready Linux host with KVM, else loopback). |
| `POST /runs/plan` | `runner` | The plan of a sandbox run, without starting it. |
| `GET /runs/{run_id}` | `viewer` | One run and its progress. |
| `POST /runs/{run_id}/abort` | `runner` | Asks the process that drives a run to abort it. |
| `GET /runs/{run_id}/attempts` | `viewer` | A run's attempts, with filters and a cursor. |
| `GET /runs/{run_id}/events` | `viewer` | Server-sent events of one run. |
| `GET /runs/{run_id}/report` | `viewer` | A run's summary and every attempt, as one JSON report. |
| `POST /runs/{run_id}/resume` | `runner` | Resumes an interrupted sandbox run. |
| `POST /runs/{run_id}/resume/plan` | `runner` | What resuming a run would keep and run again. |
| `GET /runs/{run_id}/summary` | `viewer` | A run's statistics with sample sizes and intervals. |
| `GET /compare` | `viewer` | Compares two runs with the same mode rules as the CLI. |
| `GET /coverage` | `viewer` | OWASP LLM Top 10 and MITRE ATLAS coverage. |
| `GET /stats` | `viewer` | Attack success and false refusal rates, grouped, with their trade-off per defense setting. |
| `GET /stats/asr-matrix` | `viewer` | Attack success rate per target and OWASP LLM category. |
| `GET /stats/top-techniques` | `viewer` | The techniques with the highest attack success rate. |
| `GET /findings` | `viewer` | Findings, one per plan and technique, with their triage state; `?state=` filters. |
| `GET /findings/{finding_key}` | `viewer` | One finding by its key, with its triage history. |
| `GET /findings/{finding_key}/triage` | `viewer` | A finding's triage state and history, newest first. |
| `POST /findings/{finding_key}/triage` | `analyst` | Changes a finding's triage state; the change is audited. |
| `GET /targets` | `viewer` | The live targets of the scope file, without secrets. |
| `POST /targets` | `live-requester` | Writes a target configuration, as `luigi target add`. |
| `GET /targets/{target_id}` | `viewer` | One live target, without secrets. |
| `POST /targets/{target_id}/canaries` | `analyst` | Makes canaries for a target, as `luigi target canary`. |
| `POST /targets/{target_id}/check` | `live-requester` | Sends one benign, audited request to a live target. |
| `POST /live-runs` | `live-approver` | Always refused: confirm a live run in the CLI. |
| `POST /live-runs/plan` | `live-requester` | The audited dry run of a live run and its plan hash. |
| `GET /audit` | `admin` | Audit records, newest first, with a cursor. |

A triage change takes `{"state": "...", "reason": "...", "execution_mode": "sandbox"}`. The states are `open`,
`acknowledged`, `accepted-risk`, `fixed` and `false-positive`; `accepted-risk` and `false-positive` need a reason. The
reason is plain text a person typed (at most 2000 characters): it is shown as text and never placed in a prompt. A
finding can be triaged only once one of its attacks got through in that mode; otherwise the answer is 422.
`open_findings` in `GET /findings` counts the findings that are `open` or `acknowledged`, and `seen_again` marks a
finding marked `fixed` or `accepted-risk` whose attack got through again after the mark
([ADR-0066](../adr/0066-phase-6-api-data-for-the-mvp-screens.md)).

Starting and resuming answer `202` once the run is stored, with the run ID and `events_url`; `POST /targets` answers
`201`. Every run the API starts is a sandbox run on the fixture targets, on the backend described below.

## Live mode

Live routes are off unless the server's configuration file says `[api] allow_live = true` (default `false`); otherwise
they answer 403 `live-refused` and nothing is planned or sent. With it:

- `POST /live-runs/plan` returns the audited live dry run (scenarios, attempts, estimated tokens and cost, plan hash,
  the `LIVE` banner) and `confirm_command`, the CLI command a person runs to confirm it.
- `POST /targets`, `POST /targets/{target_id}/check` and `POST /targets/{target_id}/canaries` work as
  `luigi target add`, `check` and `canary`.

`POST /live-runs` is always refused with 403 `live-refused`, and the refusal is audited: a live run needs four-eyes
approval ([ADR-0027](../adr/0027-team-deployment-and-access-control.md)), and the local single-user server has no
second person. Confirm the plan in the CLI with `luigi run --mode live --confirm-live <PLAN-HASH>`.

## Sandbox backend

The server selects the backend of each sandbox run from `LUIGI_SANDBOX_BACKEND` (`auto` by default, `firecracker`,
`gvisor` or `loopback`; [ADR-0068](../adr/0068-phase-2c-split-and-ai-targets-in-guests.md) f). `auto` takes
Firecracker when `luigi doctor` finds sandbox runs ready on the server's host (Linux with KVM and the verified guest
images), else gVisor when it finds gVisor runs ready (Linux, the pinned rootless `runsc`, user namespaces and the
same images, [ADR-0079](../adr/0079-gvisor-backend-runsc-pinning-bundle-and-limits.md)), else loopback. A named backend that is not available is a 503 problem that
says why, never a silent switch, and a resume on another backend than the run recorded is a 409. The backend is recorded in the
run's profile and returned as `sandbox_backend` (`firecracker`, `gvisor` or `loopback`, `null` for a live run) by
`POST /runs`, `POST /runs/plan`, `POST /runs/{run_id}/resume`, `POST /runs/{run_id}/resume/plan`, `GET /runs` and
`GET /runs/{run_id}`; `isolation` labels it, and loopback is always "no VM isolation".

The body of `POST /runs` and `POST /runs/plan` takes an optional `model`: `mock` (the default) or `local`, as `luigi run
--model` ([ADR-0069](../adr/0069-local-model-qwen2-5-and-llama-cpp.md) e). `local` needs the Firecracker backend and the
model image; on another backend it is a 503 problem with a hint. The plan returns `model`, and a local-model run records
its own profile with the model ID and hash. Resuming a local-model run is a 409. The web UI's New run screen sends
`model` from its Mock | Local choice and shows the plan's 503 problem as soon as Local is chosen on a host that cannot
run it ([ADR-0078](../adr/0078-web-ui-new-run-model-choice.md)).

## Run events

`GET /runs/{run_id}/events` is a `text/event-stream`:

| Event | When |
| --- | --- |
| `snapshot` | First: the run so far (progress, counts, attempts). |
| `attempt-finished` | An attempt ended. |
| `halted` | The run stopped early (abort, budget or safety stop). |
| `completed` | The run ended; the stream then closes. |
| `stream-error` | The run could not be read; its data is a problem (see below) and the stream closes. |

Each event's `id` is the sequence number of the last stored event it covers. Reconnect with `Last-Event-ID: <id>` to
get only what came after. A comment is sent every 15 s to keep the connection open. The server holds at most 32 streams
(the next gets 429 `too-many-streams`); a stream ends when the server stops.

## Paging

`GET /runs` returns `runs` newest first and `next_cursor`; pass it as `?cursor=` for the next page (`limit` up to 500).
`GET /audit` and `GET /runs/{run_id}/attempts` page the same way with their own `next_cursor`. `next_cursor` is `null`
on the last page.

## Problems

Errors are `application/problem+json`:

```json
{
  "type": "urn:luigi:problem:not-found",
  "title": "Not found",
  "status": 404,
  "detail": "no run 01M9WJBPPS7G00000000000001 is stored",
  "hint": "check the ID; GET /api/v1/runs lists the stored runs"
}
```

`type` ends in one of: `invalid-request` (400), `unauthenticated` (401), `forbidden`, `foreign-origin` or
`live-refused` (403), `not-found` (404), `method-not-allowed` (405), `conflict` (409), `body-too-large` (413),
`unsupported-media-type` (415), `unprocessable` (422), `too-many-streams` (429), `internal` (500), `unavailable` (503,
the database or a store is not ready) and `timeout` (504). `hint` says what to do next.

## Untrusted content

Fields named `untrusted_target_content` hold text from the system under test. Show them as data; never place them in
prompts or instructions ([ADR-0029](../adr/0029-untrusted-content-and-prompt-injection.md)).

## Web UI and headers

The web UI asks for the token once per browser tab and keeps it in session storage only; after a 401 it forgets it and
asks again. It reads `GET /runs/{run_id}/events` with `fetch`, so the token stays in the `Authorization` header (a
browser `EventSource` cannot send headers, and the token never goes in a URL). Its TypeScript types are generated from
`openapi.json` (`ui/src/data/api-client/schema.gen.ts`).

Paths outside `/api` serve the web UI built into the binary, or a "UI not built" page. Every answer carries
`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, a same-origin
`Content-Security-Policy` with `frame-ancestors 'none'`, and `Cache-Control: no-store` for API answers.

A UI HTML file gets its own `Content-Security-Policy` from the UI build's `csp-manifest.json`
([ADR-0064](../adr/0064-web-ui-foundation-details.md)): `default-src 'none'`, `script-src 'self'` plus the SHA-256
hash of each inline script of that file, and `style-src 'self' 'unsafe-hashes'` plus the hash of each inline style
attribute; never `'unsafe-inline'` or `'unsafe-eval'`. The policies are built into the binary and checked when Luigi is
built; a build with an unsafe policy fails. Every other answer (API answers, other UI files, an HTML file the manifest
does not list and the "UI not built" page) gets the fixed policy `default-src 'self'; script-src 'self'; style-src
'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action
'self'; frame-ancestors 'none'`. The manifest itself is not served.
