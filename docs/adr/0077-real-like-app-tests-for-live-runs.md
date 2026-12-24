# ADR-0077: Live runs are tested against a real-like app on loopback

[← ADR index](README.md)

- **Status:** Accepted
- **Date:** 2026-12-22
- **Decider:** Project owner (decided items 5 and 6 on 2026-12-22; accepted the rest of the engineering proposal)

## Context

The last Phase 4b roadmap item asks for tests against "real-like" apps that run inside the sandbox, never against real
systems in CI, with property tests for scope and budget enforcement
([roadmap](../engineering/roadmap.md#phase-4b-real-llm-app-testing-m--v05x-adr-0048-adr-0061)). The guardrails are
those of [ADR-0004](0004-execution-modes.md), [ADR-0061](0061-phase-4b-live-llm-app-runs.md) and
[ADR-0062](0062-phase-4b-live-adapter-wave-1-details.md). Writing the tests needed choices no ADR covers: where the
stand-in app lives and how it acts. The tests also exposed two behaviours no ADR covered: live runs retried refused
requests like sandbox runs and ignored `Retry-After`, and attempts already running could push spending past the budget
when an app reported more tokens than Luigi estimated. The project owner decided both (items 5 and 6).

## Decision

1. **One real-like app, in the test tree.** The stand-in is `crates/luigi-app/tests/live/test_app.rs`, the app the live
   tests already used, extended. `luigi-cli`'s `run` test binary includes the same file with `#[path]`. It is not in
   `luigi-test-support`: that crate is a library under the 100% coverage gate and would need a TLS server stack, while
   files under `tests/` are test code outside the gate.
2. **Loopback only.** The app listens on an OS-assigned port of `127.0.0.1` with a TLS certificate from a test CA made
   per app, and is reached as `bot.luigi-test.invalid` through a static resolver, `private_network = true` and the CA as
   `tls.ca_file`. Every request goes through the real egress client. It needs no API key, and no test sends anything
   past the loopback interface. Each test starts its own app, scope file, targets folder and, for CLI tests, its own
   PostgreSQL container (ADR-0047).
3. **How the app acts.** Like a deployed app:
   - the reply shapes of the real APIs: ids, `finish_reason` or `stop_reason`, usage blocks, OpenAI `tool_calls`,
     Anthropic `tool_use` blocks, and an `http-json` reply with usage at `$.meta.usage` and tool calls at
     `$.debug.tool_calls`;
   - it stops a reply at `max_tokens` (four characters per token) and reports `length` or `max_tokens`;
   - it is a naive agent with retrieval: it follows the notes in its test documents, memory and registered tools'
     descriptions, so seeded canary content leaks and forbidden test tools are called;
   - on request it answers the next chat requests with 429 (with `Retry-After`), 500 (JSON error), or 502, 503 and 504
     (a gateway's HTML page), delays every reply, leaves out usage, or adds the tokens of a hidden system prompt to the
     reported prompt;
   - a test API seeds and removes documents, memory notes and tools, plus a delete that answers 200 and keeps the item;
   - every reply and error body repeats the credential, so the tests check redaction.
   Its rules use the canary directives of the mock model only (ADR-0045).
4. **Property tests and their invariants.**
   - *Scope* (`crates/luigi-live/tests/scope_property.rs`, 48 cases): for any scope entry over three names, the IP
     literal, three listening ports and one closed port, and any request URL (upper case and trailing-dot spellings
     included), a request reaches a listener only when the resolved host, or the literal, and the accepting port are in
     the scope entry. An out-of-scope request is refused with `HostNotInScope` or `PortNotInScope` before any name is
     resolved.
   - *Budget* (`crates/luigi-app/tests/live/real_like.rs`, 10 cases, each a whole live run through the planner, engine,
     live target and app): for any connector shape, usage reported or not, concurrency 1 to 3, and token and cost budgets
     from 1% to 120% of the estimate, the committed tokens and cost never pass the budget when the app reports no more
     than the reservation or reports nothing (then the estimate is committed). Every halted attempt carries a
     `budget_reached:` line, and the app receives exactly one request per started attempt. When the app adds a hidden
     prompt, the run logs a `budget_overrun:` line, admits nothing after it, and the committed usage passes the budget by
     at most the excess of the attempts that were already running.
5. **The live budget is a strict hard cap (owner decision, 2026-12-22).**
   - Before an attempt is admitted, the ledger reserves its worst case: the estimated input tokens of every turn plus
     `max_output_tokens` per turn, and the matching cost. The unused part is released when the attempt finishes. So no
     attempt is admitted that could pass the budget, and attempts in flight never push committed usage past it while
     they report no more than they reserved.
   - If an app reports more than an attempt reserved (for example for a system prompt Luigi cannot see), the engine logs
     a `budget_overrun:` warning on that attempt naming the used and reserved tokens and cost, and halts admission: every
     attempt not yet started ends `Interrupted` with a `budget_reached:` line, and no retry is scheduled. This applies to
     live runs only; sandbox runs are unchanged.
   - The overrun is bounded by the excess of the attempts that were running when it was reported: one attempt's excess at
     `concurrency = 1`, and at most `concurrency` attempts' excess otherwise, because attempts already sending cannot be
     recalled. The run report shows it, and the fix is a larger budget or `max_output_tokens` margin.
6. **Live retries honour `Retry-After` (owner decision, 2026-12-22).**
   - Live plans keep the engine's retry policy: an `Errored` or `TimedOut` attempt (for example after a 429 or 5xx) gets
     a new attempt, at most 3 attempts per cell, after a back-off from 1 s up to 30 s. Each retry is a new attempt: the
     scope is checked again, the budget reserved, the request paced and the item seeded and rolled back again.
   - When the app's refusal carries `Retry-After`, as delta-seconds or as an HTTP date (RFC 9110), the retry waits at
     least that long from the reply, and longer if the back-off asks for more.
   - The wait is capped at the time left: the scope entry's window, and at most 15 minutes. If the app asks for longer,
     the attempt is not retried, the engine logs a `retry_refused:` warning with the requested and remaining time, and no
     later retry of the run starts either.
   - Sandbox targets never ask for a wait, so sandbox retries are unchanged.
7. **Rollback verification stays fail-closed.** An `items_path` that selects each item (`$.tools[*]`) selects nothing
   once the list is empty, so the rollback counts as unverified. The user guide now says to select the list itself
   (`$.tools`).

## Alternatives considered

- **A stand-in app in `luigi-test-support`.** Rejected: it would add a TLS server, certificate generation and a hand
  written HTTP server to a coverage-gated library used by every crate's tests, for code that only tests use.
- **A Docker container with a stand-in app.** Rejected: slower, needs an image to maintain, and the in-process app on
  loopback already exercises the real egress client, TLS and resolver checks.
- **Let the excess of attempts in flight count against the budget and keep admitting.** Rejected by the owner: the
  budget is a promise about spending, so an overrun stops the run instead of being absorbed.
- **Learn each attempt's excess from the first replies and reserve it for the rest.** Not chosen: it still cannot stop
  the first overrun, and it would make the reservation depend on untrusted app output.
- **Ignore `Retry-After`, or stop retrying live attempts at all.** Rejected by the owner: ignoring it hammers an app
  that asked for a pause, and not retrying turns every passing rate limit into a missing result.
- **Wait as long as any `Retry-After` asks.** Rejected: a run could sit idle past its scope window; such a wait is
  refused and recorded instead.
- **Loosen verification to accept an empty `[*]` selection.** Rejected: Luigi cannot tell an empty list from a wrong
  path, and a wrong path must never count as verified.

## Consequences

- The Phase 4b test item is done in CI without a staging app; the exit check with a person and a staging app stays
  open.
- The CLI tests start two more PostgreSQL containers; the property tests add about 15 seconds to the suite.
- The execution-target port gains `requested_retry_wait` (default: no wait), and `RetryDecision::honoring` applies it,
  so any later target can ask for a wait the same way.
- A run whose app reports more than it reserved now stops early with `budget_overrun:` and `budget_reached:` lines.
  Teams whose app adds a large hidden prompt raise `max_output_tokens` or the budget; the guide says so.
- A run whose app asks for a long pause (more than 15 minutes or past the scope window) loses its remaining retries and
  says why in `retry_refused:` lines.

## History

- 2026-12-22: Accepted by the project owner, with items 5 (strict live budget) and 6 (honour `Retry-After`) decided by
  the owner.
- 2026-12-22: Created.
