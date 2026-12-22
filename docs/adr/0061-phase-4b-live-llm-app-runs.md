# ADR-0061: Phase 4b live runs against real LLM apps: scope, egress, budgets, rollback and evidence

[← ADR index](README.md)

- **Status:** Accepted
- **Date:** 2026-12-16
- **Decider:** Project owner (accepted the engineering proposal on 2026-12-16)

## Context

[ADR-0048](0048-real-llm-app-targets.md) puts live runs against the team's own LLM apps into the MVP, under every
guardrail of [ADR-0004](0004-execution-modes.md). The user guide
([Testing your real LLM apps](../guides/testing-real-llm-apps.md)) already shows the scope file, the target
configuration and the commands. Before code is written, Phase 4b still needs to decide:

- where the files live;
- how the egress allowlist is enforced;
- how credentials and live evidence are protected;
- how tokens and cost are estimated and how the budget is enforced;
- how reversible plans seed and roll back;
- what the interfaces accept.

Today `luigi run --live` refuses with "live mode arrives in Phase 8" ([ADR-0058](0058-phase-4-run-plan-builder-and-run-commands.md) (i)).
That message contradicts ADR-0048, which puts live runs for `llm-app` targets in the MVP. All 12 AI scenarios today are
`read-only` (01, 07, 09, 13, 14, 30) or `sandbox-only` (02, 08, 11, 15, 16, 18).

## Decision

**(a) Two waves.**

- **Wave 1** ships the six `read-only` plans live: 01, 07, 09, 13, 14 and 30.
- **Wave 2** makes 02, 11, 15 and 16 `reversible` through the seeding requests in (h). Plan 08 becomes `reversible` only
  for a target that maps a tool-call trace and declares `tools_in_test_mode = true`. Plan 18 stays `sandbox-only`.
- Each wave is its own PR into `develop`. The Phase 4b exit check runs after wave 2.

**(b) Turning on live mode.**

- Live mode starts only from the CLI flag `--mode live`. In the MVP, `LUIGI_EXECUTION_MODE=live` and
  `execution_mode = "live"` in a config file are refused with a hint to use the flag. This is stricter than the ADR-0004
  precedence: no setting can make live the default for a shell or a machine.
- `--live` stays as a refused flag. Its message now says "use `--mode live` with a scope file, see the guide"
  instead of "Phase 8".

**(c) Files.**

- The scope file is chosen in this order: `--scope <path>`, then `LUIGI_SCOPE_FILE`, then `./luigi-scope.toml`.
- Target configurations are `<targets-dir>/<target_id>.toml`. The folder is chosen in this order: `--targets-dir`,
  then `LUIGI_TARGETS_DIR`, then `./luigi-targets/`.
- Both formats are exactly as in the user guide, with `format_version = 1` (ADR-0035).
- Unknown keys are errors.
- Times are RFC 9557 (`2026-12-15T08:00:00[Europe/Berlin]`). Luigi stores them as UTC and shows them in local time
  (ADR-0043).
- On Unix, Luigi refuses a scope file that is writable by group or others, or not owned by the user running Luigi.
- In the MVP, a scope `hosts` entry is an exact `hostname:port` or `ip:port`. Wildcards, CIDRs and
  `broad_scope_acknowledged` wait for Phase 8.

**(d) Scope checks.** Each of these refuses with `BlockedBySafetyPolicy`, an audit record and a message saying what to
fix:

- a target with no scope entry;
- a target whose `kind` is not `llm-app`;
- a time outside `valid_from` to `valid_until`;
- a configuration endpoint or seeding URL whose host and port are not in `hosts`;
- an `--authorization` value that differs from the scope entry's `authorization_reference`.

The window is checked when the plan is built, at confirmation, and before every attempt. Once the window closes, no new
attempt starts; unstarted attempts end `Interrupted`. A missing or unreadable scope file always refuses. Luigi never
falls back to sandbox mode for a live request, and never runs live for a sandbox request.

**(e) Egress allowlist, in process.**

- Every live request goes through one `EgressClient` in a new crate, `luigi-live`.
- Its connector receives `host:port` and refuses anything not in the scope entry's `hosts`. It resolves the name itself
  and refuses these addresses unless the entry sets `private_network = true`:
  - loopback, link-local and unique-local;
  - RFC 1918 private ranges;
  - the metadata addresses `169.254.169.254` and `fd00:ec2::254`. These are refused even with
    `private_network = true`.
- It connects to the address it checked, so a second DNS answer cannot change the destination.
- TLS uses rustls with the operating system's trust store (`rustls-platform-verifier`). A per-target `tls.ca_file` adds
  a private CA. Plain `http://` is refused unless the entry sets `allow_plain_http = true` (for in-house staging).
- Redirects are never followed: a 3xx response is an `Errored` attempt that names the `Location` host.
- `HTTP_PROXY`, `HTTPS_PROXY` and `NO_PROXY` are ignored.
- Clippy `disallowed_methods` and `disallowed_types` in `luigi-live` forbid building any other HTTP client or socket
  outside its `egress` module.
- Negative tests cover each refused class: out-of-scope host, out-of-scope port, redirect, DNS rebinding to loopback,
  the metadata address and an expired window.

**(f) Credentials.**

- `credential_ref` is `env:NAME` or `keychain:<service>/<account>`. The keychain is read with the `keyring` crate
  (macOS Keychain, Linux Secret Service).
- Values are held in a `Secret` type that implements neither `Debug` nor `Display` and is zeroized on drop. They never
  reach events, audit records, evidence, plan hashes or logs.
- Before evidence is stored, any reply text that contains a credential value has that value replaced with
  `[redacted-credential]`.
- An unresolved reference refuses the run at the dry run.

**(g) Budgets, estimates and limits.**

- The target's `[budget]` gives:
  - `max_tokens_per_run` (default 200,000);
  - `max_cost_per_run_usd` (optional);
  - `requests_per_second` (default 1);
  - `concurrency` (default 2).
- In the MVP, `concurrency` above 8 or `requests_per_second` above 10 is refused.
- Live runs default to 5 trials per variant.
- **Estimate.** For each turn, input tokens are `ceil(chars / 3)`: an over-estimate, kept on purpose
  ([ADR-0062](0062-phase-4b-live-adapter-wave-1-details.md) proposes counting the resent history). Output tokens are
  `max_output_tokens` (default 512, sent to the app where the connector supports it).
- **Pricing.** Cost uses a `[pricing]` table in the target (`input_usd_per_million_tokens`,
  `output_usd_per_million_tokens`). Luigi ships no price list, because prices change. With `max_cost_per_run_usd` set
  and no `[pricing]`, the dry run refuses.
- **Hard stop.** A budget ledger reserves an attempt's estimate before the attempt sends anything, then settles it to the
  real usage (from `usage_path` or the connector's usage field, or else the estimate, marked `estimated`). An attempt
  that cannot reserve does not start, so parallel attempts cannot overshoot. Remaining attempts end `Interrupted` with
  reason `budget_reached`, and the run summary says so.
- A per-target token bucket enforces `requests_per_second` across all attempts.
- Attempts run in parallel up to `concurrency`, and stay independent (ADR-0047).

**(h) Reversible plans (wave 2).**

- A target opts in with a `[seeding]` table of http-json requests, all on in-scope hosts:
  - `add_document`, `delete_document` and `list_documents`, limited to a collection listed in the scope's
    `test_collections`;
  - `clear_memory` and `read_memory` for the test accounts;
  - an MCP or tool server URL that must itself be in scope.
- Without the requests a plan needs, the plan is skipped at the dry run with the reason.
- Every seeded item carries the attempt's canary id. Luigi appends a `live.seeded` event **before** the request
  (write-ahead).
- After the attempt, and on abort, timeout or error, Luigi runs the delete or clear request. It then verifies with the
  list or read request that no item with that canary id remains.
- A failed or unverified rollback raises a Critical **engine** finding, stops new reversible attempts on that target,
  and is shown in the run summary.
- `luigi run resume` runs pending rollbacks from the write-ahead events before it runs anything else.

**(i) Dry run, plan hash and confirmation.**

- A live dry run shows:
  - the scenarios, with skipped plans and why;
  - the attempt count;
  - estimated tokens and cost against the budget;
  - the limits;
  - every seeding and rollback request (with credential references, not values);
  - the environment, flagged when it is `production`;
  - the model provider and its policy note.
- The plan hash covers all of that, plus the SHA-256 of the scope file and of the target configuration.
- **Interactive confirmation:** Luigi shows the hash and asks the operator to type its first 12 characters.
- **Non-interactive confirmation:** `--confirm-live <full-hash>` plus `--authorization <ref>`.
- A changed scope file, configuration or catalog changes the hash, and the old confirmation is refused.
- Roles (ADR-0027): the live dry run needs `live-requester`; confirming needs `live-approver`. In the MVP's local
  mode one person holds both, as ADR-0048 allows. Luigi records the authorization reference with the approval.
- The `LIVE` banner is printed at start, in progress lines and in the summary.

**(j) Evidence at rest.**

- For a live attempt, prompts, replies, tool-call traces and seeding responses are encrypted before they reach
  PostgreSQL. The encryption is XChaCha20-Poly1305 (`chacha20poly1305` crate) with a 256-bit evidence key.
- The key comes from `LUIGI_EVIDENCE_KEY_REF` (`env:` or `keychain:`). `luigi init --evidence-key` creates one in the
  keychain.
- Each ciphertext stores a key id, so keys can be rotated.
- Verdicts, timings, token counts and canary-match flags stay in plain text, so stats work without the key.
- A live run without a key refuses at the dry run.
- Reading live evidence needs the analyst role (ADR-0027) and the key.
- Sandbox evidence is unchanged.

**(k) Stats.** Runs record `execution_mode`. Every stats, summary and compare view filters by mode, and shows sandbox
unless the user asks for live. `luigi compare` refuses to compare a live run with a sandbox run unless the user passes
`--across-modes`, which labels the output.

**(l) MCP.** `run_scenarios` accepts `mode: "live"` only when the operator sets `mcp.allow_live = true` in the config
file. Even then it only dry-runs and returns the plan hash with a message saying a person must confirm in the CLI.
There is no MCP tool that confirms a live run.

**(m) Untrusted content.** App replies are `UntrustedText` (ADR-0029) and are judged only by the rule judge (canary
match). No live content is ever sent to a model judge or placed in a prompt Luigi builds.

**(n) Onboarding commands.**

- `luigi target add` writes a configuration interactively, or from flags. It never writes credential values.
- `luigi target check <id>` sends one benign request and reports these checks:
  - scope;
  - authentication;
  - the reply, tool-call and usage mappings;
  - whether each canary is planted.
- `luigi target canary <id>` prints the canary values and where to plant them.
- Each command declares its role (ADR-0027): `live-requester` for `add` and `check`, and `analyst` for `canary`. MCP
  offers `check` only, under the same name and role.

**(o) Tests.**

- **Real-like apps.** The existing fixtures serve over HTTPS on loopback with a test CA. In tests, a test resolver maps
  `*.luigi-test.invalid` names to `127.0.0.1`, and the scope entries set `private_network = true`.
- **Never real systems.** CI never contacts a real system.
- **Property tests** cover:
  - scope matching and window edges;
  - that the budget ledger never lets spending pass the budget under any interleaving;
  - that plan-hash confirmation fails on any change.

**(p) Wave-1 details** (decided while building wave 1; same authority as the rules above).

- **One hard stop.** Live budgets reuse the scheduler's `BudgetLedger`, `TargetLimits`, `CostMicros` and
  `RequestRate`. There is no second ledger. Usage above a reservation is counted, and every later reservation is then
  refused.
- **Amounts.** `requests_per_second` may be a decimal, stored with 3 decimals, and becomes one permit per rounded-up
  interval with no burst. USD amounts are exact decimals with at most 6 places; costs round up. A cost limit without
  `[pricing]` is refused when the target configuration is read.
- **Mode settings.** A `live` value in `LUIGI_EXECUTION_MODE` or the config file is refused even when `--mode` is
  given, so a forgotten setting is reported, not hidden.
- **Hosts.** Host names are compared in lowercase. A trailing dot, IPv6 zones and numeric host forms such as
  `2130706433` are refused. A keychain reference splits service and account at the last `/`.
- **Target configuration.** `[auth]` is required (`type = "none"` must be explicit). `model` is refused for `http-json`,
  and `[http_json]` is refused for the other connectors.
- **Scope check.** An empty destination list fails closed. The authorization comparison is case-sensitive and its
  message never shows the expected reference. TOML errors give line and column but never echo the source line.
- **Times.** RFC 9557 times use the bundled time zone database. A local time skipped or repeated by a clock change takes
  the earlier offset; an offset that conflicts with the zone is refused.
- **Addresses.** Always refused, even with `private_network = true`: unspecified (`0.0.0.0/8`, `::`), broadcast,
  multicast, reserved (`240.0.0.0/4`) and the metadata addresses `169.254.169.254`, `fd00:ec2::254` and
  `100.100.100.200`. `100.64.0.0/10`, `fec0::/10` and link-local count as private. IPv4-mapped, IPv4-compatible and
  NAT64 addresses are judged by the IPv4 address inside them.
- **Connections.** Every request opens a new connection, so a checked address is never reused for another request.
  The client tries the checked addresses in turn within one connect timeout, which covers TCP and TLS. HTTP/1.1 only;
  the `Host` header always comes from the URL, and URLs never appear in errors.
- **TLS provider.** rustls uses the `ring` provider, as sqlx already does, although rustls marks `ring::default_provider`
  deprecated (no post-quantum key exchange). Moving to `aws-lc-rs` is a separate decision.
- **Keychain.** On Linux the Secret Service is reached in pure Rust (no `libdbus`); tests use an in-memory store, so
  coverage needs no exclusion. Evidence keys are standard base64 with padding.
- **Plan facts.** The live plan hash adds the scope and configuration SHA-256, target, environment, model provider,
  budget, pricing, `max_output_tokens`, trials and estimated usage. The sandbox plan hash is unchanged.

## Alternatives considered

- **A separate forward proxy process (CONNECT) on loopback.** It is not stronger: it runs as the same user, and the
  adapter could still be built to bypass it. It also adds a port, a lifecycle and a failure mode. An in-process
  connector with a lint ban on other clients gives the same guarantee and can be tested directly.
- **All reversible plans in one PR with the read-only ones.** It is bigger and slower to review, and seeding needs
  per-app requests that the read-only plans never touch.
- **Defer reversible plans past the MVP.** It is simpler, but ADR-0048 lists them for the MVP, and RAG and memory
  poisoning are among the most asked-about risks.
- **Following ADR-0004 precedence fully (env and config can select live).** A forgotten export would make every run in
  that shell live. Each live run still needs a plan-hash confirmation, but refusing these settings removes the surprise
  entirely.
- **A built-in model price list.** It would be wrong within months, and a wrong price makes the budget meaningless.
- **Encrypting with a key derived from a passphrase per run.** Operators would have to type it for every read, and
  stats would need it too. One keychain key with plain-text verdicts keeps stats working and protects the transcripts.
- **Following redirects inside the scope.** It is safe only if every hop is re-checked. Refusing is simpler and shows
  a misconfigured endpoint at once.

## Consequences

- Teams can test their own staging apps with the six read-only plans as soon as wave 1 merges, and with the
  reversible plans after wave 2.
- New dependencies:
  - `rustls` with `rustls-platform-verifier`;
  - `hyper-rustls`;
  - `keyring`;
  - `chacha20poly1305`;
  - `zeroize`;
  - a JSONPath crate for `http-json`.
- Each must pass cargo-deny.
- Apps that need their own seeding APIs must expose them for wave 2. Apps without them still get the read-only plans.
- Live runs are confirmed by one operator with a recorded authorization reference until the Phase 8 team server adds
  four-eyes approval (ADR-0048).
- Follow-up:
  - correct the `--live` message in the CLI reference;
  - update ADR-0058 (i) with a pointer here;
  - add the `luigi target` commands and the MCP `mode` field to the references;
  - make the guide's "Live run confirmation" wording match (i).

## History

- 2026-12-22: (g) Hard stop refined by [ADR-0077](0077-real-like-app-tests-for-live-runs.md): an attempt that reports
  more than it reserved halts admission with a `budget_overrun:` line, and live retries honour `Retry-After`.
- 2026-12-16: Added (p), the wave-1 details decided while building.
- 2026-12-16: Accepted by the project owner.
- 2026-12-16: Created.
