# ADR-0066: Phase 6 adds four kinds of API data for the MVP screens

[← ADR index](README.md)

- **Status:** Accepted
- **Date:** 2026-12-17
- **Decider:** Project owner ("yes add the four to phase 6 and continue"); the rules below are the engineering
  details of that decision.

## Context

The Phase 6 MVP screens ([ADR-0063](0063-web-ui-follows-the-owner-screen-designs.md)) were built on the local API
([ADR-0065](0065-luigi-api-local-mode.md)). Where the API has no data for a part of a design, the page shows an honest
"not available yet" state, and each gap is listed under "Gaps and differences" in the
[design notes](../design/README.md). Four of those gaps weaken what the MVP promises:

- Findings have no triage state, so the Overview's "open findings" counts every finding.
- Plans carry no OWASP LLM or MITRE ATLAS codes in the API, although `luigi-core` already parses them from each plan's
  `Standards` line. The coverage matrix and the Overview heatmap depend on them.
- The plan page cannot show the plan's text.
- The ASR vs false-refusal trade-off chart, which [ADR-0013](0013-statistics-model.md) asks for next to the ASR, has
  no data.

The owner chose to close these four in Phase 6, before the `v0.7.0` MVP release. The other gaps move to the roadmap
as later work.

## Decision

**(a) Scope.** Phase 6 adds exactly these four. Each is one use case in `luigi-app`, exposed with the same vocabulary
on the CLI, MCP and the HTTP API, and shown in the UI (ADR-0065 a; `add-interface-feature`). The other gaps from the
design notes are listed in the roadmap under "After the MVP: API data for the screens".

**(b) Findings triage.**

- States: `open` (the default when no triage exists), `acknowledged`, `accepted-risk`, `fixed`, `false-positive`.
- A triage change is an append-only record in PostgreSQL ([ADR-0012](0012-postgresql-storage.md)), keyed by the
  finding key (plan, technique, execution mode). It holds the new state, the actor, the UTC time and a reason. The
  reason is required for `accepted-risk` and `false-positive`; it is plain text of at most 2000 characters, without
  control or invisible formatting characters other than line breaks and tabs. The current state is the latest record.
  Records are never updated or deleted. A finding can be triaged in a mode only once one of its attacks got through
  in that mode.
- Changing triage needs the `analyst` role ([ADR-0027](0027-team-deployment-and-access-control.md)); reading it needs
  `viewer`. Every change also writes an audit record.
- Triage never changes run data, attempts, outcomes or statistics. "Open findings" counts `open` and `acknowledged`.
- The state never changes by itself. A finding marked `fixed` or `accepted-risk` that a later run shows getting
  through again is flagged "seen again since …" in every view, so a regression is never hidden. "Later" means an
  adversarial attempt that got through, scheduled after the mark, in any stored run. A finding seen in both modes
  shows the most open state of the two.
- Text in a reason is entered by a person, not taken from a target. It is shown as plain text and never placed in a
  prompt.

**(c) Standards codes on plans.** Catalog answers carry each plan's OWASP LLM categories and MITRE ATLAS techniques,
from the existing `luigi-core` standards parser at catalog load. A plan without codes is reported as unmapped, never
guessed. The coverage matrix and the Overview heatmap group by these codes.

**(d) Plan text.**

- The API returns a plan's sections as structured plain text: headings, paragraphs, lists and the plan's own
  references. It never returns HTML.
- The UI builds React elements from that structure and never renders raw HTML or Markdown that runs. The plans are
  our own defensive content, but the rule is the same as for every other text.

**(e) ASR vs false-refusal trade-off.**

- For each defense setting (on and off), and per target where there is data, the API reports the attack success rate
  and the false refusal rate on the benign control set. Each comes with its 95% interval and n (ADR-0013).
- Below the minimum n it reports "not enough data" instead of a number. Sandbox and live are never mixed in one point.

## Alternatives considered

- **Leave the gaps for after the MVP.** The owner rejected this for these four: without them the Overview overstates
  open findings, and the coverage and trade-off views stay empty.
- **Triage as a mutable column on findings.** Simpler, but it loses who changed what and when, and it breaks the
  append-only logging of ADR-0012.
- **Plan text as rendered HTML or Markdown.** Faster to build, but it puts an HTML rendering path into the UI that the
  untrusted-content rules (ADR-0029) avoid everywhere else.

## Consequences

- There is a new append-only table and migration, new CLI commands, MCP tools and API routes, and a regenerated
  `openapi.json` and TypeScript schema. The authorization matrix test grows.
- The Overview, Findings, Catalog, Coverage and Stats pages lose four "not available yet" states. The design notes
  are updated to match.
- `v0.7.0` waits for these four in addition to the existing MVP gate.

## History

Newest first. Add a line for every in-place change made before the decision is implemented.

- 2026-12-17: (b) The triage key is plan, technique and execution mode: findings are grouped by plan and technique, and
  attempts carry no control or profile, so the technique takes the control's place. Added the reason limits, the rule
  that only a finding that got through can be triaged, what "later" means for "seen again", and the state of a finding
  seen in both modes. Interfaces: `luigi findings triage` and `luigi findings history`, the MCP tools
  `triage_finding` and `get_finding_triage`, and `GET`/`POST /findings/{finding_key}/triage`.
- 2026-12-17: (e) The stats report (`luigi stats`, MCP `get_stats`, `GET /stats`) has `trade_off`: one point per
  execution mode, target and defense setting, with the attack success rate and the false refusal rate, each with its
  95% interval and n or "not enough data". Every setting that has attempts gets a point (`on`, `off`, `as-deployed`
  for live apps, and `mixed`), sandbox points come before live ones, and no point ever adds the two modes. The Stats
  page draws a point only when both rates have the minimum n; the others are listed with their n, and the ranges are in
  the chart's table and summary instead of drawn as whiskers.
- 2026-12-17: (d) One use case, `get_plan_text`: `luigi plans <plan-id>`, the MCP tool `get_plan_text` and
  `GET /catalog/plans/{category}/{plan}/text`. `luigi-catalog` reads each section with the existing plan document parser
  into typed blocks (`heading`, `paragraph`, `list`, `table`, `code`, `quote`, `rule`) of styled text spans. A link is
  kept only as a web address (`http` or `https`) or as another plan's ID; any other target keeps its text and loses the
  link. Code blocks and Mermaid diagrams are returned as their text, and HTML in a plan is returned as literal text.
- 2026-12-17: (c) `PlanEntry` carries `owasp_llm`, `atlas_techniques` and `standards_mapping` (`mapped` or
  `unmapped`, when the `Standards` line names neither). Attempt rates keep the OWASP and ATLAS codes each probe recorded
  at run time ([ADR-0057](0057-phase-4-stats-run-summary-and-local-fixture-runs.md)), so stored results never change
  when a plan is edited; the coverage matrix adds the catalog side per OWASP code (plans, scenarios and the plans' ATLAS
  techniques), and the heatmap and the matrix both key rows by the same OWASP code.
- 2026-12-17: Created.
