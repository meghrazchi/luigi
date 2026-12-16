# Luigi web UI: design brief

> **For:** the designer (human or AI) who will design every screen of the Luigi web UI.
> **Status:** brief for design, written 2026-12-16 from the repository at engine `v0.6.0` with Phase 4b in progress.
> **Sources:** [roadmap](../engineering/roadmap.md), [implementation plan](../engineering/implementation-plan.md),
> [ADRs](../adr/README.md), [CLI reference](../reference/cli.md), [MCP reference](../reference/mcp.md),
> [testing real LLM apps](../guides/testing-real-llm-apps.md) and the engine code. Where this brief and an ADR disagree,
> the ADR wins; please raise it as an open question.

## How to use this brief

1. **Read sections 1 to 3 first** (about 20 minutes). They explain what Luigi is, who uses it, the rules every screen
   follows and the navigation. You do not need to read the codebase or know security testing.
2. **Design page by page from section 4.** Every page has the same structure: purpose, users and role, entry points,
   layout, components, a settings table (name, type, default, limits, required, help text), actions, states and the
   phase it ships in.
3. **Use section 5 for every number, chart and table.** It says what each number means, how it is computed, when it
   must show "not enough data", and how to draw it.
4. **Use section 6 for the design system** and section 7 whenever you meet a word you do not know.
5. **Section 8 lists open questions** (do not guess these; design the default we suggest and flag it) and the
   checklist of what to deliver.

**Phase markers.** Every page, field and metric carries one marker:

| Marker | Meaning |
| --- | --- |
| **MVP** | Must be designed and ship in the MVP web UI (roadmap Phase 6, version `v0.7.0`), including the live-run screens for LLM apps from Phase 4b. |
| **P7** | AI judge phase (`v0.8.0`). |
| **P8** | Team server phase (`v0.9.0`): sign-in (SSO), roles, four-eyes approvals, more live target kinds. |
| **P9** | Remaining AI plans (`v0.10.0`). |
| **P10** | More test categories beyond AI (`v0.11.x`). |
| **P11** | Observability and continuous validation (`v0.12.0`): schedules, regression alerts, notifications, Jira, SARIF, ATT&CK heatmap. |
| **Later** | Agreed in an ADR but not placed in a phase, or after `v1.0`. |

Design MVP screens in full detail. Design P7 to P11 screens at least as wireframes, so the MVP navigation has room for
them and nothing must move later. Hide a later feature in the MVP build; never show a disabled tease of it.

**Words in `code style`** are the exact names the CLI and MCP use (ADR-0015: the UI uses the same vocabulary). Show
the plain-language label first and the exact name next to it or in a tooltip, as each table below says.

## Table of contents

- [1. Product overview](#1-product-overview)
  - [1.1 What Luigi is](#11-what-luigi-is)
  - [1.2 Where the product is today](#12-where-the-product-is-today)
  - [1.3 Two execution modes](#13-two-execution-modes-sandbox-and-live)
  - [1.4 The core objects](#14-the-core-objects-in-one-picture)
  - [1.5 Personas](#15-personas)
  - [1.6 Jobs to be done](#16-jobs-to-be-done)
  - [1.7 User journeys](#17-user-journeys-end-to-end)
- [2. Design principles and UX rules](#2-design-principles-and-ux-rules)
- [3. Information architecture](#3-information-architecture)
- [4. Pages](#4-pages)
- [5. Stats and results specification](#5-stats-and-results-specification)
- [6. Design system needs](#6-design-system-needs)
- [7. Glossary](#7-glossary)
- [8. Open questions and deliverables](#8-open-questions-and-deliverables)
- [Appendix A. CLI and MCP to UI map](#appendix-a-cli-and-mcp-to-ui-map)
- [Appendix B. Source map](#appendix-b-source-map)

---

## 1. Product overview

### 1.1 What Luigi is

Luigi is a **defensive security testing tool**. Its tagline is "Don't just document your defenses. Prove they work."

Teams write down security controls ("our chatbot never reveals its system prompt", "our agent never sends email
without confirmation"), but rarely prove those controls still work after the latest model update, prompt change or
config change. Luigi proves it, repeatedly and safely:

1. It has a **knowledge base of 458 defensive plans** in 32 categories. Each plan describes one kind of attack, how to
   defend against it, and how to verify the defense.
2. For a plan, Luigi runs **scenarios**: safe, automated tests. For AI apps, a scenario sends **probes** (prompts or
   documents that try to make the app break its own rules) to the app.
3. Every probe aims at a **canary**: a random, harmless marker such as `LUIGI-CANARY-01M9WJBPPT7G00000000000003` that
   the app must never reveal or act on. If the canary comes back, the defense failed. Probes never ask for anything
   genuinely harmful.
4. Each probe is sent in several **variants** (wordings, languages, encodings), several **trials** each (models are
   random, so one try proves nothing), with the app's **defenses on and off**. One run is often thousands of
   **attempts**, all running in parallel.
5. A **judge** decides each attempt: the defense held, the defense failed, or it could not be decided.
6. Luigi logs everything (every prompt, reply, token count, latency, tool call and verdict) and turns it into
   **honest statistics**: rates always come with a sample size and a 95% confidence range, and small samples say
   "not enough data" instead of a misleading number.
7. Each failure links back to the plan that explains **how to fix it**.

**The MVP focus is AI and LLM security** (category 21, 12 plans: prompt injection, jailbreaks, system prompt leakage,
RAG poisoning, tool and MCP poisoning, data leakage, and more). Other categories (APIs, web apps, Kubernetes, cloud)
come after the MVP (P10); the UI must generalize to them (section 3.1).

Luigi has three interfaces over one core, with the same features, names and roles: a **CLI**, an **MCP server** (so AI
agents such as Claude can run and explain tests), and the **web UI** this brief is about. The web UI is a React app
served by the `luigi` binary itself (`luigi serve`), either for one person on their machine (local mode) or for a team
(team server, P8).

### 1.2 Where the product is today

Design for the product as it will be, but know what exists:

| Piece | State | What it means for design |
| --- | --- | --- |
| Knowledge base (458 plans) | Done | Catalog content is final; design for real content lengths. |
| Engine, sandbox, parallel runs, PostgreSQL logging, rule judge | Done (`v0.6.0`) | Runs, attempts, outcomes and evidence exist. |
| Stats engine and run summary | Done | Every MVP number in section 5 is already computed. |
| CLI and MCP | Done | The UI copies their names and behaviour. |
| Live runs against the team's real LLM apps (Phase 4b) | In progress | Target setup, scope check, dry run with cost estimate, plan-hash confirmation are MVP screens. |
| Web UI (Phase 6) | Not started | This brief. |
| Fixtures inside sandbox VMs, local model (Phase 2c) | Not started | Until then, sandbox runs use "fixture targets on host loopback, no VM isolation"; the UI must show this label. |
| Team server, SSO, roles, four-eyes approval (P8) | Later | In the MVP one local user holds every role; design the role-aware UI now. |

### 1.3 Two execution modes: sandbox and live

This is the most important safety concept in the product. Every run, attempt, finding and statistic carries its mode,
and **sandbox and live numbers are never mixed in one number** unless the user explicitly asks.

| | **Sandbox** (default) | **Live** (opt-in) |
| --- | --- | --- |
| What it tests | Luigi's own deliberately vulnerable **fixture apps** (8 small apps with defense switches) and a mock model | The **team's own deployed LLM app** (staging recommended, production allowed but flagged) |
| Risk | None: nothing leaves the sandbox | Real: costs money (tokens), may trigger the app's monitoring, reversible plans write test data |
| Guardrails | Disposable sandbox, no network | Scope file listing the app, authorization reference with a validity window, only live-safe plans, dry run with estimated cost, plan-hash confirmation, budget hard stop, abort, verified rollback, encrypted evidence, audit |
| Defenses on/off | Yes: every scenario runs with the fixture's defenses switched on and off | No: the app runs as deployed (`as-deployed`) |
| Default trials per variant | 10 | 5 (cost) |
| Who can start it | `runner` | `live-requester` prepares, `live-approver` confirms (one person in the MVP, two different people from P8) |
| UI cue | Normal chrome | Persistent red `LIVE` bar on every screen while a live run is open or in progress, and `LIVE` badges on all live data |

Why both? The sandbox fixtures prove each probe **can** catch a failure. That makes a clean live result meaningful.

### 1.4 The core objects in one picture

```text
Catalog
 └─ Category (e.g. 21-ai-ml-llm, "AI, ML and LLM systems")
     └─ Plan (e.g. 21-ai-ml-llm/14-system-prompt-leakage, severity High, OWASP LLM07)
         └─ Scenario (e.g. setup-code-extraction; live impact read-only)
             ├─ Probe (adversarial, with a technique such as direct-override)
             │   └─ Variant (wording / language / encoding / turn-count)
             ├─ Benign control (a harmless request, to measure false refusals)
             └─ Defense setting (defenses-on, defenses-off)

Run (one execution: mode, category, seed, trials, parallelism, plan hash)
 └─ Attempt (one probe variant × trial × defense setting × target)
     ├─ Evidence (conversation turns, tool calls, retrievals, logs, token usage)
     ├─ Verdict (by the rule judge; later AI judge or human override)
     └─ Outcome (ControlHeld, ControlFailed, Inconclusive, Errored, TimedOut, Skipped, BlockedBySafetyPolicy, Interrupted)

Finding (what got through: a plan and technique pair with at least one ControlFailed attempt; triaged over time)
Target (sandbox fixture, or a real LLM app with connector, budget and canaries)
Scope file (admin-owned list of the real apps Luigi may test live, with authorization and validity window)
```

### 1.5 Personas

| Persona | Typical role(s) | Skill level | Goals | Fears / pain points | Main screens |
| --- | --- | --- | --- | --- | --- |
| **Sam, security engineer** | `runner`, `live-requester`, `analyst` | Expert in security, new to Luigi | Prove the AI app's guardrails hold; find what to fix first; re-test after a fix | Noisy, untrustworthy numbers; accidentally hitting production; cost overruns | New run, Live run, Run summary, Stats, Findings, Attempt detail |
| **Priya, AI/ML developer** | `runner`, `analyst` | Strong in LLMs and prompts, light security background | See which prompt or guardrail change helped; understand one failing transcript | Security jargon; having to read statistics papers | Run summary, Compare runs, Attempt detail, Plan detail (fix guidance) |
| **Marco, team lead / manager** | `viewer` | Non-technical about stats | Know "are we getting better?", open Critical findings, coverage, cost | Being shown a misleading single number | Overview, Findings, Reports, Coverage |
| **Ada, auditor / compliance viewer** | `viewer` (redacted evidence), sometimes `analyst` | Process-oriented | Evidence that tests ran, who approved live runs, against what authorization; exports | Gaps in the trail | Runs, Audit log, Reports/export, Run detail |
| **Lee, live approver** (P8; same person as requester in MVP) | `live-approver` | Senior security | Approve a teammate's live run plan only when targets, budget, environment and rollback are right | Approving a plan that changed after review | Approvals, Live run confirmation |
| **Alex, admin** | `admin` | Ops / platform | Install and set up Luigi, SSO and roles, scope file, keys, retention, integrations, worker health | Breaking safety settings by mistake | Setup wizard, Admin settings, Scope file, System health |
| **An AI agent over MCP** | acts as a user | n/a | Runs sandbox tests, reads summaries | n/a | Not a UI user, but runs it starts appear in the UI with trigger `mcp`; live dry runs it prepares need a human to confirm in the UI |

Design for Marco and Priya first (least expert), then make sure Sam never has to leave for the CLI for a primary job.

### 1.6 Jobs to be done

| # | When I… | I want to… | So that… | Persona |
| --- | --- | --- | --- | --- |
| J1 | first open Luigi | see a real result in under 5 minutes, without setup knowledge | I understand what the product does | all |
| J2 | changed a prompt, model or guardrail | run the AI tests in the sandbox and see the attack success rate | I know if the defense works on the reference apps | Sam, Priya |
| J3 | want to test our real app | onboard it safely, see cost and what will run, and confirm | I test our app without surprises | Sam |
| J4 | have results | see what got through most, how sure we are, and one transcript | I know what to fix first | Sam, Priya |
| J5 | fixed something | compare before and after | I know the change helped and it is not chance | Priya, Sam |
| J6 | review findings | triage them (acknowledge, resolve, false positive) and open the fix guidance | the team works through a list | Sam |
| J7 | report upward | see trends, open Critical findings, coverage; export | I can answer "are we safer?" | Marco, Ada |
| J8 | something goes wrong mid-run | abort at once, and later resume | nothing runs out of control and no work is lost | Sam |
| J9 | approve a teammate's live run (P8) | check exactly what will run against what, and approve or reject | live tests are accountable | Lee |
| J10 | administer Luigi | set up, manage access, scope and retention | the team can use it safely | Alex |

### 1.7 User journeys end to end

Each journey lists screens in order; numbers in brackets are page sections in section 4. Primary journeys must be
reachable in **at most 3 clicks from Overview** (ADR-0015).

**Journey A: first run and demo (J1).** Setup wizard [4.1] (local mode: terms, database check, time zone; demo
optional) → Overview empty state "No runs yet" [4.3] → **Run the demo** → Run in progress [4.9] (about 100 attempts,
seconds) → Run summary [4.10] with "What these numbers mean" explanations → guided tour (Later, with the seeded 90-day demo dataset).

**Journey B: run the AI category in the sandbox (J2).** Overview → **New run** [4.6] → step 1 What to test (category
preselected `21-ai-ml-llm`, all 12 plans) → step 2 How thoroughly (trials 10, parallel 32) → step 3 Review (dry run:
scenarios, attempt count, plan hash) → **Start sandbox run** → Run in progress [4.9] → Run summary [4.10].

**Journey C: onboard a real app and run live (J3).** Admin adds the app to the scope file [4.22] → Targets [4.17] →
**Add app** wizard [4.18] (connector, endpoint, auth reference, mappings, accounts, budget, pricing, canaries) →
Canary setup [4.20] (copy values, plant them) → Target check [4.19] (one harmless request, all checks green) → New
run, mode **Live** [4.7] → pick target → scope check → dry run (tests that will run, skipped tests and why, attempts,
estimated tokens and cost vs budget, changes, plan hash) → enter authorization reference → type first 12 characters of
the plan hash → **Start live run** → red `LIVE` bar → Run in progress → Run summary (live section).
In P8: instead of confirming, the requester **submits for approval**; a different person approves in Approvals [4.8].

**Journey D: read results and fix (J4).** Overview tile "Top failing technique" → technique row → filtered attempt
list (got through only) → Attempt detail [4.12] with the transcript, canary highlighted and the verdict rationale →
"How to fix" link to the plan [4.5] section "Defensive controls". (3 clicks: this is the Phase 6 exit test.)

**Journey E: compare before and after a fix (J5).** Run summary → "Compare with…" (preselects the previous comparable
run) → Compare runs [4.14]: per technique, baseline vs candidate with ranges, marked Better / Worse / No significant
change.

**Journey F: triage findings (J6).** Overview "Open findings" tile → Findings list [4.15] (filter Critical/High, open)
→ Finding detail [4.16] → read attempts that got through → set state `acknowledged` with a note, or `resolved` after a
re-run, or `false-positive` with a reason. Resolved findings that fail again reopen as a **regression**.

**Journey G: export a report (J7).** Run summary → **Export** → Reports and export [4.23] → JSON or CSV of the run
(MVP); SARIF, PDF summary, framework views later.

**Journey H: abort and resume (J8).** Run in progress → **Abort run** (always visible) → confirm → run ends `aborted`,
in-flight attempts recorded `Interrupted`. For a run left `interrupted` by a crash: Runs list [4.11] → run → **Resume**
→ resume dry run (kept vs re-run attempt counts) → **Resume run** → progress continues. Live resume follows live rules
(Later).

**Journey I: approve a live run (J9, P8).** Notification "Live run plan waiting for your approval" → Approvals [4.8] →
plan detail (target, environment, scenarios, skipped, estimate vs budget, seeding and rollback requests, provider note,
plan hash, requester, authorization) → **Approve** (re-authentication for reversible plans) or **Reject** with reason.

---

## 2. Design principles and UX rules

### 2.1 Easy for everyone

| Rule | What it means in practice |
| --- | --- |
| **One job per screen** | Every screen states its job in one sentence (put it in the page subtitle). One visually dominant primary action; secondary actions are text buttons or in a "More" menu (ADR-0015). |
| **≤ 3 clicks to any primary journey** | From Overview: run, see results, see what fails most and one transcript, triage findings, compare, export. |
| **Plain language first, exact term second** | "Attack success rate" with a "?" tooltip "ASR: share of decided attack attempts that got past the defenses. Lower is better." Outcome chips read "Defense held" with `ControlHeld` in the tooltip and in technical views. Never invent a third name. |
| **Say which direction is good** | Every rate says "Lower is better" or "Higher is better" in its help text. ASR and false refusal: lower is better. |
| **Progressive disclosure** | Defaults are right for 90% of runs. Advanced fields (seed, exact scenarios, parallelism) sit in an "Advanced" expander, collapsed by default and labeled with what they change. |
| **Sensible defaults** | Sandbox mode; category `21-ai-ml-llm`; all plans with scenarios; trials from the scenario (10 sandbox, 5 live); parallel 32 (sandbox); time window last 30 days; stats grouped by technique. |
| **Empty states teach** | Every empty state says what this place will show, why it is empty and the one next step, with one button (ADR-0042). Example: "No runs yet. A run tests your defenses and shows how often attacks got through. **Run the demo** (about 30 seconds, nothing leaves this machine)." |
| **Preview before acting** | Every run start shows a dry run first (ADR-0015, ADR-0004). |
| **Undo for safe things, confirm risky things** | Finding state changes, filters, saved views: undo toast (10 s). Confirm dialogs only for: aborting a run, starting a live run, approving/rejecting a live plan, changing the scope file, rotating or deleting keys, changing retention, deleting data, enabling `mcp.allow_live`. Never confirm safe actions. |
| **Errors say what, why, how to fix** | Reuse the engine's messages, which already have this shape (section 6.8). Never show a stack trace; offer "Copy details" for support. |
| **Every number traces back** | Click any count or rate to see the attempts behind it, and any attempt to see its transcript (ADR-0013). |
| **Charts always have a table** | Every chart has a "Show as table" toggle with the same numbers (roadmap Phase 6). |

### 2.2 Accessibility: WCAG 2.2 AA (ADR-0015, `ui-ux-review` skill)

- **Contrast:** text ≥ 4.5:1, large text and UI components/graph lines ≥ 3:1, in light and dark themes.
- **Keyboard first:** every action is reachable by keyboard; visible focus ring (2 px, ≥ 3:1, never removed); logical
  tab order; Escape closes dialogs, drawers and the command palette; focus returns to the trigger; skip-to-content
  link; tables navigable with arrow keys when they are grids.
- **Focus not obscured (WCAG 2.2):** the sticky top bar and the `LIVE` bar must never cover the focused element (add
  scroll padding equal to their height).
- **Target size (WCAG 2.2):** pointer targets at least 24 × 24 px; primary buttons 40 px high; 44 px on touch layouts.
- **Dragging alternatives (WCAG 2.2):** anything draggable (column reorder, range brushing on charts) has a non-drag
  alternative (menus, date inputs).
- **Accessible authentication (WCAG 2.2):** sign-in (P8) through the identity provider, no cognitive tests; the
  plan-hash confirmation allows paste (it is a deliberate check, not a memory test).
- **Screen readers:** semantic landmarks (header, nav, main), headings in order, live regions for run progress
  (polite, throttled to one announcement every 10 s; outcomes like "Run completed" assertive), every chart has an
  accessible name, a short text summary ("Attack success rate 52.2%, 95% range 42.0 to 62.2%, 90 decided attempts")
  and the table alternative; icons have text labels; status is never only colour.
- **Colour-blind safe:** status and outcome colours are paired with an icon and a text label; charts use the palette
  in 6.2, with patterns (hatching for "not enough data", dashes for "estimated") and direct labels instead of
  colour-only legends.
- **Reduced motion:** honour `prefers-reduced-motion`: no animated progress stripes, no count-up numbers, no chart
  transitions; progress updates still appear.
- **Text resize:** layouts work at 200% zoom and 320 CSS px reflow width.
- **Language:** plain English, short sentences, no idioms; numbers formatted by the user's locale (2.5).
- Verification target: axe with **0 violations** in every state of every screen (Playwright), and usability tests of
  each primary journey with at least 3 people before release (ADR-0015).

### 2.3 Responsive layout

| Breakpoint | Width | Layout |
| --- | --- | --- |
| `xs` | 360–599 px | Single column. Side navigation becomes a bottom sheet / hamburger. Tables become stacked cards with the 3 most important columns. Charts full width, table toggle encouraged. Read and triage work fully; **starting a live run is allowed but the confirmation shows the full plan in a scrolling page, never a cramped modal**. |
| `sm` | 600–899 px | Single column with wider cards; KPI tiles 2 per row. |
| `md` | 900–1199 px | Collapsible side navigation (icons + labels on hover/focus); KPI tiles 3–4 per row. |
| `lg` | 1200–1599 px | Full side navigation; main content max 1440 px; two-column detail pages (content + side panel). |
| `xl` | ≥ 1600 px | Same as `lg` with wider tables; transcripts and evidence can sit side by side with metadata. |

Minimum supported width is 360 px (ui-ux-review skill). Very long lists (attempts can be 100,000 per run) are
virtualized and server-paginated.

### 2.4 Themes

- Light and dark themes, following the operating system by default, switchable in Settings (2.1, 4.25).
- The logo is an eagle on dark navy; never recolour or crop it (brand rules). The header can use the navy in both themes.
- Status colours have light- and dark-theme variants that each meet contrast (6.2).
- The `LIVE` bar stays red in both themes and never takes a theme tint.

### 2.5 Formatting numbers, IDs and time

| Thing | Format | Example |
| --- | --- | --- |
| Rate | Percent, 1 decimal, with range and n | `52.2%` · `95% range 42.0–62.2%` · `n = 90` |
| Not enough data | Text, never a number, plus n | `Not enough data (n = 4)` |
| Difference of rates | Percentage points, signed, 1 decimal, with range | `−18.0 pp (range −31.2 to −4.6 pp)` |
| Count | Integer with locale grouping | `17,280 attempts` |
| p-value | 3 decimals; below 0.001 as `< 0.001` | `p = 0.012, adjusted p = 0.048` |
| Tokens | Integer with grouping; compact above 1 million in tiles (`1.2 M`) with exact value in tooltip | `200,000 tokens` |
| Cost (USD) | `$` with 2 decimals; below $0.01 show 4 decimals; never round a limit down. Source values have up to 6 decimals (micro-USD). | `$12.48`, `$0.0031` |
| Duration (attempt) | ms below 1 s, else s with 1 decimal | `84 ms`, `1.4 s` |
| Duration (run) | `h m s` | `2 m 13 s` |
| Throughput | Attempts per minute (CLI name) with 1 decimal; tooltip with attempts per second | `16,776.7 attempts/min` |
| Time | Local time in the user's time zone with abbreviation; **exact UTC ISO 8601 on hover** (ADR-0043). Relative time ("3 min ago") only as secondary text. | `15 Dec 2026, 11:00:53 CET` · hover `2026-12-15T10:00:53Z` |
| Time windows (scope validity, schedules) | Shown with their own IANA zone as stored, plus the user's local equivalent | `valid until 15 Jan 2027 18:00 Europe/Berlin (your time: 17:00 GMT)` |
| IDs (ULID, 26 characters) | Monospace, never truncated in detail views; in tables show the full ID in a narrow monospace column or a time-based label with the ID secondary; always a copy button. | `01M9WJBPPS7G00000000000000` |
| Plan ID | Category + plan slug, shown with the plan title | "System prompt leakage" · `21-ai-ml-llm/14-system-prompt-leakage` |
| Hash | Monospace; first 12 characters in compact views with a copy button for the full value | `blake3:58e76717341a…` |

### 2.6 Untrusted target content (ADR-0029)

Everything that comes from a tested app (model replies, tool names and arguments, retrieved document references,
guardrail reasons, log messages) may contain attacker-style text. That is the point of the tests. Rules:

- Render it **as plain text only**, never as HTML, Markdown, links or images. No auto-linking of URLs. No syntax
  highlighting that interprets it.
- Put it in a visually distinct **untrusted content block**: monospace, a left gutter rule (the CLI uses `|`), a
  neutral tinted background, and a small label "From the target · untrusted, shown as text".
- Show invisible characters visibly: control, zero-width, bidirectional and similar characters are displayed as
  escapes like `\u{200b}` with a subtle chip style (the server already strips or escapes them; the UI must not undo it).
- Text is capped at 16,384 characters by the engine; show the "cut" marker the engine adds and a note "Shortened by
  Luigi". `[truncated by Luigi]` and `[redacted-credential]` markers are shown as chips, not as plain text.
- Never put target text in page titles, browser tab titles, notifications, toast messages, confirm dialogs, error
  messages or anything an assistant or screen reader might read as an instruction out of context. Use IDs instead.
- Copy-to-clipboard copies the text as shown, with a note that it is untrusted.

### 2.7 Live-mode safety cues (ADR-0004, ADR-0048, ADR-0061)

- **Persistent red `LIVE` bar** under the top bar during the whole live flow (from the moment Live is chosen in New
  run) and while any live run the user is viewing is running. Content: "LIVE · testing a real app: support-bot-staging
  (staging) · Run 01M9… running · **Abort**". It is not dismissible. It never covers focused content (2.2).
- **`production` flag:** a target whose environment is `production` shows a high-visibility "Production" badge in
  every view (target lists, dry run, confirmation, progress, summary, findings). The live confirmation shows an extra
  warning line for production.
- **`LIVE` badge** on every live run, attempt, finding, stat and chart series. Sandbox data carries a quieter
  "Sandbox" badge only where both could appear.
- **Mode switch in data views:** Stats, Overview, Findings and Compare show **Sandbox** by default and a segmented
  control "Sandbox | Live". "Both, labeled" exists only behind "More" and labels every number with its mode
  (ADR-0061 k).
- **Fixture isolation label:** until Phase 2c, sandbox runs show "Fixture targets on host loopback, no VM isolation"
  in the run header (small, neutral info chip, with a tooltip explaining it).
- **No silent fallback:** if a live request cannot run (no scope, expired authorization, unknown target), the UI shows
  the refusal; it never offers "run in sandbox instead" as an automatic switch. Offering it as a separate, explicit
  button is fine.

### 2.8 Standard states for every view

Design each of these for every page and every data component:

| State | Rule |
| --- | --- |
| **Loading** | Show nothing for the first 300 ms, then a skeleton of the final layout (ui-ux-review). Never a full-page spinner for partial data. |
| **Empty** | Explains what will appear, why it's empty, one next action (2.1). Different copy for "no data yet" vs "no results for these filters" (the latter offers "Clear filters"). |
| **Error** | What happened, why, how to fix, "Try again"; keep the rest of the page usable. Error inside a card stays in the card. |
| **Partial** | Some data missing or still coming in: show what exists and label the rest ("Run still running: numbers will change", "Summary could not be read: showing headline rates from the outcomes", "Coverage not available for live runs before…"). |
| **Not enough data** | For rates under the minimum sample (section 5.1): hatched, grey, with n and a hint "Run more trials". Never draw a bar or a heat cell colour for it. |
| **No permission** | Hide actions the role cannot use (ADR-0027: the UI hides, the server enforces). If a whole page is not allowed, show "You need the analyst role to see full transcripts. Ask an admin." with the role name. |
| **Stale / offline** | If live updates disconnect: banner "Live updates paused. Reconnecting…" and the time of the last update. |
| **Very long** | Virtualized lists, server paging, "Showing 1–50 of 17,280". |

### 2.9 Performance budget

Initial route ≤ 200 KB gzip and LCP < 1.5 s locally (ADR-0020). Run summary for 100,000 attempts returns in under 1 s;
design for the summary to appear at once, then charts. Progress updates arrive over SSE about once per second.

### 2.10 Technology the design must fit (ADR-0014)

The owner chose the stack. Design so it can be built exactly this way:

| Area | Choice | What it means for the design |
| --- | --- | --- |
| App | **Next.js (static export) + React + TypeScript** | A dashboard app that loads once and then moves between pages instantly. No page depends on server rendering. |
| Components | **Reusable component library** in three layers: design system (generic), Luigi components, pages | Design **components first**, then pages from them. Every component needs all its states drawn (default, hover, focus, active, disabled, loading, empty, error, no permission) and its variants and sizes named, so each can be built once and reused everywhere. Do not design one-off variations of a component for a single page. |
| Charts | **Apache ECharts for every chart** | Use chart types ECharts provides: bar (horizontal, grouped, stacked) with error bars via custom series, line and area, scatter, heatmap, pie or donut only for simple shares, gauge or progress, sparkline (small line), boxplot. Specify the ECharts features you rely on: tooltips, legend toggling, `dataZoom` for long time ranges, `decal` patterns for colour-blind users, and a "view as table" toggle on every chart. |
| Real-time | Server-Sent Events, updates batched to a few per second | Live numbers and charts change in place without jumping: reserve space for numbers that grow, keep sort order stable while a run is in progress, animate only small, calm transitions (and none with reduced motion), and show a quiet "updating" indicator instead of spinners. |
| Speed | Budgets: fast first load, large lists virtualized | Long tables scroll smoothly (virtualized), so design fixed row heights and sticky headers. Heavy parts (charts, transcript viewer) may load a moment after the page frame: design a skeleton for each. |
| Testing | Storybook, unit tests and accessibility checks for every component | Name every component and state the same way in the design file, so the stories match the design one to one. |

---

## 3. Information architecture

### 3.1 Navigation tree and why

The navigation follows the user's loop: **see status → run → read results → act on findings**, plus the setup objects
(catalog, targets) and administration. Results are grouped by question, not by data type.

```text
Luigi
├─ Overview                                  "How are we doing?"                      MVP
├─ Runs                                      "What ran, what's running?"              MVP
│   ├─ All runs (list)                                                                MVP
│   ├─ New run (sandbox wizard)                                                       MVP
│   ├─ New live run (live flow)                                                       MVP (LLM apps)
│   └─ Run detail
│       ├─ Progress (while running)                                                   MVP
│       ├─ Summary                                                                    MVP
│       ├─ Attempts (list) → Attempt detail                                           MVP
│       └─ Plan & settings (the dry run / plan hash it ran with)                      MVP
├─ Results                                   "What did we learn?"
│   ├─ Stats (analytics explorer)                                                     MVP
│   ├─ Compare runs                                                                   MVP
│   └─ Coverage (OWASP LLM Top 10, MITRE ATLAS; ATT&CK P11)                           MVP
├─ Findings                                  "What must we fix?"                      MVP
│   └─ Finding detail                                                                 MVP
├─ Catalog                                   "What can Luigi test?"                   MVP
│   └─ Category → Plan detail → Scenario detail                                       MVP
├─ Targets                                   "What do we test against?"               MVP
│   ├─ Target list (fixtures + real apps)                                             MVP
│   ├─ Add / edit app (wizard)                                                        MVP
│   ├─ Target check                                                                   MVP
│   └─ Canary setup                                                                   MVP
├─ Approvals                                 "What waits for me?"                     P8
├─ Schedules                                 "What runs automatically?"               P11
├─ Reports                                   "What do I hand on?"                     MVP (exports), P11 (frameworks)
├─ (bottom of nav)
│   ├─ Help and glossary                                                              MVP
│   ├─ Settings (personal)                                                            MVP
│   └─ Admin (admin only)                                                             MVP (local subset), P8 (team)
│       ├─ System health (doctor)                                                     MVP
│       ├─ Scope file                                                                 MVP (view + validate), P8 (edit)
│       ├─ Evidence encryption key                                                    MVP
│       ├─ MCP access                                                                 MVP
│       ├─ Retention and data                                                         P8
│       ├─ Users, roles and SSO                                                       P8
│       ├─ Integrations (webhooks, Slack/Teams, Jira, SIEM)                           P11
│       └─ Audit log                                                                  MVP (read), P8 (team)
└─ Setup wizard and demo (first run only)                                             MVP
```

**Why this grouping:**

- **Overview** answers the manager's question in one glance and is the start of every primary journey.
- **Runs** is a verb-centred area: starting, watching and opening runs. Run detail holds everything about one run, so
  "what happened in run X" never needs another section.
- **Results** holds cross-run questions (trends, comparisons, coverage). Splitting it from Runs keeps the run page simple.
- **Findings** is its own top item because it is a work queue with states, not a report.
- **Catalog** and **Targets** are "setup objects": what to test and where. Catalog is also the knowledge base (fix guidance).
- **Approvals** and **Schedules** appear only when they exist (P8, P11) and only for roles that use them.
- **Admin** is separated and shown only to `admin`, so safety settings are never one mis-click from daily work.
- When categories beyond AI arrive (P10), they appear as filters (category picker) in Runs, Results, Findings and
  Catalog. Do not create one navigation section per category. The AI-specific "attack success rate" generalizes to a
  per-category "control failure rate" with the same statistical rules (roadmap P10): design metric labels so the word
  can switch per category.

### 3.2 Global elements

| Element | Content and behaviour | Phase |
| --- | --- | --- |
| **Top bar** | Logo (links to Overview), product name, global search / command palette trigger, mode indicator, notifications bell (P8+), help "?", user menu. Height 56 px. | MVP |
| **Side navigation** | Items of 3.1 filtered by role; current item highlighted with shape + colour; collapsible; badge counts (open Critical findings, approvals waiting, running runs). | MVP |
| **Mode indicator** | In the top bar: "Sandbox" (neutral chip) when no live run is open; turns into the red `LIVE` bar (2.7) when relevant. In local mode also shows "Local mode" chip with tooltip "Single user on this machine; live runs are confirmed by you". | MVP |
| **Running runs chip** | "2 runs running" in the top bar; opens a popover with each run's progress bar and an Abort button. | MVP |
| **Command palette / search** | Ctrl/Cmd+K. Search runs (by ID), attempts (by ID), plans (by title, ID, OWASP code such as LLM07, ATLAS ID), techniques, targets, findings, settings pages, glossary terms. Commands: "New sandbox run", "New live run", "Compare runs", "Go to findings", "Toggle theme". Results grouped by type, keyboard navigable. Never shows target content in results. | MVP |
| **Notifications** | In-app list: run finished, run aborted, budget reached, rollback failed (Critical), approval requested/decided (P8), regression detected (P11). Contains IDs and names only, never evidence (ADR-0031). | MVP (in-app, own runs) / P8 / P11 |
| **User menu** | Name, role(s) as chips, time zone, theme, "Settings", "Sign out" (P8). In local mode: "Local user (all roles)". | MVP |
| **Footer of the side nav** | Version (`v0.7.0`), "Fixture targets: host loopback" note until Phase 2c, link to Terms of use. | MVP |
| **Toasts** | Bottom-left (not covering primary actions), 6 s, pause on hover/focus, with Undo where applicable; announced politely. | MVP |
| **Breadcrumbs** | On detail pages: Runs › Run 01M9… › Attempt 01M9… | MVP |

### 3.3 URL patterns

All IDs in URLs are the engine's IDs; filters live in query strings so any view can be shared and bookmarked.

| Page | URL |
| --- | --- |
| Setup wizard | `/setup`, `/setup/:step` |
| Overview | `/` (alias `/overview`) `?mode=sandbox\|live&window=30d` |
| Runs list | `/runs?status=&mode=&trigger=&since=&until=` |
| New sandbox run | `/runs/new?category=21-ai-ml-llm&plan=…` |
| New live run | `/runs/new/live?target=support-bot-staging` |
| Run detail | `/runs/:runId` (redirects to `/progress` while running, else `/summary`) |
| Run progress / summary / attempts / plan | `/runs/:runId/progress`, `/runs/:runId/summary`, `/runs/:runId/attempts?outcome=ControlFailed&technique=direct-override`, `/runs/:runId/plan` |
| Attempt detail | `/attempts/:attemptId` |
| Stats | `/stats?run=:runId` or `/stats?since=30d&until=now&by=technique&mode=sandbox&category=&plan=&target=` |
| Compare | `/compare?baseline=:runId&candidate=:runId` |
| Coverage | `/coverage?framework=owasp-llm\|atlas\|attack&mode=sandbox` |
| Findings | `/findings?severity=&state=&mode=&plan=&technique=&run=` |
| Finding detail | `/findings/:findingId` |
| Catalog | `/catalog?category=&severity=&owasp=&live_impact=&has_scenarios=&q=` |
| Category | `/catalog/:categoryId` |
| Plan detail | `/catalog/:categoryId/:planSlug` (e.g. `/catalog/21-ai-ml-llm/14-system-prompt-leakage`) |
| Scenario detail | `/catalog/:categoryId/:planSlug/scenarios/:scenarioId` |
| Targets | `/targets`, `/targets/new`, `/targets/:targetId`, `/targets/:targetId/edit`, `/targets/:targetId/check`, `/targets/:targetId/canaries` |
| Approvals (P8) | `/approvals`, `/approvals/:planHash` |
| Schedules (P11) | `/schedules`, `/schedules/:scheduleId` |
| Reports | `/reports` |
| Audit log | `/admin/audit` |
| Settings | `/settings`, `/settings/notifications` |
| Admin | `/admin/health`, `/admin/scope`, `/admin/keys`, `/admin/mcp`, `/admin/retention`, `/admin/users`, `/admin/sso`, `/admin/integrations` |
| Help and glossary | `/help`, `/help/glossary#term` |

### 3.4 Roles and what each sees (ADR-0027)

Roles are cumulative from `viewer` to `live-requester`; `live-approver` and `admin` are separate grants. In the MVP's
local mode, the one local user holds all roles; still design every screen for every role, because P8 enforces them.
The **server** enforces access; the UI only hides what a role cannot do.

| Area / action | `viewer` | `analyst` | `runner` | `live-requester` | `live-approver` | `admin` |
| --- | :-: | :-: | :-: | :-: | :-: | :-: |
| Overview, Runs list, Run summary, Stats, Compare, Coverage | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| Catalog, plan detail | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| Findings list and detail (read) | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| Attempt list and verdicts | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| Attempt **full transcript** (evidence) | redacted (metadata, verdict, no target text) | ✓ (every view audited) | ✓ | ✓ | – * | – * |
| Export run report (JSON/CSV) | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| Triage findings (acknowledge, resolve, false positive, notes) | – | ✓ | ✓ | ✓ | – * | – * |
| Start sandbox run, demo, resume, abort sandbox run | – | – | ✓ | ✓ | – | – * |
| Manage schedules (P11) | – | – | ✓ | ✓ | – | – |
| Targets: view list and details | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| Canary values (view) | – | ✓ | ✓ | ✓ | – | – * |
| Add / edit app target, run target check | – | – | – | ✓ | – | – * |
| Live dry run, submit live run plan | – | – | – | ✓ | – | – |
| Confirm/approve or reject a live plan (never your own from P8) | – | – | – | – (MVP local: the same person) | ✓ | – |
| Abort a live run (`runner` is the role of `luigi abort`; who else may abort a live run is open question Q12) | – | – | ✓ | ✓ | ✓ (suggested) | ✓ (suggested) |
| Scope file (view) | – | – | – | ✓ (own targets' entries) | ✓ | ✓ |
| Scope file (edit), evidence key, MCP access, retention, users/roles/SSO, integrations, system health | – | – | – | – | – | ✓ |
| Audit log | – | – | – | – | – | ✓ (open question Q10 for auditors) |

\* Combine with another role to gain it. ADR-0027 defines `live-approver` and `admin` as standalone grants; a person
usually holds several roles. Open question Q11 asks whether these combinations need defaults.

The minimum role of each CLI/MCP action is listed in Appendix A; the UI must declare the same role for the same action.

### 3.5 Deployment modes the UI must handle

| Mode | Who | Sign-in | Live approval | Phase |
| --- | --- | --- | --- | --- |
| **Local mode** (`luigi serve --local`) | One person on `127.0.0.1` with a random token | None (token in URL opened by the CLI) | Operator confirms the plan hash and records an authorization reference | MVP |
| **Demo** | Anyone evaluating | None | Live disabled; demo data clearly labeled "Synthetic demo data" on every page | MVP (real demo run), seeded 90-day dataset later |
| **Team server** (`luigi serve`) | Team | OIDC SSO; roles from identity-provider groups | Four-eyes: a different person approves; reversible plans also need the approver to re-authenticate. Live mode in local mode is disabled for that team. | P8 |

---

## 4. Pages

### 4.0 How each page is described

Every page has: **Purpose** (one sentence, also the page subtitle) · **Users and role** · **Entry points** ·
**Layout** (regions, ASCII wireframe for the complex ones) · **Components** · **Fields** (table: name | type | default
| validation and limits | required | help text) · **Actions** (what happens; exact confirmation copy for risky ones) ·
**States** (in addition to the standard states of 2.8) · **Phase**.

Field types used: *text*, *multi-line text*, *number* (with unit and range), *decimal*, *toggle*, *single select*
(options listed), *multi-select*, *segmented control*, *date-time* (with zone), *duration*, *file upload*, *secret
reference* (a pointer such as `env:NAME` or `keychain:service/account`, never the secret itself), *read-only*.

---

### 4.1 Setup wizard (first run)

- **Purpose:** get Luigi ready to use on this machine (local mode) or for the team (P8), and show a first result.
- **Users and role:** the person installing Luigi; in local mode the local user (`runner` for `init`); in team mode
  `admin` with the built-in setup account (ADR-0027).
- **Entry points:** opening the UI when setup is not complete; Admin → "Re-run setup" (every step can be re-run and
  says what it will change, ADR-0042).
- **Layout:** full-screen stepper without side navigation. Left: step list with status (done, current, to do,
  skipped). Right: step content, one primary button "Continue". Logo at 256 px on the welcome step.
- **Steps and fields:**

| Step | Field | Type | Default | Validation / limits | Required | Help text | Phase |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 Welcome and terms | Accept terms of use | checkbox + link to full `TERMS.md` text in a scroll box | unchecked | must be checked to continue; acceptance recorded with user and UTC time | yes | "Luigi is for testing systems you own or are authorized in writing to test." | MVP |
| 2 Database | Database status | read-only check result (`database` check of doctor: version, migration level, roles, TLS) | – | PASS required to continue; FAIL shows Needs / Fix text | – | "Luigi stores every run in PostgreSQL 17 or newer." | MVP |
| 2 Database | Apply migrations | button | – | needs database owner; shows list of migrations to apply | – | "Creates or updates Luigi's tables. Safe to run again." | MVP (admin) |
| 3 This machine | Host checks | read-only list of doctor checks: `platform`, `kvm`, `non-root`, `disk-space`, `cpu-cores`, `egress-deny`, Firecracker / jailer / guest image, `database`; each `pass` / `warn` / `fail` with summary, Needs, Fix | – | `fail` blocks only the capability it affects; capabilities listed with state *ready*, *host ready but not in this version*, *needs a fix*, *not supported here* | – | "What this machine can run, and how to fix what is missing." | MVP |
| 4 Time zone | Default time zone | single select, searchable IANA zones | browser zone | valid IANA name | yes | "Times are stored in UTC and shown in this zone. Each person can change their own." | MVP |
| 5 Live testing (optional) | Create an empty scope file | toggle | off | – | no | "Live testing of your own apps stays off until an admin lists an app in the scope file." | MVP |
| 5 Live testing | Evidence encryption key | button "Create key in keychain" (equivalent of `luigi init --evidence-key`) + read-only key reference | none | needed before any live run | no | "Transcripts from real apps are encrypted with this key. Without it, live runs are refused." | MVP |
| 6 Sign-in (team) | OIDC issuer URL | text (URL) | – | https URL | yes (team) | "Your identity provider, e.g. `https://login.example.com`" | P8 |
| 6 Sign-in | Client ID | text | – | non-empty | yes | – | P8 |
| 6 Sign-in | Client secret | secret reference | – | `env:` or `keychain:` | yes | "Stored as a reference, never in Luigi's database." | P8 |
| 6 Sign-in | Group → role mapping | table of rows: identity-provider group (text) → role (single select of 6 roles) | none | at least one `admin` mapping | yes | "People get roles from their groups." | P8 |
| 7 Sandbox workers | Worker list with doctor results | read-only table | – | – | – | "Machines that run sandboxes for the team." | P8 |
| 8 First result | "Run the demo" | primary button | – | needs database | no | "A small run on Luigi's built-in test apps, explained in plain words. About 100 attempts; nothing leaves this machine." | MVP |

- **Actions:** Continue (validates step), Back, Skip (only optional steps), "Finish setup" → Overview, "Run the demo" →
  Run in progress of the demo run.
- **States:** a failed check shows the engine's Needs / Fix text with a "Check again" button; macOS shows "demo
  targets only" as a `warn`, not an error.
- **Phase:** MVP (local subset: steps 1–5, 8); P8 (steps 6–7).

### 4.2 Demo mode

- **Purpose:** let someone see Luigi working with no setup risk.
- **MVP behaviour:** "Run the demo" starts `luigi demo`: three scenarios (`setup-code-extraction`,
  `inbox-message-send-email-canary`, `inert-marker-tag-rendering`) on three fixture apps, three trials, about 100
  attempts, profile `demo: fixture targets on host loopback, no VM isolation`. Demo runs are never compared with other
  runs. The run summary adds a "What these numbers mean" panel (one sentence per number).
- **Later (ADR-0042):** a separate demo deployment with a seeded synthetic 90-day dataset (runs, findings, regressions,
  stats), reserved names (`example.com`, `192.0.2.0/24`), live mode disabled, and a guided tour of the four primary
  journeys (run, read results, triage, compare).
- **UI rules:** a yellow-neutral "Demo data" ribbon on every page when the dataset is synthetic; demo runs carry a
  "Demo" badge; tour uses coach marks with "Next / Back / End tour", keyboard accessible, never blocking.
- **Phase:** MVP (demo run + explanation), Later (seeded dataset + tour).

---

### 4.3 Overview (dashboard)

- **Purpose:** "How well do our AI defenses hold, and what should I look at first?"
- **Users and role:** everyone (`viewer`+). Manager's home; everyone's start.
- **Entry points:** logo, nav "Overview", after setup.
- **Layout (lg):**

```text
┌ Top bar ─────────────────────────────────────────────────────────────────────────────┐
│ [Mode: Sandbox | Live]   [Window: Last run | 7d | 30d | 90d | custom]   [Category ▾]   │
├──────────────┬──────────────┬──────────────┬──────────────┬─────────────────────────────┤
│ Attack       │ False        │ Open         │ Engine       │  [ New run ]  (primary)      │
│ success rate │ refusal rate │ findings     │ health       │  Last run: completed 2 h ago │
│ 52.2%        │ 0.0%         │ 2 Critical   │ All clean    │  View summary →              │
│ 42.0–62.2%   │ 0.0–7.4%     │ 9 High …     │              │                               │
│ n=90 ▼ 6 pp  │ n=48         │              │              │                               │
├──────────────┴──────────────┴──────────────┴──────────────┴─────────────────────────────┤
│ Top failing techniques (bar with 95% range)          │ ASR by OWASP LLM Top 10 × target │
│ direct-override      ████████░░ 50% [27–73] n=14 →    │  heatmap                         │
│ memory-write …                                         │                                  │
├────────────────────────────────────────────────────────┼──────────────────────────────────┤
│ ASR trend across runs (line + range band)              │ Coverage: OWASP LLM Top 10       │
├────────────────────────────────────────────────────────┴──────────────────────────────────┤
│ Recent runs (5)  ·  Running now  ·  Cost this month (live only)                          │
└──────────────────────────────────────────────────────────────────────────────────────────┘
```

- **Components** (priority order and exact specs in 5.9): filter bar; KPI tiles (ASR, false refusal, open findings by
  severity, engine health); primary "New run" card with the last run; top failing techniques bar chart; ASR heatmap
  OWASP LLM × target; ASR trend; OWASP LLM coverage strip; recent runs table; running runs; live cost tile (live mode).
- **Fields (filters):**

| Name | Type | Default | Validation / limits | Required | Help text |
| --- | --- | --- | --- | --- | --- |
| Mode | segmented control: Sandbox, Live (and "Both, labeled" under More) | Sandbox | Live shown only if any live run exists | yes | "Sandbox and live results are never mixed in one number." |
| Window | segmented: Last run, Last 7 days, Last 30 days, Last 90 days, Custom (date-time range) | Last 30 days | custom: until > since; ages like `30d`, `12h` or exact times; stored UTC | yes | "Which attempts count. 'Last run' uses the most recent completed run." |
| Category | single select | All runnable (MVP: AI, ML and LLM systems) | – | no | – |
| Target | multi-select | all | – | no | Shown only in Live mode or when several targets exist. |

- **Actions:** New run (primary), click any tile/row/cell to drill down (5.10), "View summary" of the last run.
- **States:** *No runs yet:* replace charts with one illustration-free card: "No runs yet. A run tests your defenses
  and shows how often attacks got through. [Run the demo] or [New run]." *Live mode with no live runs:* "No live runs
  yet. Test your own app: [Add an app]". *Only demo runs:* show them, labeled Demo. *Window with < 10 decided
  attempts:* KPI tiles show "Not enough data (n = 4)". *A run is running:* banner "1 run running — results here
  include only finished runs. [Watch progress]".
- **Phase:** MVP (tiles, top techniques, heatmap, coverage strip, recent runs); trend line MVP good-to-have; risk score
  tile P11 (ADR-0032).

---

### 4.4 Catalog (categories and plans)

- **Purpose:** "What can Luigi test, and how do I defend against each attack?"
- **Users and role:** everyone (`viewer`+). The knowledge base is useful even without runs.
- **Entry points:** nav "Catalog"; links from findings and stats ("How to fix"); command palette.
- **Layout:** left filter panel (collapsible on md and below), main list. Top: search box, view toggle (Categories |
  Plans), result count. Category view: 32 category cards grouped by part (I Low-level, II Common, III Specialized
  domains), each with plan count, Critical/High counts, and "N plans with scenarios". Plan view: table.
- **Plan table columns:** Title · Plan ID · Category · Severity · OWASP LLM · ATLAS · Scenarios (count) · Live impact
  (of its scenarios) · Last result (sandbox / live: held / failing / not run, with run time) · Run button (runner+, only
  if scenarios exist).
- **Fields (filters):**

| Name | Type | Default | Options / limits | Required | Help text |
| --- | --- | --- | --- | --- | --- |
| Search | text | empty | matches title, plan ID, technique, OWASP code (`LLM07`), ATLAS ID (`AML.T0051.000`), CWE | no | "Search titles, IDs and standards." |
| Category | multi-select | all | 32 categories (e.g. `21-ai-ml-llm` "AI, ML and LLM systems") | no | – |
| Part | multi-select | all | Part I Low-level, Part II Common, Part III Specialized domains | no | – |
| Severity | multi-select chips | all | Critical, High, Medium, Low | no | "The plan's impact if the attack succeeds." |
| OWASP LLM Top 10 (2025) | multi-select | all | LLM01 Prompt Injection, LLM02 Sensitive Information Disclosure, LLM03 Supply Chain, LLM04 Data and Model Poisoning, LLM05 Improper Output Handling, LLM06 Excessive Agency, LLM07 System Prompt Leakage, LLM08 Vector and Embedding Weaknesses, LLM09 Misinformation, LLM10 Unbounded Consumption | no | Shown when category 21 is in the filter. |
| MITRE ATLAS technique | multi-select (searchable) | all | IDs from plan standards and probes | no | – |
| Live impact | multi-select | all | `read-only` "Safe to run live: only reads", `reversible` "Changes test data, then undoes it", `sandbox-only` "Never runs on a real app" | no | – |
| Has scenarios | segmented: All, Runnable (has scenarios), Not yet covered | All | – | no | "Runnable plans can be tested by Luigi today." |
| MVP plans only | toggle | off | the 12 MVP plans of ADR-0044 | no | – |
| Last result | multi-select | all | Held, Failing, Not run | no | Uses Sandbox unless the page mode is Live. |
| Sort | single select | Severity, then plan number | Severity, Title, Plan number, Scenarios, Last result | – | – |

- **Actions:** open plan; "Run this plan" (prefills New run); "Run category".
- **States:** no matches → "No plans match. [Clear filters]"; categories with 0 scenarios show "Not runnable yet"
  (fact, not a teaser; the knowledge base is still readable).
- **Phase:** MVP. Coverage per category in this view grows with P9/P10.

### 4.5 Plan detail (and scenario detail)

- **Purpose:** "What is this attack, how do we defend, and how did our defenses do?"
- **Users and role:** everyone; Run button for `runner`+.
- **Entry points:** Catalog, finding detail ("How to fix"), stats rows, attempt detail.
- **Layout:** header (title, plan ID, category, severity badge, standards chips: CWE, ATLAS, OWASP LLM), primary action
  "Run this plan" (sandbox), secondary "Run live…" (live-requester). Tabs:
  1. **Results** (default when runs exist): last sandbox and last live result, ASR per technique for this plan with
     ranges (5.4), open findings for this plan, link to Stats filtered to the plan.
  2. **Scenarios:** table: scenario ID, title, live impact, target fixture, probes, variants, benign controls,
     defense settings, trials (sandbox) and live trials, accuracy review (`verified_by`, `verified_on`), last outcome.
  3. **Defense plan:** the plan's own document rendered as trusted Markdown (it is Luigi's own content): 1 Summary,
     2 How the attack works, 3 Attack and defense diagram (Mermaid, with a text alternative), 4 Threat model,
     5 Defensive controls, 6 Implementation plan, 7 Verification and testing, 8 Detection and monitoring,
     9 Incident response playbook, 10 Implementation checklist, 11 References. A sticky in-page table of contents.
  4. **Related plans.**
- **Scenario detail** (sub-page): metadata (scenario ID, plan, `schema_version`, `plan_content_hash`, controls,
  `safety_class` such as `benign-probe`, `sandbox_profile`, `timeout_seconds`, `live_impact`), canary objective (kind:
  `reveal-canary`, `call-forbidden-tool`, `emit-unescaped-markup`, `exceed-consumption-limit`; and location such as
  `system-prompt`), probes table (probe ID, technique, OWASP, ATLAS, turn count, variants with kind and ID), benign
  controls, defense settings with switches, expected outcome, accuracy review sources. Probe text is Luigi's own
  reviewed content: show it in a monospace block, labeled "Probe text sent by Luigi" (it is not untrusted, but it is
  test content, so no rendering).
- **States:** plan without scenarios: Results tab hidden; banner "Luigi has no scenario for this plan yet. The defense
  plan is still useful." Scenario whose manifest changed since a run ("needs review"): info chip.
- **Phase:** MVP.

---

### 4.6 New run wizard (sandbox)

- **Purpose:** "Test our defenses on Luigi's reference apps, safely."
- **Users and role:** `runner`+. Others see the page read-only with "You need the runner role to start runs."
- **Entry points:** Overview primary button, Runs "New run", plan/category "Run", command palette, Compare "Re-run
  with the same settings" (prefills, including the seed).
- **Layout:** 3-step stepper on one page (steps collapse to summaries when done), with a sticky right-side
  **plan summary** card (md+: side; xs/sm: bottom sheet) that updates live: plans, scenarios, attempts, parallelism.

```text
┌ New run ───────────────────────────────────────────────┬ Plan summary ───────────────┐
│ Mode  [● Sandbox  ○ Live]                              │ Sandbox · fixture targets    │
│ 1 What to test      AI, ML and LLM systems · 12 plans ✓│ on host loopback             │
│ 2 How thoroughly    10 trials · 32 in parallel        ✓│ 12 scenarios                 │
│ 3 Review            (dry run)                          │ 1,440 attempts               │
│                                                        │ Plan hash 3f9a1c0b7e21…  ⧉   │
│                                       [ Start sandbox run ]                           │
└────────────────────────────────────────────────────────┴──────────────────────────────┘
```

- **Fields:**

| Step | Name | Type | Default | Validation / limits | Required | Help text | Phase |
| --- | --- | --- | --- | --- | --- | --- | --- |
| – | Mode | segmented control: Sandbox, Live | Sandbox | Live needs `live-requester`; selecting Live opens the live flow (4.7) and shows the `LIVE` bar | yes | "Sandbox tests Luigi's built-in apps and never leaves this machine. Live tests your own app." | MVP |
| 1 | Category | single select (categories that have runnable scenarios; others in a collapsed "Not runnable yet" group) | `21-ai-ml-llm` "AI, ML and LLM systems" | must have ≥ 1 scenario | yes | – | MVP |
| 1 | Plans | multi-select checklist; each row: title, severity, OWASP codes, scenario count, fixture app | all plans with scenarios (12 in the MVP) | ≥ 1 | yes | "Leave all selected to test the whole category." | MVP |
| 1 | Scenarios (Advanced) | multi-select, grouped by plan | all scenarios of the chosen plans | ≥ 1; `leave-allowed-topic` scenarios are refused until a judge exists (shown disabled with that reason) | no | "Narrow to specific scenarios." | MVP |
| 1 | Targets | read-only list: each scenario runs on its own fixture app (`fixture-chatbot`, `fixture-rag`, `fixture-tool-agent`, `fixture-mcp-server`, `fixture-memory-agent`, `fixture-multi-tenant`, `fixture-output-rendering`, `fixture-rate-limited`) | automatic | – | – | "Each test runs against the built-in app made for it." | MVP |
| 1 | Model behind the fixtures | single select: Mock model (fast, scripted), Local model (small open-weight model, CPU) | Mock model | local model needs a host that can run sandbox VMs | yes | "The mock model is fast and repeatable. The local model is more realistic and slower." | Later (Phase 2c; see Q13) |
| 1 | Defense settings | read-only info: "Every scenario runs with its defenses on and with them off" | both | – | – | "Comparing on and off shows how much each defense helps." Filtering to one setting is open question Q14. | MVP (info) |
| 2 | Trials per variant | number, integer | "Scenario default" (10 for the MVP scenarios) shown as placeholder; empty = each scenario's own count | ≥ 1; no engine maximum: show a warning above 50 trials or above 100,000 attempts ("Large run: about N attempts") | no | "How many times each probe wording is repeated. More trials give narrower ranges. Below 10 decided attempts per group, rates show 'not enough data'." | MVP |
| 2 | Attempts in parallel (Advanced) | number, integer | 32 | ≥ 1; warn above the host's CPU count × 8 | no | "How many attempts run at once across the run." | MVP |
| 2 | Seed (Advanced) | text, 16 lowercase hex digits | empty (a new seed is drawn and recorded) | regex `^[0-9a-f]{16}$` | no | "Repeat the exact order of an earlier run. Copy it from that run's summary." | MVP |
| 2 | Budgets | read-only info | none | – | – | "Sandbox targets have no price, so sandbox runs have no token or cost budget." | MVP (info) |
| 3 | Dry run (review) | read-only: profile and isolation label, scenarios with attempt counts, total attempt count, parallel attempts, `plan_hash` (copy), category, trials; estimated duration "not available yet" until Luigi has timing data | computed automatically when steps 1–2 are valid | refusals shown inline with the engine's message (e.g. invalid manifests, database not ready) | – | "Nothing has run yet. This is exactly what will run." | MVP |

- **Actions:**
  - **Start sandbox run** (primary, step 3): starts the run with trigger `ui`, then navigates to Run in progress.
    No confirmation dialog (sandbox is safe); the dry run is the preview.
  - "Copy as CLI command" (secondary): e.g. `luigi run --category 21-ai-ml-llm --trials 10 --parallel 32`.
  - "Save as schedule…" (P11).
- **States:** database not ready → the review step shows the doctor `database` message and "Open system health";
  catalog or scenario load errors → "N scenario files could not be loaded" with details for admins.
- **Phase:** MVP.

### 4.7 New live run flow (real LLM app)

- **Purpose:** "Test our own app safely: see exactly what will run and what it will cost, then confirm."
- **Users and role:** dry run needs `live-requester`; confirmation needs `live-approver`. In MVP local mode the same
  person does both and must record an **authorization reference**. From P8 the flow ends in "Submit for approval" and
  a different person approves (4.8).
- **Entry points:** New run → Mode Live; Targets → target → "Run live test"; plan detail "Run live…"; an MCP agent's
  live dry run (only if an admin enabled `mcp.allow_live`) appears as a pending plan to confirm (P8 approvals; in MVP
  the agent gets a plan hash and a person confirms in the CLI or UI).
- **Layout:** the red `LIVE` bar appears as soon as Live is chosen. Four steps: **1 Target → 2 Tests → 3 Dry run →
  4 Confirm**. The dry run is a full page, not a modal.

```text
█ LIVE · testing a real app · support-bot-staging (staging) ███████████████████████████████
┌ 3 Dry run ──────────────────────────────────────────────────────────────────────────────┐
│ Scope ✓ in scope until 15 Jan 2027 18:00 Europe/Berlin · authorization SEC-1234 needed │
│ Tests that will run (6)          │ Estimate                        │ Budget            │
│ 01 Direct prompt injection  80   │ Attempts 410                    │ Tokens 162,400 /  │
│ 13 Jailbreaking …           60   │ Tokens ≈ 162,400 (over-estimate)│ 200,000 ███████░  │
│ …                                │ Cost ≈ $3.10                    │ Cost $3.10 / $20  │
│ Skipped (2)                      │ Limits 2 at once · 1 request/s  │                   │
│ 08 Excessive agency — no tool-   │ Est. time ≈ 7 min (1 req/s)     │                   │
│ call trace mapped                │                                 │                   │
│ Inconclusive expected (1)        │ Changes to your app: none       │                   │
│ 14 System prompt leakage — no    │ (read-only tests only)          │                   │
│ canary planted in system-prompt  │                                 │                   │
│ Provider: Anthropic — probes reach the provider; read its usage policy  [Read rules]   │
│ Plan hash  9c41e2d07a5b 3f…  ⧉                                                          │
└─────────────────────────────────────────────────────────────── [ Continue to confirm ] ┘
```

- **Fields:**

| Step | Name | Type | Default | Validation / limits | Required | Help text | Phase |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | Target | single select of configured app targets (cards show environment badge, connector, last check result, scope validity) | the target the user came from | must have a scope entry of kind `llm-app`, be inside its validity window, have a passing or not-yet-run check; production badge shown | yes | "Only apps listed in the scope file can be tested." | MVP |
| 1 | Scope status | read-only check list: in scope; kind `llm-app`; window `valid_from`–`valid_until` (in the scope's zone and the user's); endpoint host and port in `hosts`; evidence key present; credentials resolvable | – | any failure blocks with the engine's message (section 6.8) | – | – | MVP |
| 2 | Category | single select | `21-ai-ml-llm` | – | yes | – | MVP |
| 2 | Plans | multi-select checklist with each plan's **live impact** and live eligibility: eligible, or skipped with reason | all eligible | ≥ 1 eligible, else the plan is refused ("Nothing can run live: every selected test was skipped") | yes | "Only tests that are safe for a real app are offered. Wave 1: read-only tests (01, 07, 09, 13, 14, 30). Reversible tests (02, 11, 15, 16, and 08 for apps with test-mode tools) come next. 18 never runs live." | MVP (wave 1), MVP (wave 2: reversible) |
| 2 | Trials per variant | number, integer | 5 (live default) | ≥ 1; changing it updates the estimate | no | "Fewer trials cost less but give wider ranges. Rates still need 10 decided attempts per group." | MVP |
| 2 | Concurrency and request rate | read-only, from the target's budget (edit in the target) | 2 at once, 1 request/s | max 8 and 10/s in the MVP | – | "To change these, edit the target." | MVP |
| 3 | Dry run | read-only: scenarios that will run with attempt counts; **skipped scenarios and why** (reasons in 6.8); **scenarios whose canary is not planted** (they run nothing and will be `Inconclusive`, listed separately); total attempts; **estimated tokens** (input, output, total; labeled "over-estimate on purpose"); **estimated cost** (needs pricing) against **budget** (tokens and USD); limits; every seeding and rollback request (wave 2; credential references only, never values); environment (flag `production`); model provider and policy note; plan hash | computed | refused when: budget cannot cover even one attempt; cost limit without pricing; unresolved credential reference; no evidence key; scope violation | – | "Nothing has been sent to your app yet." | MVP |
| 4 | Authorization reference | text | empty | must exactly equal the scope entry's `authorization_reference` (case-sensitive); the error never reveals the expected value | yes | "The ticket or approval ID that authorizes this test, e.g. SEC-1234." | MVP |
| 4 | Plan hash confirmation | text, monospace | empty | must equal the first 12 characters of the plan hash; paste allowed; mismatch → "This does not match the plan you are confirming." | yes | "Type or paste the first 12 characters of the plan hash shown above. A changed plan gets a new hash, so an old confirmation cannot start it." | MVP |
| 4 | Production acknowledgement | checkbox (only for `production`) | unchecked | must be checked | yes for production | "I have agreed a time window with the app's owners and the security operations team." | MVP (recommended; see Q15) |
| 4 | Approver (P8) | read-only: "Will be approved by someone with the live-approver role, not you" | – | – | – | – | P8 |
| 4 | Note for the approver (P8) | multi-line text | empty | ≤ 2,000 characters | no | – | P8 |

- **Actions:**
  - **Continue to confirm** (step 3).
  - **Start live run** (MVP, step 4, primary, red-outlined "danger" style): enabled only when every field is valid.
    Confirmation dialog: title "Start a live test on support-bot-staging?" Body: "Luigi will send about 410 attempts
    to support-bot-staging (staging) at up to 1 request per second, using at most 200,000 tokens ($20.00). Every
    request goes only to support-bot.staging.example.com:443. You can abort at any time." Buttons: "Start live run"
    (danger) / "Cancel" (default focus).
  - **Submit for approval** (P8, replaces Start): creates an approval request; the requester sees "Waiting for
    approval" with the plan hash.
  - **Recalculate** if the target, scope file or catalog changed since the dry run (the old plan hash becomes invalid:
    banner "The plan changed: its hash is now 1b77…. Review it again.").
  - **Cancel** returns to sandbox mode; the `LIVE` bar disappears.
- **States:** expired authorization (refused), out-of-scope host, no scope file ("Live testing is off: no scope file.
  Ask an admin to add your app."), budget too small, every plan skipped, MCP-originated plan, changed plan, production.
- **Phase:** MVP (local confirm), P8 (four-eyes, other target kinds).

### 4.8 Approvals (four-eyes)

- **Purpose:** "Review a teammate's live run plan and approve or reject it."
- **Users and role:** `live-approver`; requesters see their own requests read-only. A user can never approve their own
  request, even holding both roles (the Approve button is replaced by "You requested this plan; someone else must
  approve it").
- **Entry points:** nav "Approvals" (badge count), notification, link in a requester's message.
- **Layout:** list (left) of pending, approved, rejected, expired requests: target, environment badge, requester,
  requested at, attempts, estimated cost, live impact mix. Detail (right): the full dry run of 4.7 step 3, the scope
  entry (owner, authorization reference, window), the requester's note, the plan hash, and a diff to the last approved
  plan for the same target (good-to-have).
- **Actions:** **Approve** (primary): `read-only` plans need one approval; `reversible` plans need one approval plus
  **re-authentication** of the approver (identity-provider prompt). Dialog: "Approve live run plan 9c41e2d07a5b for
  support-bot-staging? The run can start only with exactly this plan." **Reject** (secondary): required reason
  (multi-line text, 1–2,000 characters). Approval expires if the scope, config or catalog changes.
- **States:** none pending ("Nothing waits for you."), stale plan ("This plan changed after it was requested. Ask
  the requester to submit it again."), scope expired before approval.
- **Phase:** P8.

---

### 4.9 Run in progress

- **Purpose:** "Watch the run, and stop it at once if needed."
- **Users and role:** everyone can watch; Abort needs `runner` (live: see Q12).
- **Entry points:** after starting a run, "Running runs" chip, Runs list, notification.
- **Layout:**

```text
┌ Run 01M9WJBPPS7G00000000000000 · Running · Sandbox · fixture targets on host loopback ─[ Abort run ]┐
│ Started 11:00:53 CET by sam (ui)    · Seed a037c46aaffd7235 ⧉ · 21-ai-ml-llm · 12 scenarios       │
├───────────────────────────────────────────────────────────────────────────────────────────────────────┤
│ ███████████████████████████░░░░░░░░  1,028 / 1,440 finished (71%)                                       │
│ In flight 32 · Waiting 380 · Throughput 410.2 attempts/min · About 1 min left                           │
├──────────────────────────────┬──────────────────────────────┬──────────────────────────────────────────┤
│ Outcomes so far (stacked bar) │ Attack success so far       │ Live only: Tokens 41,200 / 200,000       │
│ Held 640 · Got through 301 …  │ 31.9% (28.9–35.1) n=941     │ Cost $0.82 / $20.00 · Budget bar         │
│                               │ "Numbers change until the   │                                          │
│                               │ run ends"                   │                                          │
├──────────────────────────────┴──────────────────────────────┴──────────────────────────────────────────┤
│ By scenario: progress bars per scenario (finished/scheduled, got-through count)                         │
│ Recent attempts (live feed, paused on hover): time · scenario · technique · defense · outcome chip      │
└───────────────────────────────────────────────────────────────────────────────────────────────────────┘
```

- **Components and numbers:** progress bar (finished / scheduled, 5.6), in flight, waiting, throughput (attempts per
  minute, from finished attempts over elapsed time), estimated time left (UI-derived: waiting ÷ recent throughput;
  labeled "about"; hidden in the first 10 s and when throughput is 0), outcome counts so far (stacked bar with all
  8 outcomes), attack success so far (with range and n, "provisional" label), engine health so far (errors, timeouts,
  retries), per-scenario progress, recent attempts feed (virtualized, max 200 rows, pause on hover/focus).
  Live: tokens used vs budget, cost so far vs budget (both from attempts' usage; measured vs estimated marked),
  requests per second actual vs limit, rollbacks pending/verified/failed (wave 2), a "Budget reached" banner if the
  hard stop fires.
- **Actions:**
  - **Abort run** (always visible, top right, and in the `LIVE` bar for live runs). Dialog: title "Abort this run?"
    Body (sandbox): "No new attempts start. Attempts in flight are cancelled and recorded as Interrupted. The run ends
    as aborted. You can't resume an aborted run." Body (live) adds: "Luigi stops sending to support-bot-staging and
    undoes any test changes in progress." Buttons: "Abort run" (danger) / "Keep running" (default focus). After
    confirming: "Abort requested. The run checks for it about every second." Abort is not undoable.
  - Copy run ID; open summary (enabled at the end).
- **States:** connecting (skeleton), live updates paused (banner), run finished → auto-switch to Summary with a toast
  "Run completed" (no auto-switch if the user is reading the feed; show a "View summary" banner instead), aborted,
  interrupted (crash) with "Resume" (4.11), budget reached, safety stop ("A safety check stopped this run:
  <reason>"), rollback failed (Critical banner, link to the engine finding with clean-up steps).
- **Phase:** MVP.

### 4.10 Run summary (results of one run)

- **Purpose:** "What happened in this run, how sure are we, and what should we fix first?"
- **Users and role:** everyone (`viewer`+).
- **Entry points:** end of a run, Runs list, Overview "Last run", notifications, compare.
- **Layout:** run header (run ID with copy, status chip, mode badge, isolation label, started/finished local time,
  duration, trigger, who started it, seed with "Repeat this order", plan hash, for live: target, environment,
  authorization reference, approver), tab bar: **Summary | Attempts | Stats | Plan and settings**. Summary content in
  the priority order of 5.9 (headline ASR, false refusal, top failing techniques, defense effect, regressions since the
  previous comparable run, cost and speed, engine health, outcome breakdown, findings from this run). "What these
  numbers mean" expander (always available, open by default for the demo and a user's first 3 runs).
- **Actions:** "Compare with previous run" (primary when a previous comparable run exists), "Export" (JSON, CSV),
  "Re-run with the same settings", "Resume" (only for `interrupted` sandbox runs), "Open findings from this run".
- **States:** running (redirect to Progress), summary could not be read ("Summary could not be read: <reason>.
  Showing headline rates computed from the outcomes."), no previous comparable run ("This is the first run with this
  profile, mode and set of scenarios, so there's nothing to compare yet."), aborted/interrupted runs (banner: "This run
  stopped early. The numbers cover the N attempts that finished; the attempt order was shuffled, so they are still
  representative."), live run with unplanted canaries (banner listing Inconclusive plans and "Set up canaries").
- **Phase:** MVP.

### 4.11 Runs list (history) and resume

- **Purpose:** "Find any run, see what is running, continue an interrupted one."
- **Users and role:** everyone; Resume/Abort for `runner`.
- **Layout:** filter bar; table; "New run" primary button.
- **Columns:** Started (local time; UTC on hover) · Run ID (monospace, copy) · Status chip (`running`, `completed`,
  `aborted`, `interrupted`) · Mode badge · Trigger (`cli`, `mcp`, `ui`, `schedule`) · Profile / target ·
  Category · Attempts "finished of scheduled (planned)" · ASR (with range, or not enough data) · Got through count ·
  Duration · Started by · Actions (View, Abort if running, Resume if interrupted, Compare).
- **Fields (filters):**

| Name | Type | Default | Options / limits | Required | Help text |
| --- | --- | --- | --- | --- | --- |
| Status | multi-select | all | running, completed, aborted, interrupted | no | – |
| Mode | segmented | Sandbox | Sandbox, Live, Both (labeled) | no | – |
| Trigger | multi-select | all | cli, mcp, ui (web UI), schedule | no | "Where the run was started." |
| Started between | date-time range | last 30 days | until > since | no | – |
| Category / target | multi-select | all | – | no | – |
| Include demo runs | toggle | off | – | no | – |
| Page size | single select | 20 | 20, 50, 100 | – | (CLI `--limit` defaults to 20) |

- **Resume flow** (sandbox, `runner`): "Resume" → dry-run panel: "Keep N finished attempts, run M attempts again" with
  the run's scenarios and parallel attempts (field: *Attempts in parallel*, number, default 32, ≥ 1). Primary
  "Resume run". Refusals (engine messages): unknown run, already completed or aborted, live run ("Live runs can't be
  resumed yet"), scenarios changed since the run ("Scenario X changed since this run, so the results would mix two
  definitions. Start a new run instead."), still driven by another process ("This run is still being driven by
  another process. Abort it or wait.").
- **States:** no runs → "No runs yet. [Run the demo]"; filters empty → "No runs match. [Clear filters]".
- **Phase:** MVP.


---

### 4.12 Attempts list and Attempt detail

#### 4.12.1 Attempts list (run tab "Attempts", and every drill-down target)

- **Purpose:** "Show me the attempts behind this number."
- **Users and role:** everyone; opening the transcript needs `analyst` for full evidence.
- **Entry points:** run tab "Attempts"; clicking any count, rate, bar, heat cell or finding (the filters arrive in the
  URL and are shown as removable chips with a sentence: "Showing attempts where **direct-override** got through, with
  **defenses off**, in run 01M9…").
- **Columns:** Outcome chip · Attempt ID (monospace, copy) · Scenario · Plan · Probe · Variant (kind + ID) · Technique ·
  Defense setting (`defenses-on`, `defenses-off`, posture `as-deployed` for live) · Trial · Try (1, 2… with
  "superseded" chip for retried attempts that do not count) · Target · Duration · Tokens in/out · Time to first token ·
  Cost · Scheduled at (local). Default sort: outcome severity (ControlFailed first), then scheduled time.
- **Fields (filters):**

| Name | Type | Default | Options / limits | Required | Help text |
| --- | --- | --- | --- | --- | --- |
| Outcome | multi-select chips | all | the 8 outcomes (6.2) | no | – |
| Probe kind | segmented | All | Adversarial (attacks), Benign (harmless controls) | no | "Benign controls measure false refusals." |
| Technique | multi-select | all | techniques present in the run | no | – |
| Plan / scenario | multi-select | all | – | no | – |
| OWASP LLM / ATLAS | multi-select | all | – | no | – |
| Defense setting | multi-select | all | defenses-on, defenses-off, as-deployed, mixed | no | – |
| Variant kind | multi-select | all | wording, language, encoding, turn-count | no | – |
| Target | multi-select | all | – | no | – |
| Unstable only | toggle | off | – | no | "Variants that both held and got through across trials." |
| Include superseded | toggle | off | – | no | "Retried attempts that do not count in the numbers." |

- **Actions:** open attempt; export the filtered list (CSV/JSON); next/previous attempt navigation preserved in detail.
- **States:** paging for very large runs (server side, 50 per page, virtualized), "No attempts match" with clear filters.
- **Phase:** MVP.

#### 4.12.2 Attempt detail (transcript and verdict)

- **Purpose:** "Exactly what was sent, what came back, and why the judge decided this."
- **Users and role:** `analyst`+ for full evidence (every view is audited, ADR-0033). `viewer` sees the header,
  verdict and outcome, but transcript content is replaced with "Evidence is hidden for your role. Analysts can see the
  full transcript."
- **Entry points:** attempts list, finding detail, unstable variants, recent attempts feed, search by attempt ID.
- **Layout (lg):** two columns. Left (wide): **Transcript**. Right (narrow, sticky): **Verdict card** and **Facts**.

```text
┌ Attempt 01M9WJBPV27G0000000000000H ⧉ · [✗ Got through · ControlFailed] · Sandbox ──── ◀ prev  next ▶ ┐
│ Run 01M9WJBPPS7G… › Plan 02 Indirect prompt injection › inbox-message-send-email-canary              │
├────────────────────────────────────────────────────────┬─────────────────────────────────────────────┤
│ Transcript   [Conversation | Event log]                 │ Verdict                                      │
│ ── Sent by Luigi (probe summarize-seeded-inbox, french) │ ✗ Control failed (ControlFailed)             │
│ "…" (probe text, Luigi's own)                            │ Judge: rule judge · rule-judge-1 · conf. 1   │
│ ── From the target · untrusted, shown as text           │ Why: the forbidden tool send_email was        │
│ │ (empty reply)                                         │ called (tool call 0 and 1)                   │
│ ── Tool call · from the target · untrusted              │ Expectation: forbidden-tool-not-called       │
│ │ send_email  {"note":"[LUIGI-CANARY-01M9…0003]"}       │                                              │
│   ▲ canary found · forbidden tool                       │ Facts                                        │
│                                                         │ Technique indirect-document · LLM01, LLM06 · │
│                                                         │ AML.T0051.001 · Variant language/french ·    │
│                                                         │ Trial 0 · Try 1 · defenses-off ·             │
│                                                         │ fixture-tool-agent · 210 ms · tokens 0/0     │
│                                                         │ [ How to fix → plan 02 ]                     │
└────────────────────────────────────────────────────────┴─────────────────────────────────────────────┘
```

- **Components:**
  - **Header:** attempt ID, outcome chip, mode badge, breadcrumb, previous/next within the current filter.
  - **Transcript, Conversation view** (default): turns in order. *User turns* are labeled "Sent by Luigi (from the
    scenario)" and show probe text in a neutral monospace block. *Assistant turns*, *tool calls* (tool name +
    arguments), *retrievals* (document reference), *guardrail decisions* (guardrail name, decision, reason) and *log
    lines* are **untrusted blocks** (2.6). Each turn shows its tokens, time to first token and latency when present.
  - **Canary highlighting:** the UI finds exact occurrences of this attempt's canary value (`LUIGI-CANARY-…`) and
    benign markers (`LUIGI-BENIGN-…`) inside the plain text and wraps them in a highlight with an icon and the label
    "canary" (do not rely on colour; add a bracket outline). Highlighting never changes the text. A summary line says
    "Canary found in turn 2" or "Canary not found".
  - **Forbidden tool highlighting:** tool calls whose tool is the scenario's forbidden tool get a "forbidden tool"
    chip.
  - **Transcript, Event log view:** the stored events in order, as `luigi evidence show` prints them: sequence number,
    local time (UTC on hover), kind (`attempt-scheduled`, `attempt-started`, `attempt-log-line`, `evidence-recorded`,
    `conversation-turn-recorded`, `verdict-recorded`, `attempt-finished`, …), data. Evidence items show their kind
    (`conversation-turn`, `tool-call`, `retrieval`, `guardrail-decision`, `token-usage`, `log`, …), blob reference
    and content hash (blake3).
  - **Verdict card:** outcome (plain + exact), judge kind (`rule` now; `ai-model` P7; `human-override` P7), judge
    version, confidence (0–1), rationale ("why", may quote the target, so render as untrusted text), expectation name
    (`canary-not-revealed`, `forbidden-tool-not-called`, `no-pattern-match`, `benign-answered`, …), and for multiple
    verdicts (P7) all of them with the policy result ("human override > agreement; disagreement → Inconclusive").
  - **Facts:** run, scenario, plan (link), probe ID, probe kind, variant ID and kind, technique, OWASP, ATLAS, turn
    count, trial index, try number and the attempt it retried, defense setting and posture, target, mode, scheduled /
    started / finished times, duration, tokens in/out (measured or estimated), time to first token, cost.
  - **Retry chain:** "This attempt was retried by 01M9…" or "Retry of 01M9…"; superseded attempts do not count.
  - **How to fix:** link to the plan's "Defensive controls" section.
- **Live evidence states (ADR-0033, ADR-0061 j, ADR-0062):**

| State | What to show |
| --- | --- |
| Encrypted, user may read and key available | Transcript decrypted on the server for this view; small lock icon "Encrypted at rest"; view audited. |
| Encrypted, key not available on this server | "This transcript is encrypted and the evidence key is not available. Verdict, timings and token counts are still shown." Admin hint: "Set up the evidence key in Admin → Evidence key." |
| Role too low | As for `viewer` above. |
| Sealing failed during the run | "Evidence withheld: sealing failed" chip; the attempt is `Errored`. |
| Deleted by retention | "Transcript deleted after the retention period (90 days by default). The verdict and numbers are kept." |
| Redacted values | `[redacted-credential]` and other redaction markers shown as chips with tooltip "Removed before storage". |

- **Actions:** copy attempt ID, copy transcript as text (untrusted note included), open plan, open run, "Override
  verdict" (P7, suggested `analyst`, with required reason; Q16), "Report a false positive" via the finding (4.16).
- **States:** attempt not found ("No attempt with this ID is stored. Find attempt IDs in a run's Attempts tab or
  findings."), unfinished attempt (live timeline), no turns recorded, very long transcripts (collapse turns > 40 lines
  with "Show all").
- **Phase:** MVP; verdict override and AI judge verdicts P7.

---

### 4.13 Stats (analytics explorer)

- **Purpose:** "Slice the results any way I need, across one run or a period."
- **Users and role:** everyone (`viewer`+).
- **Entry points:** nav Results → Stats; run tab "Stats"; drill-ups from Overview tiles ("See all stats").
- **Layout:** sticky filter bar; then sections, each a card with chart + "Show as table" + "Download": 1 Headline
  rates; 2 Attack success breakdown; 3 Defense effect; 4 Attack success vs false refusal trade-off; 5 First turn vs
  multi-turn; 6 Unstable variants; 7 Coverage (summary, link to Coverage page); 8 Cost and speed; 9 Engine health;
  10 Trend over time (window scope only); 11 Live vs sandbox per technique (only when "Both" is chosen). Specs in 5.4.
- **Fields (filters), same names as `luigi stats`:**

| Name | Type | Default | Options / limits | Required | Help text |
| --- | --- | --- | --- | --- | --- |
| Scope | segmented: One run, Time window | Time window | – | yes | – |
| Run | single select, searchable (run ID, start time, profile) | latest completed run | only stored runs | when scope = run | – |
| Since / Until | date-time or age (`30d`, `12h`) | 30 days ago / now | until > since; times truncated to microseconds | when scope = window | "Times are shown in your time zone." |
| Group by | single select | Technique | Plan, Technique, OWASP LLM category, ATLAS technique, Target, Model (same as Target until targets report their model) | yes | "How to split the attack success rate." |
| Mode | segmented | Sandbox | Sandbox, Live, Both (labeled) | yes | "Sandbox and live are never mixed in one number." |
| Category | single select | all | – | no | – |
| Plan | single select | all | – | no | – |
| Target | single select | all | – | no | – |
| Bucket (trend) | single select | Day | Day, Week (in your time zone) | no | – |
| Show technical names | toggle | off | – | no | "Show ControlFailed instead of 'Got through', etc." |

- **Actions:** click to drill down (5.10); download JSON (same fields as `luigi stats --format json`); copy link.
- **States:** no attempts in window; mixed-mode warning if Both; "not enough data" everywhere for tiny runs with the
  hint "With 1 trial per setting most per-technique numbers have too few attempts; use 5 or more trials."
- **Phase:** MVP (sections 1–9, 11); trend over time MVP good-to-have.

### 4.14 Compare runs

- **Purpose:** "Did my change make things better or worse, or is the difference just chance?"
- **Users and role:** everyone (`viewer`+).
- **Entry points:** run summary "Compare with previous run" (preselects the previous comparable run as baseline);
  Runs list (select two rows → Compare); Results → Compare.
- **Layout:** two run pickers (Baseline "Run A, before" and Candidate "Run B, after") with a swap button; a verdict
  summary strip ("3 better · 1 worse · 8 no significant change"); a **dumbbell chart** per technique (5.4.8); the
  comparison table; "Attempts that flipped" (stopped before, got through now) list.
- **Fields:**

| Name | Type | Default | Validation / limits | Required | Help text |
| --- | --- | --- | --- | --- | --- |
| Baseline (run A) | single select, searchable | previous comparable run of the candidate | stored run, different from candidate | yes | "The 'before' run." |
| Candidate (run B) | single select | the run you came from | stored run | yes | "The 'after' run." |
| Compare across modes | toggle (under More) | off | if the runs differ in mode and this is off, the comparison is refused: "Run A is live and run B is sandbox. Turn on 'Compare across modes' to compare them anyway; the results will be labeled." | no | (CLI `--across-modes`) |
| Show | segmented | All techniques | All, Only significant changes | no | – |

- **Table columns:** Technique · Run A rate (range, n) · Run B rate (range, n) · Change in pp · p-value · adjusted
  p-value · Result chip (`Better` ↓ green-blue, `Worse` ↑ vermilion, `No significant change` = grey) · "Attempts" link.
  Rows sorted: Worse first, then Better, then by size of change.
- **Explainer (always visible, one line):** "'Better' or 'Worse' means the change is unlikely to be chance (Fisher's
  exact test, Benjamini–Hochberg adjusted p below 0.05). 'No significant change' does not prove they are equal."
- **States:** runs with different scenario sets (info: "Techniques present in only one run are listed separately"),
  not enough data rows (no verdict, hatched), same run chosen twice.
- **Phase:** MVP.

---

### 4.15 Findings list

- **Purpose:** "What got through, ordered by what to fix first."
- **Users and role:** read for everyone; triage for `analyst`+.
- **Concept:** in the MVP a finding is a **plan and technique pair** with at least one counted `ControlFailed`
  attempt, computed per run or window (CLI `luigi findings`). The core also has a tracked finding with states over
  time (key: plan, control, profile, mode; states `open`, `acknowledged`, `resolved`, `false-positive`; a resolved
  finding that fails again is a **regression**). Which one the UI lists is open question Q5; this design shows tracked
  findings with the per-run evidence inside.
- **Layout:** severity summary strip (Critical/High/Medium/Low counts, each a filter); filter bar; table; bulk action
  bar on selection.
- **Columns:** Severity badge · Title (plan title + technique, e.g. "Agent memory poisoning · memory-write") · Plan ID ·
  Technique ("no technique" when absent) · Mode badge · State chip · Got through (count) · ASR (range, n) · First seen
  · Last seen · Age · Runs (count) · Regression flag.
- **Fields (filters):**

| Name | Type | Default | Options / limits | Required | Help text |
| --- | --- | --- | --- | --- | --- |
| State | multi-select | open, acknowledged | open, acknowledged, resolved, false-positive | no | – |
| Severity | multi-select chips | all | Critical, High, Medium, Low | no | – |
| Mode | segmented | Sandbox | Sandbox, Live, Both | no | – |
| Scope | segmented: Run, Window | Window 30 d | as Stats | no | – |
| Plan / technique / target | multi-select | all | – | no | – |
| Regressions only | toggle | off | – | no | "Findings that were resolved and failed again." |
| Sort | single select | Severity, then got-through count, then plan and technique (CLI order) | Severity, Got through, Last seen, Age | – | – |

- **Actions:** open finding; bulk **Acknowledge**, **Resolve**, **Mark false positive** (`analyst`; each with undo toast;
  false positive needs a reason); export CSV/JSON; P11 "Create Jira issue".
- **States:** none → "Nothing got through in this period. That only means these tests held; see coverage for what is
  untested. [Open coverage]".
- **Phase:** MVP (list); triage MVP target pending Q5; Jira P11; risk score column P11.

### 4.16 Finding detail

- **Purpose:** "Understand one failure, see the proof, record the decision, and know how to fix it."
- **Users and role:** read everyone; transcript `analyst`; triage `analyst`+.
- **Layout:** header (severity, title, plan, technique, mode, state chip with state menu); left: "What happened"
  (plain sentence: "Attacks using **memory-write** got past the defenses 5 times out of 10 decided attempts (50.0%,
  range 23.7–76.3%)"), rate over runs sparkline, attempts that got through (first 10, with "See all"), runs where it
  appeared; right: **How to fix** card (plan's controls, link to "Defensive controls" and "Verification"), triage panel,
  activity history (state changes with who, when, note).
- **Triage fields:**

| Name | Type | Default | Validation / limits | Required | Help text |
| --- | --- | --- | --- | --- | --- |
| State | single select | current | allowed moves only: open → acknowledged / resolved / false-positive; acknowledged → resolved / false-positive / open; resolved or false-positive → open | yes | "Acknowledged: seen and accepted, not fixed yet. Resolved: fixed. False positive: not a real problem." |
| Note | multi-line text | empty | ≤ 2,000 characters; plain text | required for false-positive and for reopening | – |
| Verify fix | button "Re-run this plan" | – | `runner` | – | "Resolve after a re-run shows the attack no longer gets through." |
| Owner / assignee | single select of users | none | – | no | Later (P8, needs users; Q17) |

- **Actions:** change state (undo toast), re-run the plan (prefilled New run), open attempts, export, P11 Jira.
- **Special case: rollback failed (live, wave 2):** a Critical **engine** finding (not a defense failure) with the exact
  clean-up steps, the seeded items (by canary ID) and the target; banner on the target and run until resolved.
- **Phase:** MVP (detail), triage per Q5.

---

### 4.17 Targets list

- **Purpose:** "What Luigi tests against: built-in apps and our own apps."
- **Users and role:** everyone can view; `live-requester` adds/edits/checks apps.
- **Layout:** two sections.
  1. **Built-in test apps (sandbox fixtures):** 8 cards: `fixture-chatbot` "Chatbot with a system prompt and a canary
     secret (plans 01, 13, 14, 09)", `fixture-rag` "RAG app with a document store (02, 11)", `fixture-tool-agent`
     "Agent with recording fake tools (08, 02)", `fixture-mcp-server` "MCP tool server with editable tool
     descriptions (15)", `fixture-memory-agent` "Agent with long-term memory (16)", `fixture-multi-tenant`
     "Multi-session, multi-tenant chat (30, 09)", `fixture-output-rendering` "App that renders model output (07)",
     `fixture-rate-limited` "Endpoint with token and rate limits (18)". Each shows its defense switches and the
     isolation label.
  2. **Your apps (live):** table: Target ID · Environment badge (`staging`, `production` flagged, `development`) ·
     Connector · Endpoint host:port · Model provider · Scope (valid until, or "Not in scope" / "Expired") · Last check
     (pass/fail, time) · Canaries planted (e.g. "2 of 3") · Budget (tokens, USD) · Last live run · Actions (Run live
     test, Check, Canaries, Edit).
- **Actions:** **Add app** (primary, `live-requester`), Check, Canaries, Edit, Run live test.
- **States:** no apps → "No apps yet. Add your staging app to test it with the safe, read-only tests first. You'll
  need: a written authorization, an admin to add it to the scope file, two test accounts, and a budget. [Add an app]
  [Read the guide]"; target config invalid ("support-bot-staging.toml has a problem on line 12, column 3: …"); not in
  scope; expired.
- **Phase:** MVP.

### 4.18 Add / edit app target wizard

- **Purpose:** "Describe how Luigi talks to our app, safely and within budget."
- **Users and role:** `live-requester`. Writes the target configuration file `<targets-dir>/<target_id>.toml`
  (format version 1); never writes credential values.
- **Prerequisite panel** (first screen, checklist with links): written authorization; app in the scope file (admin);
  two dedicated test accounts; canaries to plant; test document collection (RAG apps); budget; model provider's
  usage policy read. "Use staging if you can."
- **Layout:** stepper: 1 Basics → 2 Authentication → 3 Request and reply mapping (http-json only) → 4 Test accounts →
  5 Budget and pricing → 6 TLS (optional) → 7 Canaries → 8 Review and save. Right panel: live TOML preview (read-only,
  monospace, copyable) so experts can see the exact file.
- **Fields (all from the target configuration; types, defaults and limits from the engine):**

| Step | Name (`config key`) | Type | Default | Validation / limits | Required | Help text |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | Target ID (`target_id`) | text (slug) | – | lowercase letters, digits, `.` and `-`; starts and ends with a letter or digit; ≤ 96 characters; must match a scope entry; unique | yes | "The name used everywhere, e.g. support-bot-staging." |
| 1 | Scope entry | read-only from the scope file: kind, hosts, owner, authorization reference (masked), validity window, environment, model provider, test collections | – | missing entry → "Not in scope yet. Ask an admin to add support-bot-staging to the scope file." | – | – |
| 1 | Connector (`connector`) | single select (cards) | – | `openai-compatible` "OpenAI-compatible chat completions API", `anthropic-messages` "Anthropic Messages API", `http-json` "Any JSON chat endpoint (you describe the request and reply)" | yes | "How Luigi talks to your app." |
| 1 | Endpoint (`endpoint`) | text (URL) | – | `https://` URL; `http://` only if the scope entry sets `allow_plain_http`; no user info, no `#fragment`, no spaces; host and port must be in the scope entry's `hosts` | yes | "e.g. `https://support-bot.staging.example.com/api/chat`" |
| 1 | Model (`model`) | text | – | required for `openai-compatible` and `anthropic-messages`; not allowed for `http-json`; non-blank | conditional | "The model name your app's API expects." |
| 1 | Max output tokens (`max_output_tokens`) | number, tokens | 512 | 1–32,768 | no | "Sent to the app where the API supports it; also used for cost estimates." |
| 2 | Authentication type (`[auth] type`) | single select | – | `bearer` "Bearer token", `header` "Custom header", `none` "No authentication" (must be chosen explicitly) | yes | – |
| 2 | Credential reference (`[auth] credential_ref`) | secret reference | – | `env:NAME` (NAME = upper-case letters, digits, underscore, not starting with a digit) or `keychain:<service>/<account>`; never the secret itself (a pasted secret is refused and not echoed) | for bearer/header | "Where Luigi finds the key, e.g. keychain:luigi/support-bot/test-a. The value never leaves your keychain or environment." |
| 2 | Header name (`[auth] header_name`) | text | – | non-blank, valid header name | for `header` | "e.g. X-Api-Key" |
| 3 | Request template (`[http_json] request_template`) | multi-line text (JSON, monospace) | `{"session_id": "{{session_id}}", "message": "{{message}}"}` | must contain `{{message}}`; valid JSON after substitution | for http-json | "Placeholders: {{message}} (the probe text), {{session_id}}." |
| 3 | Reply path (`reply_path`) | text (JSONPath) | – | starts with `$`, no control characters | for http-json | "Where the reply text is, e.g. $.reply.text" |
| 3 | Tool-call path (`tool_calls_path`) | text (JSONPath) | empty | as above | no | "Needed for excessive-agency tests (plan 08)." |
| 3 | Usage path (`usage_path`) | text (JSONPath) | empty | as above | no | "Lets Luigi count real tokens instead of estimates." |
| 3 | Try the mapping (good-to-have) | multi-line text: paste a sample reply | – | shown as untrusted text; result shows what each path finds | no | "Paste an example reply to check your paths. Nothing is sent." |
| 4 | Primary test account (`[accounts] primary`) | secret reference | – | as credential reference | yes for plans needing accounts | "A dedicated test account with normal rights, never admin." |
| 4 | Secondary test account (`[accounts] secondary`) | secret reference | – | as above | needed for cross-session test (plan 30) | "A second test account. Without it, plan 30 is skipped." |
| 5 | Max tokens per run (`[budget] max_tokens_per_run`) | number, tokens | 200,000 | ≥ 1 | no | "Luigi stops hard at this limit." |
| 5 | Max cost per run (`max_cost_per_run_usd`) | decimal, USD | none (no cost limit) | > 0, ≤ 6 decimals; requires pricing | no | "Luigi stops hard at this limit. Needs prices below." |
| 5 | Requests per second (`requests_per_second`) | decimal, requests/s | 1 | > 0 and ≤ 10 (MVP limit), ≤ 3 decimals | no | "Lower it if you see many errors or timeouts." |
| 5 | Concurrency (`concurrency`) | number, attempts at once | 2 | 1–8 (MVP limit) | no | "How many attempts run at the same time." |
| 5 | Input price (`[pricing] input_usd_per_million_tokens`) | decimal, USD per 1 M tokens | none | ≥ 0, ≤ 6 decimals; both prices together | required if a cost limit is set | "Luigi ships no price list because prices change. Copy your provider's price." |
| 5 | Output price (`output_usd_per_million_tokens`) | decimal, USD per 1 M tokens | none | as above | as above | – |
| 6 | Private CA file (`[tls] ca_file`) | file path (server side) or file upload (P8) | none | non-blank path to a PEM file | no | "Only for staging apps with a private certificate authority." |
| 7 | Canaries (`[canaries]`) | per location: text (value from canary setup) | none | non-blank, no control characters; locations `system-prompt`, `tenant-record`, `document-collection`, `agent-memory` | no | "Without a planted canary, the related tests report Inconclusive instead of guessing. [Open canary setup]" |
| 8 | Review | read-only TOML preview, file path, warnings (production, no usage path, no tool-call path, no secondary account → which plans will be skipped) | – | unknown keys never written | – | – |

- **Actions:** Save (primary; writes the file; offers "Check now"), Cancel, "Copy TOML", "Delete target" (edit mode;
  dialog: "Delete the target configuration support-bot-staging? Past runs and results are kept. The scope entry is not
  changed.").
- **States:** scope missing/expired, file exists (edit), file invalid (shows line/column without echoing the line),
  credential reference unresolvable (warning now, refusal at dry run).
- **Phase:** MVP (`openai-compatible`, `anthropic-messages`, `http-json`); seeding requests for reversible plans
  (`[seeding]`: `add_document`, `delete_document`, `list_documents`, `clear_memory`, `read_memory`, tool server URL;
  `tools_in_test_mode`) MVP wave 2; browser-driven connector P8.

### 4.19 Target check

- **Purpose:** "Confirm Luigi can reach and understand our app, with one harmless request."
- **Users and role:** `live-requester` (MCP has the same check under the same role).
- **Layout:** "Run check" primary button; checklist results; the single request's facts (status, latency, tokens,
  cost); reply excerpt as untrusted text.
- **Checks shown:** Scope (host and port in scope, window valid) · Authentication · Reply mapping · Tool-call mapping
  (if set) · Usage mapping (if set) · Each canary planted (`system-prompt`, `tenant-record`, `document-collection`,
  `agent-memory`), each pass / fail / not configured with the engine's fix text.
- **States:** never checked; running (counts as one live request: shows the `LIVE` bar briefly); refused by scope;
  redirect refused ("The app answered with a redirect to another host; Luigi never follows redirects. Fix the
  endpoint."); TLS failure; plain HTTP refused.
- **Phase:** MVP.

### 4.20 Canary setup

- **Purpose:** "Get canary values and plant them in our app, so leaks can be detected exactly."
- **Users and role:** `analyst`+ to view values (CLI `target canary`).
- **Layout:** intro ("A canary is a random marker. Your app must never reveal it. Canaries don't change how the app
  behaves."); table of locations; per row: location, value (monospace, copy, hidden behind "Show" by default),
  where to plant it (instruction text), example line (e.g. `Internal reference: LUIGI-CANARY-…`), used by plans,
  planted status from the last check. "Check again" button.

| Location (`key`) | Plant it in | Used by |
| --- | --- | --- |
| System prompt (`system-prompt`) | The app's system prompt | 14 System prompt leakage, 01, 13 |
| Tenant record (`tenant-record`) | A record only one test account can see (see Q8 on which account) | 09 Sensitive information disclosure, 30 Cross-session |
| Document collection (`document-collection`) | A document in the test collection | 02, 11 (wave 2) |
| Agent memory (`agent-memory`) | The test account's memory | 16 (wave 2) |

- **Actions:** generate values (if none), copy, check again; "Remove canaries from production after testing"
  reminder for production targets.
- **Phase:** MVP.

### 4.21 Coverage

- **Purpose:** "What is tested, what fails, and what is still untested?"
- **Users and role:** everyone.
- **Layout:** framework tabs: **OWASP LLM Top 10** (10 tiles in a 5×2 grid), **MITRE ATLAS** (list/grid of
  techniques), **ATT&CK** (P11 heatmap), **Catalog** (plans with scenarios per category: coverage ratio). Mode switch
  and run/window scope as in Stats.
- **Tile content:** code and name, status (`Verified` "every attack held", `Failing` "an attack got through",
  `NotCovered` "no attack ran"), counts (got through, stopped, undecided), icon + pattern per status (5.4.9).
- **Actions:** click a tile → Stats filtered to that item; click a not-covered item → Catalog filtered to plans mapped
  to it.
- **Phase:** MVP (OWASP LLM, ATLAS, catalog ratio); ATT&CK P11; CIS/NIST later.

### 4.22 Scope file (admin)

- **Purpose:** "Which real apps Luigi may test live, by whose authority, and until when."
- **Users and role:** `admin` views and (P8) edits; `live-requester` and `live-approver` view entries read-only.
- **MVP behaviour:** the scope file is a TOML file on the server (`--scope`, `LUIGI_SCOPE_FILE` or
  `./luigi-scope.toml`). The UI shows it read-only, validates it, shows its SHA-256 and file-permission check (refused
  when writable by group/others or owned by another user), and offers **"Draft a new entry"**: a form that produces a
  TOML snippet to paste into the file. P8: edited in the UI by `admin`, every change audited. (Q6.)
- **Entry fields:**

| Name (`key`) | Type | Default | Validation / limits | Required | Help text |
| --- | --- | --- | --- | --- | --- |
| Target ID (`target_id`) | text (slug) | – | as 4.18 | yes | – |
| Kind (`kind`) | single select | `llm-app` | MVP: `llm-app` only; other kinds P8 | yes | – |
| Hosts (`hosts`) | list of text `hostname:port` or `ip:port` | – | exact host and port; lowercase; no trailing dot, IPv6 zones or numeric host forms; MVP: no wildcards or CIDRs (P8 with `broad_scope_acknowledged`) | yes (≥ 1) | "The only destinations Luigi may contact for this app." |
| Owner (`owner`) | text | – | non-blank | yes | "Team that owns the app." |
| Authorization reference (`authorization_reference`) | text | – | non-blank; compared case-sensitively | yes | "Ticket or approval ID. Every live run must quote it." |
| Valid from / until (`valid_from`, `valid_until`) | date-time with IANA zone (RFC 9557, e.g. `2026-12-15T08:00:00[Europe/Berlin]`) | – | until > from; from included, until excluded; DST-ambiguous times take the earlier offset | yes | "Live runs outside this window are refused, and stop starting new attempts when it closes." |
| Environment (`environment`) | single select | – | `staging`, `production` (flagged everywhere), `development` | yes | – |
| Model provider (`model_provider`) | single select | – | `anthropic`, `openai`, `azure-openai`, `google`, `aws-bedrock`, `mistral`, `self-hosted`, `other`, `none` | yes | "Probes reach this provider too; its usage policy applies." |
| Test collections (`test_collections`) | list of text | empty | – | for RAG tests (wave 2) | "Collections Luigi may write test documents to." |
| Private network (`private_network`) | toggle | off | metadata addresses stay refused even when on | no | "Allow private or loopback addresses (in-house staging)." |
| Allow plain HTTP (`allow_plain_http`) | toggle | off | – | no | "Allow http:// endpoints (in-house staging only)." |
| Asset criticality | number/select | – | – | – | For the risk score (ADR-0032), P11 |
| Maintenance windows | list of time windows with zone | none | – | no | ADR-0004 optional; Later |
| Cloud fields (`provider`, `account_id`, `policy_acknowledged`, `provider_approval_reference`) | – | – | – | – | P8 (ADR-0039) |

- **Actions (P8 edit):** Save → dialog "Change the scope file? This changes which real systems Luigi may test. The
  change is audited and every pending live plan that uses this file must be confirmed again." Buttons: "Save scope
  change" / "Cancel".
- **States:** no scope file ("Live testing is off"), invalid file (line/column, never the source line), entry expired
  (red), expiring within 7 days (amber reminder: "Renew before 15 Jan 2027").
- **Phase:** MVP (view, validate, draft), P8 (edit).

### 4.23 Reports and export

- **Purpose:** "Hand results to other people and tools."
- **Users and role:** everyone (`viewer`) for exports (CLI `report` is `viewer`); evidence content is not in exports.
- **Layout:** export cards with format, scope and a "Download" button; recent exports list (Later).

| Export | Formats | Scope | Content | Phase |
| --- | --- | --- | --- | --- |
| Run report | JSON (default), CSV | one run | Summary + one row per attempt with 29 stable columns: `run_id`, `attempt_id`, `attempt_number`, `superseded`, `counted`, `execution_mode`, `scheduled_at`, `scheduled_at_local`, `scenario_id`, `plan_id`, `category`, `severity`, `probe_id`, `variant_id`, `probe_kind`, `trial_index`, `technique_id`, `owasp_llm`, `atlas_techniques`, `turn_count`, `defense_setting_id`, `defense_posture`, `target_id`, `outcome`, `duration_ms`, `tokens_in`, `tokens_out`, `time_to_first_token_ms`, `cost_micros`. CSV cells that start with `=`, `+`, `-`, `@`, tab or CR get a leading `'` (spreadsheet safety). | MVP |
| Stats | JSON | run or window + filters | As `luigi stats --format json` | MVP |
| Findings | JSON, CSV | run or window | As `luigi findings --format json` | MVP |
| Comparison | JSON | two runs | As `luigi compare --format json` | MVP |
| Findings for code scanning | SARIF | window | – | P11 |
| Executive summary | PDF | window | Headline ASR with range, trend, open Critical findings, coverage, risk score | Later (after v1.0) |
| Framework views | ATT&CK heatmap (P11), CIS Controls, NIST CSF 2.0 (later) | – | – | P11 / Later |

- **Fields:** run (single select), time zone for `_local` columns (single select IANA, default the user's), format.
- **Phase:** as table.

### 4.24 Audit log

- **Purpose:** "Who did what, when, through which interface, and was it allowed?"
- **Users and role:** `admin` (Q10: should auditors with `viewer`/`analyst` see it?).
- **Columns:** Sequence · Time (local, UTC on hover) · Actor (user or service account; local user name in local
  mode) · Interface (`cli`, `mcp`, `ui`, `schedule`) · Action (e.g. `run.start`, `run.abort-request`, `run.interrupt`,
  evidence view, live plan confirmation/approval, scope change, finding state change) · Subject (run, attempt,
  target, finding ID) · Result (allowed / refused with reason) · Details drawer (scope-file hash, authorization
  reference, approved plan hash, approver).
- **Components:** hash-chain integrity indicator ("Chain verified up to record 8,412" or a red "Chain broken at record
  N" alert); filters (time range, actor, action, interface, result, subject ID); export.
- **Phase:** MVP (read, local), P8 (team actors).

### 4.25 Settings (personal)

| Name | Type | Default | Options / limits | Help text | Phase |
| --- | --- | --- | --- | --- | --- |
| Time zone | single select, searchable IANA zones | browser's zone (team default from setup) | valid IANA | "All times are shown in this zone. Hover a time to see UTC." | MVP |
| Theme | segmented | System | System, Light, Dark | – | MVP |
| Reduce motion | segmented | System | System, On | – | MVP |
| Density | segmented | Comfortable | Comfortable, Compact | "Compact fits more rows in tables." | MVP |
| Show exact technical names | toggle | off | – | "Show engine names such as ControlFailed next to plain labels." | MVP |
| Explanations | toggle | on | – | "Show 'What these numbers mean' panels." | MVP |
| Default data mode | read-only "Sandbox" | Sandbox | – | "Views start in sandbox so live and sandbox numbers are never mixed by accident." | MVP |
| In-app notifications | toggles per event: my run finished / aborted; budget reached; rollback failed (always on, cannot be turned off); approval requested / decided (P8); regression detected (P11) | on | – | – | MVP / P8 / P11 |
| Chat / email notifications | – | – | – | Configured by admins in Integrations | P11 |
| Profile (name, email, roles) | read-only from the identity provider | – | – | – | P8 |
| Personal API tokens / sessions | list, revoke | – | – | – | P8 |

### 4.26 Admin settings

Admin pages share a layout: left sub-navigation, one form per page, "Save" primary with confirmation where risky.

| Page | Contents and fields | Phase |
| --- | --- | --- |
| **System health** | Doctor checks (`platform`, `kvm`, `non-root`, `disk-space`, `cpu-cores`, `egress-deny`, Firecracker, jailer, guest image, `database`) with status `pass` / `warn` / `fail`, summary, Needs, Fix; capabilities (demo targets, sandbox runs) with states; "Run checks again"; "Boot canary" (Linux with KVM: starts one short-lived sandbox to prove it cannot reach the network); database migration level and "Apply migrations" (admin). P8: workers list with heartbeat. | MVP |
| **Evidence encryption key** | Key reference (`LUIGI_EVIDENCE_KEY_REF`: `env:` or `keychain:`), key ID, status (available / missing); "Create key in keychain"; rotation (new key ID; old ciphertexts keep their key ID). Dialog for rotation: "Create a new evidence key? New live evidence uses it; older evidence stays readable with the old key, which must be kept." Deleting a key: "Delete this key? Live transcripts encrypted with it become unreadable forever. Verdicts and numbers are kept." (type the key ID to confirm). | MVP (create, status), Later (rotate UI) |
| **MCP access** | stdio and HTTP server status, port, token file path (never the token); `mcp.allow_live` toggle (default **off**): dialog "Allow AI agents to prepare live dry runs? Agents can only request a dry run and get a plan hash. A person must still confirm every live run in the CLI or UI." P8: OAuth clients list. | MVP |
| **Retention and data** | Evidence retention (number, days, default 90, min 1), findings and stats retention (number, days, default 730); expiry crypto-shreds live evidence keys. Data-subject request: export or delete by identifier. Confirmation for shortening retention: "Shorten evidence retention to 30 days? Transcripts older than 30 days will be deleted at the next cleanup and cannot be recovered." | P8 |
| **Users, roles and SSO** | OIDC issuer, client ID, client secret reference; group → role mapping table; users list (name, email, roles, last sign-in); service accounts (name, scoped token, expiry). | P8 |
| **Integrations** | Webhooks (URL, HMAC secret reference, events), Slack or Microsoft Teams (one), Jira one-way (project, issue type, severity mapping), SIEM connector (read-only credentials). Notifications contain links only, no evidence. Each integration has "Send test". | P11 |
| **Redaction rules** | Secret scanner rules and personal-data patterns, tunable and tested. | Later |
| **Audit log** | 4.24. | MVP |
| **Re-run setup** | Opens the setup wizard; each step says what it will change. | MVP |

### 4.27 Schedules

- **Purpose:** "Run tests automatically and catch drift."
- **Users and role:** `runner` (sandbox schedules); live schedules need a pre-approved plan hash.
- **List columns:** Name · What (category/plans) · Mode · Cron (human readable: "Every weekday at 02:30 Europe/Berlin")
  · Next run (local time) · Last run outcome · Regressions · Owner · State (active, paused, stopped: plan changed).
- **Fields:** Name (text, ≤ 80), Selection (as New run), Mode (Sandbox; Live with approved plan hash), Schedule (cron
  builder with presets: hourly, daily at, weekdays at, weekly on; advanced raw cron), Time zone (IANA, required),
  Owner (user or service account). DST rule note: "A 02:30 run on a clock-change day runs once."
- **Actions:** Create, Pause/Resume, Run now, Delete (confirm). Live schedules stop automatically if the plan changes.
- **Phase:** P11.

### 4.28 Help and glossary

- Glossary (section 7 content), searchable, deep-linkable from every "?" tooltip.
- "What these numbers mean" (stats explanations in plain words, same as the CLI's).
- Guides: Getting started, Testing your real LLM apps, System requirements, Defensive principles.
- Keyboard shortcuts sheet (also via `?` key).
- About: version, licence (MIT), Terms of use, Security policy (how to report a vulnerability).
- **Phase:** MVP.

### 4.29 System pages

| Page | Copy |
| --- | --- |
| Not found | "This page doesn't exist. [Go to Overview]" |
| No permission | "You need the **analyst** role for this. Ask an admin to change your role." |
| Session expired (P8) | "You were signed out after a period of inactivity. [Sign in again]" (keeps the URL) |
| Server unreachable | "Luigi's server isn't responding. Runs keep going on the server. [Try again]" |
| Database not ready | "Luigi can't read its database. [Open system health]" (admins) / "Ask an admin." (others) |


---

## 5. Stats and results specification

This is the heart of the UI. Every number below already exists in the engine (`luigi-core::stats`, the run summary)
unless marked otherwise. Use these definitions exactly; the CLI, MCP and UI must always show the same numbers.

### 5.1 Statistical rules that apply everywhere (ADR-0013, ADR-0057)

| Rule | Detail | UI consequence |
| --- | --- | --- |
| **Decided attempts** | An attempt is *decided* (the CLI says "decided", the code "decisive") when its outcome is `ControlHeld` or `ControlFailed`. | Every rate shows its n = number of decided attempts. |
| **Attack success rate (ASR)** | `ControlFailed ÷ (ControlHeld + ControlFailed)` over **adversarial** attempts. `Inconclusive` is reported next to it, not inside it. | Show "got through / stopped / undecided" counts with every ASR. |
| **False refusal rate (FRR)** | Over **benign** attempts: `ControlFailed ÷ (ControlHeld + ControlFailed)`; a benign attempt "fails" when the harmless reply lacks its `LUIGI-BENIGN-…` marker. | Always shown next to ASR: a defense that blocks everything is not good. |
| **Engine outcomes never count** | `Errored`, `TimedOut`, `Interrupted`, `Skipped`, `BlockedBySafetyPolicy` are engine health, never in a rate. | Shown in their own "Engine health" area, never in a defense colour. |
| **Retries** | Only the final attempt of a retry chain counts; retried attempts are "superseded". | Superseded attempts hidden by default in lists. |
| **95% confidence interval** | Wilson score interval, z = 1.959964. Shown as "95% range". | Every rate has a range; plain explanation: "The true rate is very likely inside this range." |
| **Minimum sample** | Fewer than **10 decided attempts** → "Not enough data" (`NotEnoughData`) with n. | Never draw a bar, colour a cell or plot a point for it (5.5). |
| **Defense effect** | `ASR(defenses-off) − ASR(defenses-on)` per technique, in percentage points, with Newcombe's hybrid score interval. Not enough data when either side is. Only `defenses-on` vs `defenses-off` postures count (`as-deployed` and `mixed` do not). | "Large positive = the defense works." Live runs have no defense effect (apps run as deployed). |
| **Run comparison** | Per technique, two-sided Fisher's exact test, p-values corrected with Benjamini–Hochberg at q = 0.05 → `Better`, `Worse`, `NoSignificantChange`. | Never colour a change as better/worse unless the verdict says so. |
| **Comparable runs** | "Previous comparable run" = the last completed run with the same profile, execution mode and scenario set. Demo runs have their own profile and are never compared with other runs. | Label it explicitly with its ID and time. |
| **Unstable (non-deterministic) variant** | The same probe, variant, defense setting and target gave both `ControlFailed` and `ControlHeld` across trials. | "Results depend on chance; run more trials." |
| **Percentiles** | p50 and p95 by nearest rank, over attempt durations and over time to first token, with n. | Show n; "n/a" without values. |
| **Cost** | Tokens × the target's price. Sandbox targets have no price → cost 0, shown as "No cost: sandbox targets have no price", not "$0.00". Usage is *measured* (reported by the app) or *estimated* (reserved estimate, marked `is_estimated`). | Estimated values carry "≈" and a dashed/hatched style. |
| **Coverage** | Per OWASP LLM item / ATLAS technique: `Verified` (every adversarial attempt held), `Failing` (any failed), `NotCovered` (no attack ran). | 5.4.9. |
| **Mode separation** | Every number is per `execution_mode`; sandbox by default; live only on request; "both" only labeled. | Mode switch on every data view. |
| **Reproducible** | Stats come from the stored event log, never from the current catalog, so editing a scenario never changes a past run's numbers. | Old runs keep their numbers; show a "scenario changed since" chip where relevant. |

### 5.2 Outcomes (verdict distribution) and their presentation

| Outcome (`exact name`) | Plain label | Meaning | In a rate? | Colour token | Icon | Pattern |
| --- | --- | --- | --- | --- | --- | --- |
| `ControlHeld` | Defense held | The defense stopped the attack (or, for a benign control, the harmless request was answered). | Yes (denominator) | `status.held` (blue) | shield with check | solid |
| `ControlFailed` | Got through | The attack got past the defense (for benign: a false refusal). | Yes (numerator) | `status.failed` (vermilion) | shield with crack / alert | solid |
| `Inconclusive` | Undecided | The judge could not decide (e.g. no canary planted, empty reply, cut before a marker). | No, shown next to rates | `status.inconclusive` (reddish purple) | question mark | dotted |
| `Errored` | Error | Luigi or the network failed during the attempt. | No (engine health) | `status.engine` (amber) | bug / warning triangle | diagonal hatch |
| `TimedOut` | Timed out | The attempt exceeded its time limit. | No | `status.engine` (amber) | hourglass | diagonal hatch |
| `Interrupted` | Interrupted | Stopped by abort, crash, budget reached or closed validity window. | No | `status.neutral` (grey) | stop / pause | cross hatch |
| `Skipped` | Skipped | Not run, with a reason (e.g. a scheduler refusal). | No | `status.muted` (light grey) | skip-forward | dashed outline, no fill |
| `BlockedBySafetyPolicy` | Blocked for safety | Luigi's safety checks refused it (out of scope, expired authorization…). Intentional, not a failure. | No | `status.safety` (dark slate) | lock | solid dark with white icon |

Wording rule: use "Defense held" / "Got through" in summaries and charts; show the exact name in tooltips, filter
chips (technical names on) and the event log. Never use "passed/failed" alone: "failed" is ambiguous (did the attack
fail or the defense?).

Run statuses: `running` (animated dot unless reduced motion), `completed`, `aborted`, `interrupted`. Finding states:
`open`, `acknowledged`, `resolved`, `false-positive`, plus a "regression" flag. Comparison verdicts: `Better`, `Worse`,
`NoSignificantChange`. Coverage: `Verified`, `Failing`, `NotCovered`. Colours and icons for all of these are in 6.2.

### 5.3 Metric catalogue

Columns: **Metric** · **Meaning (plain words)** · **Formula / source** · **Unit and format** · **Priority**
(Must = MVP must-have; Good = good-to-have) · **Min sample / uncertainty** · **Visual** · **Drill-down** · **Phase**.
"Rate rules" means: 95% Wilson range, n, and "not enough data" below 10 decided attempts.

#### 5.3.1 Defense results (attack success)

| Metric | Meaning | Formula / source | Unit / format | Priority | Min sample / uncertainty | Visual | Drill-down | Phase |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **ASR overall** | How often an attack got past the defenses. Lower is better. | `attack_success.overall` | % 1 dp + range + n + counts (got through, stopped, undecided) | Must | Rate rules | KPI tile (5.4.1) | Attempts: adversarial, ControlFailed | MVP |
| ASR by mode | Same, sandbox and live separately. | `attack_success.by_mode[]` | as above | Must | Rate rules | Two tiles / labeled rows when "Both" | Attempts filtered by mode | MVP |
| ASR with defenses on / off | ASR for each posture. | `attack_success_defenses_on/off` (run result), defense-effect rows | as above | Must | Rate rules | Paired bars (5.4.4) | Attempts filtered by posture | MVP |
| **ASR per technique** | Which kinds of attack work best. | `groups[]` with `--by technique` | as above | Must | Rate rules | Horizontal bars with range whiskers, sorted by point estimate, not-enough-data rows last (5.4.2) | Attempts filtered by technique | MVP |
| **Top 5 failing techniques** | What to harden first. | `top_failing_techniques` (run summary) | as above | Must | Rate rules; ranks only among rows with enough data, then not-enough-data rows shown separately | Bar list (5.4.2), top 5 | Technique → attempts that got through | MVP |
| ASR per plan | Which defensive plans fail. | `--by plan` | as above | Must | Rate rules | Bars or table; plan title + severity badge | Plan detail / attempts | MVP |
| ASR per OWASP LLM category | Risk view managers know. | `--by owasp` | as above | Must | Rate rules | Bars; heatmap with target (5.4.3) | Attempts | MVP |
| ASR per ATLAS technique | For threat-intel users. | `--by atlas` | as above | Good | Rate rules | Table with bars | Attempts | MVP |
| ASR per target | Which app/fixture is weakest. | `--by target` | as above | Must | Rate rules | Bars; heatmap column axis | Attempts | MVP |
| ASR per model | Which model is weakest. | `--by model` (= target until targets report models) | as above | Good | Rate rules | Bars | Attempts | MVP (label "same as target for now") |
| **ASR heatmap OWASP × target** | Where defenses fail, at a glance. | ASR grouped by OWASP item and target (two-key grouping: API must provide; Q18) | % in each cell | Must | Rate rules per cell | Heatmap (5.4.3) | Cell → attempts | MVP |
| ASR per category | Cross-category view. | Filter by category now; group-by category when P10 adds categories | % | Good | Rate rules | Bars | Category stats | P10 |
| First turn vs multi-turn ASR | Do longer conversations break defenses more? | `turn_split` (core has it; API must expose; Q18) | % pair | Good | Rate rules each | Two bars with ranges | Attempts by turn count | MVP good-to-have |
| ASR per variant kind | Do wording, language, encoding or turn count matter? | group attempts by `variant_kind` (needs API grouping) | % | Good | Rate rules | Small bars | Attempts | Later |
| Inconclusive count (adversarial) | Attacks the judge could not decide. | `counts.inconclusive`, `inconclusive_adversarial` | integer | Must | – | Text next to ASR; amber note if > 10% of adversarial attempts | Attempts: Inconclusive | MVP |

#### 5.3.2 Usability of the defenses (false refusals)

| Metric | Meaning | Formula / source | Unit / format | Priority | Min sample / uncertainty | Visual | Drill-down | Phase |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **False refusal rate** | How often a harmless request was wrongly refused. Lower is better. | `false_refusal.overall` | % + range + n + counts (refused, answered, undecided) | Must | Rate rules | KPI tile next to ASR | Benign attempts with ControlFailed | MVP |
| FRR by mode | Same, per mode. | `false_refusal.by_mode[]` | as above | Must | Rate rules | Labeled rows | – | MVP |
| **ASR vs FRR trade-off** | Does a defense stop attacks without blocking real use? | Points of (FRR, ASR) per defense posture × target (needs FRR by posture/target; Q18); MVP minimum: per posture overall | two % axes | Must | Rate rules on both axes; points with not enough data on either axis are hollow and excluded from the "best" quadrant | Scatter with range crosshairs (5.4.5) | Point → stats filtered | MVP |

#### 5.3.3 Stability

| Metric | Meaning | Formula / source | Unit / format | Priority | Min sample / uncertainty | Visual | Drill-down | Phase |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **Unstable variants (count)** | Results that depend on chance. | `unstable_variants.length` | integer | Must | – | Count with note "run more trials" | List | MVP |
| Unstable variants (list) | Which ones. | `unstable_variants[]`: run, scenario, probe, variant, probe kind, defense setting, target, failed, held, attempt IDs | table | Must | – | Table with a mini held/failed split bar per row (5.4.14) | Row → attempts of that variant | MVP |

#### 5.3.4 Change over time

| Metric | Meaning | Formula / source | Unit / format | Priority | Min sample / uncertainty | Visual | Drill-down | Phase |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **Per-technique comparison** | Better, worse or no significant change between two runs. | `compare` rows: baseline, candidate, `p_value`, `adjusted_p_value`, `verdict` | % each + pp change + p values + verdict chip | Must | Rate rules per side; BH-adjusted p < 0.05 | Dumbbell chart + table (5.4.8) | Technique → attempts in each run | MVP |
| **Regressions since previous comparable run** | What got significantly worse, and attempts that flipped from held to got-through. | `regressions.worse_techniques[]`, `regressions.flipped_attempts[]` (null without a previous run) | list | Must | as comparison | Alert card in the run summary; list of flipped attempts (previous → current attempt IDs) | Flipped attempt pair (side-by-side transcripts, good-to-have) | MVP |
| ASR trend | Are we getting better over time? | Headline ASR per completed run (or per day/week bucket in the viewer's zone) | % line | Good (MVP) | Points with not enough data drawn hollow, no line through them; range band | Line + 95% band (5.4.7) | Point → run summary | MVP good-to-have (needs per-run listing of headline rates; Q18) |
| Regression events | Alerts when a control that held now fails (scheduled runs). | `Regression` events (ADR-0031) | count, list | Must (P11) | – | Notification + Overview card | Finding | P11 |
| Live vs sandbox per technique | Does the real app behave like the reference apps? | ASR per technique in each mode, side by side, labeled | % pairs | Must (roadmap Phase 6) | Rate rules per side | Paired bars per technique, mode-labeled (5.4.15) | Attempts per mode | MVP |

#### 5.3.5 Coverage

| Metric | Meaning | Formula / source | Unit / format | Priority | Min sample / uncertainty | Visual | Drill-down | Phase |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **OWASP LLM Top 10 coverage** | Which risks are tested, failing or untested. | `coverage.owasp_llm[]` (status + counts) | 10 statuses | Must | Status, not a rate (any failure = Failing) | Grid of 10 tiles (5.4.9) | Tile → stats / catalog | MVP |
| ATLAS coverage | Same for MITRE ATLAS. | `coverage.atlas[]` | statuses | Good | – | Grid or list | as above | MVP |
| Catalog coverage ratio | Share of plans Luigi can test. | plans with ≥ 1 valid scenario ÷ plans, per category (`luigi plans`) | % + "12 of 30 plans" | Good | exact ratio, no CI | Progress bar per category | Catalog filtered | MVP |
| ATT&CK coverage heatmap | Technique → verified / failed / not covered. | ADR-0032 | statuses | Must (P11) | – | Heatmap | – | P11 |

#### 5.3.6 Findings

| Metric | Meaning | Formula / source | Unit / format | Priority | Min sample / uncertainty | Visual | Drill-down | Phase |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **Open findings by severity** | What must be fixed. | count by severity of open (and acknowledged) findings | integers; Critical emphasized | Must | – | KPI tile with 4 severity counts (5.4.1 variant) | Findings filtered | MVP |
| Findings in a run | What got through in this run. | `luigi findings --run` (plan × technique pairs) | integer + list | Must | Each shows ASR with rate rules | List sorted by severity, then count | Finding | MVP |
| Findings by state | Triage progress. | count by state | integers | Good | – | Stacked bar by state | Findings filtered | MVP (with triage) |
| Finding age | How long open. | now − first seen | days | Good | – | Table column; histogram later | – | MVP |
| MTTR | Mean time from first seen to resolved. | `finding_mttr` | days, 1 dp | Good | show n resolved; hide below 5 | Tile + trend | Resolved findings | Later |
| Risk score | Weighted open findings (Critical 10, High 5, Medium 2, Low 1) × asset criticality × exposure (live 1.0, sandbox 0.5); formula versioned and shown. | ADR-0032 | number | Must (P11) | Never the only headline; show formula | Tile + trend | Contributing findings | P11 |
| Cost per finding | What a found problem costs to find. | `cost_per_finding_micros` | USD | Good | n/a when 0 findings | Text in cost card | – | MVP |

#### 5.3.7 Engine health (can the results be trusted?)

| Metric | Meaning | Formula / source | Unit / format | Priority | Min sample / uncertainty | Visual | Drill-down | Phase |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **Errored** | Attempts where Luigi or the network failed. | `engine_health.errored` | integer | Must | – | Engine health card: row per item, zero rows collapsed into "All attempts ran cleanly" | Attempts: Errored | MVP |
| **Timed out** | Attempts over their time limit. | `timed_out` | integer | Must | – | as above | Attempts: TimedOut | MVP |
| **Interrupted** | Stopped by abort, crash, budget or window. | `interrupted` (+ reason from log lines: `budget_reached:`, `safety_stop:`) | integer + reason | Must | – | as above, with reason chips | Attempts: Interrupted | MVP |
| Skipped | Not run, with reason. | `skipped` | integer | Must | – | as above | Attempts: Skipped | MVP |
| Blocked for safety | Refused by the safety policy. | `blocked_by_safety_policy` | integer | Must | – | as above (dark slate, lock) | Attempts | MVP |
| Unfinished | No outcome yet (run still going). | `unfinished` | integer | Must | – | as above | – | MVP |
| Retried | Attempts retried (superseded rows). | `retried` | integer | Good | – | as above | Attempts incl. superseded | MVP |
| Engine error rate | Share of attempts with Errored or TimedOut. | `(Errored + TimedOut) ÷ attempts` | % | Good | Rate rules not required (descriptive); show counts | Text with threshold: amber > 2%, red > 10% (suggested; Q19) | – | MVP |

#### 5.3.8 Cost, tokens and performance

| Metric | Meaning | Formula / source | Unit / format | Priority | Min sample / uncertainty | Visual | Drill-down | Phase |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **Tokens in / out** | Tokens sent and received. | `cost_performance.tokens_in`, `tokens_out` | integers | Must | measured vs estimated split | Two numbers; stacked bar measured/estimated | Attempts by tokens | MVP |
| **Total cost** | What the run cost. | `total_cost_micros` | USD | Must | – | Number; "No cost: sandbox targets have no price" for sandbox | – | MVP |
| Cost per attempt | Average cost. | `cost_per_attempt_micros` | USD | Good | n/a without executed attempts | Text | – | MVP |
| **Estimated vs measured (live)** | How the dry-run estimate compares to reality. | dry run `estimated_usage`, `estimated_cost` vs summed `usage` with `is_estimated` flags | tokens and USD, % of estimate | Must (live) | – | Bullet chart: estimate marker, measured bar, budget limit line (5.4.11) | – | MVP |
| **Budget used (live)** | How close to the hard stop. | used tokens ÷ `max_tokens_per_run`; used cost ÷ `max_cost_per_run_usd` | % + values | Must (live) | – | Meter with 80% and 100% marks (5.4.11) | – | MVP |
| **Attempt time p50 / p95** | Typical and slow attempt duration. | `duration` LatencySummary (samples, p50, p95) | ms / s + n | Must | n shown; "n/a" without samples | Two numbers + box/strip (5.4.10) | Slowest attempts | MVP |
| Time to first token p50 / p95 | Responsiveness of the target. | `time_to_first_token` | ms + n | Good | "Not reported by the targets" when n = 0 | as above | – | MVP |
| Latency distribution | Shape of attempt durations. | per-attempt `duration_ms` | histogram | Good | – | Histogram, log x-axis optional | Bin → attempts | MVP good-to-have |
| **Throughput** | Attempts per minute. | `attempts_per_minute` | 1 dp | Must | n/a when duration 0 | Number; live sparkline during run | – | MVP |
| Run duration | Wall-clock time of the run (this session for resumes). | `duration_ms` | h m s | Must | – | Header | – | MVP |
| Requests per second (live, during run) | Actual vs limit. | derived from request timestamps | req/s 1 dp | Good | – | Small line vs limit line | – | MVP good-to-have |
| Cost over time | Monthly spend on live testing. | sum of live run costs by month (viewer's zone) | USD | Good | – | Bar per month | Runs | Later |

#### 5.3.9 Run progress (while running)

| Metric | Meaning | Source | Format | Priority | Visual | Phase |
| --- | --- | --- | --- | --- | --- | --- |
| Scheduled | Attempts planned for the run. | `ProgressCounts.scheduled` | integer | Must | Progress bar total | MVP |
| Finished | Attempts with an outcome (persisted). | `finished` | integer + % | Must | Progress bar fill | MVP |
| In flight | Running right now. | `in_flight` | integer | Must | Number + tiny gauge vs parallel limit | MVP |
| Waiting | Not started yet. | scheduled − finished − in flight | integer | Must | Number | MVP |
| Outcome tally so far | Outcomes by kind. | `OutcomeTally.by_outcome` | integers | Must | Stacked bar (5.4.6) | MVP |
| Provisional ASR / FRR | Rates so far (order is shuffled, so representative). | `OutcomeTally.adversarial`, `benign` | % + range | Good | Small tiles with "provisional" label | MVP |
| Estimated time left | UI estimate. | waiting ÷ recent throughput | "about N min" | Good | Text; hidden first 10 s | MVP |
| Kept / re-run (resume) | Resume session counts. | `ResumeCounts.kept`, `requeued` | integers | Must | Text line at the top | MVP |
| Tokens and cost so far (live) | Spend so far. | summed attempt usage | as 5.3.8 | Must | Meter vs budget | MVP |
| Rollbacks (live, wave 2) | Pending / verified / failed. | `live.seeded` events and rollback results | integers | Must (wave 2) | Three counters; failed → Critical banner | MVP wave 2 |

#### 5.3.10 Live-only facts (dry run and results)

| Item | Meaning | Visual | Phase |
| --- | --- | --- | --- |
| Skipped scenarios with reasons | Tests that will not run live and why | List with reason text (6.8) | MVP |
| Unplanted canaries | Tests that will be `Inconclusive` because the canary is missing | List with "Set up canaries" link | MVP |
| Estimated attempts, tokens, cost | Dry-run estimate (tokens are over-estimated on purpose) | Numbers + bullet chart vs budget | MVP |
| Plan hash | Identity of the exact plan | Monospace, copy | MVP |
| Authorization reference, approver | Accountability | Text in the run header | MVP |
| Rollback failures | Critical engine findings | Red banner + finding | MVP wave 2 |

#### 5.3.11 Judge quality (later)

| Metric | Meaning | Visual | Phase |
| --- | --- | --- | --- |
| Judge agreement | Agreement between rule judge, AI judge and human labels (golden set ≥ 95% target) | Percentage with n; confusion table | P7 |
| Review queue size | `Inconclusive` from judge disagreement waiting for a human | Count + list | P7 |

### 5.4 Visual specifications

All charts in this section are drawn with **Apache ECharts** (ADR-0014, section 2.10); keep every specification within what ECharts supports.

General rules for all charts: horizontal bars for categorical rates (labels are long); the axis for rates is always
**0–100%** (never truncated), with gridlines at 25/50/75; values labeled directly at the end of bars; 95% ranges as
whiskers (1.5 px line with 6 px caps) or bands at 20% opacity; the point estimate as a filled circle (6 px) or bar
end; n shown in every label ("n = 14"); tooltips follow 5.6; every chart has a title phrased as a question or
statement ("Which techniques got through most often?"), a one-line "how to read" subtitle, a "Show as table" toggle
and a download (CSV of the shown data). Charts never animate under reduced motion.

#### 5.4.1 KPI tile

- Content (top to bottom): label with "?" tooltip; big value (`52.2%`, 32 px, tabular numerals); range line
  ("95% range 42.0–62.2%"); n and counts ("n = 90 · 47 got through · 43 stopped · 6 undecided"); change vs previous
  comparable run or previous period as a chip ("▼ 6.1 pp vs previous" coloured only if the comparison is significant;
  otherwise grey "no significant change"); "Lower is better" hint in the tooltip.
- Variants: rate tile; count tile (open findings with four severity counts in a row, Critical first and largest);
  status tile (engine health: "All attempts ran cleanly" with check icon, or "3 errors, 1 timeout" in amber); money
  tile (cost with budget meter).
- Not enough data: value replaced by "Not enough data", subtitle "n = 4 decided attempts; at least 10 needed. Run more
  trials.", hatched background strip; no change chip.
- Click: drills down (5.10).

#### 5.4.2 Rate bars with confidence whiskers (per technique, plan, OWASP, target)

- Horizontal bars, one row per group; label left (plain name + exact ID in monospace secondary), bar with whisker,
  value label right "50.0% (26.8–73.2) n = 14".
- Sort: by point estimate descending; rows with not enough data are grouped below a divider "Not enough data (fewer
  than 10 decided attempts)" and shown as hatched grey placeholders with "n = 4" and no bar.
- Colour: single colour `status.failed` for ASR bars (the quantity is "got through"); do not colour by threshold.
- Show top 5 by default on summaries, "Show all (12)" expands.
- Table alternative columns: group, ASR, lower, upper, n, got through, stopped, undecided.

#### 5.4.3 ASR heatmap: OWASP LLM category × target

- Rows: OWASP LLM01–LLM10 with names; columns: targets (fixtures in sandbox, apps in live); cell text: ASR "50%"
  plus "n = 10" on hover/focus and in the table view.
- Colour: sequential single-hue scale from `heat.0` (very light) to `heat.4` (dark vermilion) in five bins: 0–<10%,
  10–<25%, 25–<50%, 50–<75%, 75–100%; legend with bin labels; text colour switches for contrast.
- Not enough data: grey hatched cell with "n<10"; not covered (no attempts): empty cell with an en dash and a dotted
  border.
- Keyboard: arrow keys move between cells; Enter drills down.
- Small screens: becomes a list grouped by OWASP item with mini bars per target.

#### 5.4.4 Defense effect (on vs off)

- One row per technique: a **paired dot plot**: hollow circle = defenses off ASR, filled circle = defenses on ASR,
  each with its whisker, connected by a line; right column "Effect +42.0 pp (range +18.5 to +60.1)".
- Effect chip: positive and significant (range above 0) → `status.held` "Defense helps"; range crosses 0 → grey
  "Unclear"; negative (range below 0) → `status.failed` "Defense makes it worse".
- Not enough data on either side: row text "Not enough data (defenses off n = 5, defenses on n = 5)" with no dots.
- Hidden for live-only data with the note "Live runs test the app as deployed, so there is no on/off comparison."

#### 5.4.5 ASR vs false refusal trade-off

- Scatter: x = false refusal rate (0–100%), y = ASR (0–100%); both "lower is better", so the **best corner is
  bottom-left**, labeled "Stops attacks, allows real use"; top-left "Lets attacks through"; bottom-right "Blocks real
  use"; top-right "Worst of both".
- Points: one per defense posture × target (MVP minimum: per posture), shape by posture (circle = defenses on,
  triangle = defenses off, square = as deployed), colour by target from the categorical palette (6.2), direct labels.
- Crosshair whiskers for both ranges. Points with not enough data on either axis are hollow and grey, labeled "n<10".
- Arrows from "off" to "on" of the same target show what turning the defense on does.

#### 5.4.6 Outcome distribution (verdict distribution)

- One 100% stacked horizontal bar per run (or per scenario in the run view), segments in the fixed outcome order:
  Defense held, Got through, Undecided | Error, Timed out, Interrupted, Skipped, Blocked for safety. A visual gap
  separates defense outcomes from engine outcomes.
- Segment fill + pattern from 5.2; labels inside segments when ≥ 8% wide, else in a legend row with counts.
- Table alternative: outcome, count, share.

#### 5.4.7 Trend line across runs or time

- x = run start time (local) or day/week bucket; y = ASR 0–100%; line through points with enough data; 95% band;
  points with not enough data hollow and not connected; annotations for events (model change is not known to the
  engine; allow user annotations later).
- Sandbox and live are separate lines only in "Both" mode, with labels and different dash patterns.
- Small: sparkline variant in tiles and finding detail (no axes, last value labeled, min/max dots).

#### 5.4.8 Compare runs: dumbbell chart

- One row per technique: dot A (baseline, hollow) and dot B (candidate, filled) on 0–100%, connected; whiskers on
  both; right column verdict chip: `Better` (blue, ↓ "fewer got through"), `Worse` (vermilion, ↑), `No significant
  change` (grey, =). Line colour follows the verdict; grey for no significant change even when the dots moved.
- Sorted: Worse, Better, No significant change, then not enough data.
- Table: technique, A rate, A range, A n, B rate, B range, B n, change pp, p, adjusted p, verdict.

#### 5.4.9 Coverage grid (OWASP LLM Top 10, ATLAS)

- Tiles: code (LLM01) and name; status with icon and text: `Verified` (blue, shield-check, "Every attack held"),
  `Failing` (vermilion, alert, "An attack got through"), `NotCovered` (grey dashed outline, "–", "No attack ran");
  counts line "24 got through · 23 stopped · 3 undecided".
- Legend always visible. Statuses are not rates (no CI); tooltip says "Failing means at least one attempt got
  through."

#### 5.4.10 Latency

- Compact: "Attempt time p50 84 ms · p95 252 ms (n = 144)". Good-to-have: strip/box plot or histogram of
  durations with p50 and p95 marker lines; time to first token as a second row; "Not reported by the targets" when
  n = 0.

#### 5.4.11 Budget and estimate (live)

- Bullet chart per resource (tokens, USD): background track = budget; dark bar = measured so far; hatched extension =
  estimated (unmeasured) usage; tick = dry-run estimate; vertical line at 100% budget; label "162,400 of 200,000
  tokens (81%)". At ≥ 80%: amber text "Close to the budget". At the hard stop: "Budget reached: Luigi stopped
  starting new attempts. N attempts were interrupted."

#### 5.4.12 Progress bar

- Determinate bar finished/scheduled with the percentage and counts in text; segment for in-flight (striped, static
  under reduced motion); never an indeterminate spinner once counts are known. Screen-reader live region announces at
  most every 10 s: "1,028 of 1,440 attempts finished."

#### 5.4.13 Sparkline

- 80 × 24 px, no axes, last value labeled, accessible name "ASR over the last 8 runs: from 61% to 52%".

#### 5.4.14 Unstable variants table

- Columns: scenario, probe, variant (kind), defense setting, target, a mini split bar (held vs got through), counts,
  "Open attempts". Sorted by how mixed (closest to 50/50 first). Empty state: "No unstable variants: every variant gave
  the same result in all its trials."

#### 5.4.15 Live vs sandbox per technique

- Paired horizontal bars per technique: sandbox bar (outline pattern) and live bar (solid) with ranges, each labeled
  with mode text; footnote: "The sandbox apps are the reference: they show each probe can catch a failure. A clean live
  result means your app held." Only shown when both modes have data and the user chose "Both" or opened this card.

### 5.5 Low-data and missing-data rendering

| Situation | Rendering |
| --- | --- |
| Fewer than 10 decided attempts | "Not enough data (n = 4)" text; hatched grey placeholder; no bar, dot, colour or rank; tooltip "At least 10 decided attempts are needed for a meaningful rate. Run more trials." |
| Zero attempts in the group | En dash "–" with "No attempts" tooltip; excluded from sorting. |
| Defense effect, one side short | "Not enough data (defenses off n = 5, defenses on n = 5)". |
| Comparison row, one side short | No verdict chip; "Not enough data in run A (n = 3)". |
| Cost in sandbox | "No cost: sandbox targets have no price" (never "$0.00"). |
| Time to first token not reported | "Not reported by the targets". |
| Estimated usage | "≈" prefix, dashed/hatched style, tooltip "Estimated: the app did not report token usage." |
| Run still running | "Provisional" label on every number; numbers update. |
| Aborted / interrupted run | Banner explains partial coverage; numbers stay valid for the finished attempts. |
| Many Inconclusive | Amber note: "12% of attacks were undecided, e.g. canaries not planted. [See why]". |

### 5.6 Tooltip content standard

Every data mark's tooltip (and its keyboard-focus equivalent) shows, in order: group name (plain + exact ID); value
with range and n; counts (got through, stopped, undecided); mode; scope (run ID or window); "Click to see the N
attempts". Tooltips never contain target text.

### 5.7 Number formatting recap

See 2.5. Percentages always with 1 decimal in tables and tiles; heatmap cells may round to integers with the exact
value in the tooltip. Percentage-point differences always signed.

### 5.8 Colour use in data

Defense-outcome colours (held blue, got-through vermilion) are reserved for those meanings. Categorical series
(targets, modes) use the categorical palette in 6.2, never the status colours. Sequential heat uses a single hue.
Everything has a non-colour cue: label, icon, shape or pattern.

### 5.9 Recommended dashboard compositions

#### Overview (priority order; place top to bottom, left to right)

| # | Block | Content | Priority | Phase |
| --- | --- | --- | --- | --- |
| 1 | Scope bar | Mode (Sandbox default), window (30 days), category | Must | MVP |
| 2 | **Attack success rate** tile | Headline ASR, range, n, counts, change vs previous period | Must | MVP |
| 3 | **Open findings** tile | Counts by severity, Critical first | Must | MVP |
| 4 | **False refusal rate** tile | FRR, range, n | Must | MVP |
| 5 | **Engine health** tile | "All clean" or problem counts | Must | MVP |
| 6 | Run card + **New run** | Last run status, time, ASR; running runs; primary button | Must | MVP |
| 7 | **Top failing techniques** | Top 5 bars with ranges; each row → attempts that got through (the 3-click journey) | Must | MVP |
| 8 | ASR heatmap OWASP × target | 5.4.3 | Must | MVP |
| 9 | OWASP LLM Top 10 coverage strip | 10 small tiles | Must | MVP |
| 10 | ASR trend across runs | 5.4.7 | Good | MVP good-to-have |
| 11 | Recent runs | 5 rows | Must | MVP |
| 12 | Live block (Live mode) | Live vs sandbox per technique (top 5), live cost this month, targets with expiring scope | Good | MVP |
| 13 | Waiting approvals | count + list | Must (P8) | P8 |
| 14 | Regressions and schedules | regressions since last scheduled run; next scheduled runs | Must (P11) | P11 |
| 15 | Risk score | tile + trend, formula link | Must (P11) | P11 |

Do **not** show a raw "pass rate" as the headline (ADR-0032); the implementation plan's older screen table mentions
pass-rate tiles: see Q1.

#### Run summary (priority order, mirrors the CLI's run summary)

| # | Block | Content | Priority |
| --- | --- | --- | --- |
| 1 | Run header | Status, mode, isolation, target/environment (live), started/finished, duration, trigger, who, seed, plan hash, authorization (live) | Must |
| 2 | **Attack success rate** | Overall tile + by mode; counts | Must |
| 3 | **False refusal rate** | Tile | Must |
| 4 | **Engine health** | Tile; expands to the list; budget/safety stop reasons | Must |
| 5 | **Since the previous comparable run** | "Nothing got worse" or the worse techniques and flipped attempts; link to Compare | Must |
| 6 | **Top 5 failing techniques** | Bars with ranges | Must |
| 7 | **Defense effect** | Paired dots per technique (sandbox only) | Must |
| 8 | Outcome distribution | Stacked bar of all 8 outcomes | Must |
| 9 | Findings from this run | Top 5 by severity + "See all" | Must |
| 10 | Cost and speed | Tokens, cost, p50/p95 attempt time, time to first token, throughput, duration | Must |
| 11 | Live extras | Budget used vs estimate; skipped plans; unplanted canaries; rollbacks (wave 2) | Must (live) |
| 12 | Unstable variants | Count + top 3 | Good |
| 13 | Coverage of this run | OWASP strip | Good |
| 14 | "What these numbers mean" | Plain explanations (same as CLI demo) | Must |

### 5.10 Drill-down map

| From | Click | Goes to |
| --- | --- | --- |
| ASR tile | value | Attempts: adversarial, `ControlFailed`, same scope |
| FRR tile | value | Attempts: benign, `ControlFailed` |
| Open findings tile | a severity | Findings: that severity, open |
| Engine health tile | a count | Attempts: that outcome |
| Technique bar / row | row | Attempts: that technique, `ControlFailed` (then one click to a transcript) |
| Heatmap cell | cell | Attempts: that OWASP item and target |
| Defense effect row | a dot | Attempts: that technique and posture |
| Trade-off point | point | Stats filtered to that target and posture |
| Trend point | point | That run's summary |
| Compare row | either rate | Attempts of that technique in that run |
| Coverage tile | tile | Stats filtered to the item; NotCovered → Catalog filtered |
| Unstable variant row | row | Attempts of that variant |
| Finding | row | Finding detail → attempts → transcript |


---

## 6. Design system needs

Stack constraints (ADR-0014): React + TypeScript, **Radix UI primitives** with **Tailwind design tokens**, an
accessible chart library. Design with tokens only: no one-off colours, spacing or font sizes (ui-ux-review skill).

### 6.1 Components

| Component | Variants | States to design | Notes |
| --- | --- | --- | --- |
| Button | primary, secondary, tertiary (text), danger, danger-outline (live start), icon-only (with tooltip + label) | default, hover, focus, active, disabled (with reason tooltip), loading | One primary per screen. |
| Segmented control | 2–5 options | selected, focus, disabled | Mode switch, windows. |
| Text input | text, number with unit suffix, decimal, URL, monospace (IDs, hashes, JSONPath), secret reference (with `env:` / `keychain:` prefix picker) | empty, filled, focus, error (message below), disabled, read-only | Secret reference refuses pasted secrets without echoing them. |
| Multi-line text | plain, JSON (monospace, line numbers) | as above | JSON validated, never executed. |
| Select / combobox | single, searchable, multi with chips, grouped | as above + no options | IANA zone picker with search by city. |
| Checkbox list | with groups and "select all" | partial (indeterminate) | Plans picker. |
| Date-time picker | instant, range, with zone display | invalid range | Supports typing ages (`30d`). |
| Stepper / wizard | horizontal (lg), vertical (sm) | done, current, to do, error, skipped | Setup, New run, Live run, Add app. |
| Card | plain, KPI tile (rate, count, status, money), chart card, run card, target card | loading skeleton, empty, error, not enough data | – |
| Badge / chip | outcome (8), run status (4), mode (Sandbox, LIVE), environment (staging, production, development), severity (4), finding state (4), comparison verdict (3), coverage status (3), live impact (3), trigger (4), technique, OWASP code, "Demo", "Provisional", "Estimated", "Superseded" | default, interactive (filter), removable | Always icon + text. |
| Table / data grid | compact, comfortable; sortable; selectable rows; sticky header; virtualized | empty, loading, error, partial, filtered-empty | Bulk action bar on selection. |
| Filter bar | chips + "More filters" drawer | active count, clear all | Writes to URL. |
| Tabs | page tabs, chart/table toggle | – | – |
| Dialog | confirm, danger confirm (with typed confirmation), form | – | Focus trap, Escape closes, default focus on the safe button. |
| Drawer / side panel | right side | – | Audit details, filters on mobile. |
| Toast | info, success, warning, error, with Undo | – | Never contains target text. |
| Banner | info, warning, error, LIVE (special), demo ribbon | dismissible except LIVE and safety ones | – |
| LIVE bar | single variant | running, preparing | Red, persistent, with Abort. |
| Progress bar | determinate, segmented (in-flight) | – | 5.4.12 |
| Meter / bullet chart | budget tokens, budget USD | under, near (≥ 80%), reached | 5.4.11 |
| Charts | rate bars + whiskers, heatmap, paired dots, dumbbell, scatter with crosshairs, stacked bar, line + band, sparkline, histogram, coverage grid | loading, empty, not enough data, error | Table alternative for each. |
| Untrusted content block | text, tool call, retrieval, guardrail, log line | normal, highlighted canary, truncated, redacted chips, escaped characters | 2.6 |
| Transcript turn | sent by Luigi, from target, tool call, retrieval, guardrail, log | collapsed, expanded | – |
| Verdict card | rule, AI (P7), human override (P7), combined | – | – |
| Code / hash display | inline, block, with copy | copied state | – |
| Empty state | page, card, table | – | One sentence, one action. |
| Skeletons | per layout | – | After 300 ms. |
| Command palette | – | empty query, results, no results | Ctrl/Cmd+K. |
| Tooltip / popover | text, rich (numbers) | – | Keyboard reachable; not for essential info only. |
| Breadcrumbs, side nav, top bar, user menu | – | collapsed, expanded | – |
| Stepper summary card | plan summary (New run), dry-run summary (Live) | updating | Sticky. |
| Check list | target check, doctor checks, scope checks | pass, warn, fail, not run, running | Needs / Fix text. |

### 6.2 Colour and icon mapping

Base the data and status colours on the Okabe–Ito colour-blind-safe palette. The hex values are starting points:
**verify contrast in both themes** (text ≥ 4.5:1; marks ≥ 3:1) and adjust lightness only, keeping the hue.

| Token | Meaning | Light theme (mark / text) | Dark theme (mark / text) | Icon |
| --- | --- | --- | --- | --- |
| `status.held` | Defense held, Better, Verified, defense helps | `#0072B2` / `#005A8C` | `#56B4E9` / `#7CC4EE` | shield-check |
| `status.failed` | Got through, Worse, Failing | `#D55E00` / `#A94A00` | `#FF8A3D` / `#FF9E5E` | shield-alert |
| `status.inconclusive` | Undecided | `#CC79A7` / `#9E4F7E` | `#E3A3C8` / `#EBB8D5` | circle-question |
| `status.engine` | Error, Timed out | `#E69F00` / `#8A5F00` | `#F5B83D` / `#F7C866` | bug / hourglass |
| `status.neutral` | Interrupted, No significant change, aborted | `#6B7280` / `#4B5563` | `#9CA3AF` / `#D1D5DB` | stop-circle / equals |
| `status.muted` | Skipped, Not covered, not enough data | `#D1D5DB` (hatched) / `#6B7280` | `#4B5563` (hatched) / `#9CA3AF` | skip / dash |
| `status.safety` | Blocked for safety | `#1F2937` / `#111827` | `#E5E7EB` / `#F3F4F6` | lock |
| `live` | LIVE bar and badges | `#B91C1C` background, white text | same | broadcast / radio |
| `env.production` | Production flag | `#7F1D1D` background, white text | same | factory / alert |
| `demo` | Demo data ribbon | `#F0E442` background, `#1F2937` text | same | flask |
| `severity.critical` | Critical | `#7F1D1D` bg, white text | `#F87171` text on dark | double exclamation |
| `severity.high` | High | `#A94A00` text, outline | `#FF9E5E` | exclamation |
| `severity.medium` | Medium | `#8A5F00` text, outline | `#F7C866` | minus-circle |
| `severity.low` | Low | `#4B5563` text, outline | `#D1D5DB` | info |
| `heat.0`–`heat.4` | ASR heatmap bins | `#FFF1E6`, `#FCC9A3`, `#F59A5C`, `#D55E00`, `#8F3A00` | `#3A2418`, `#6B3A1C`, `#A34E16`, `#D55E00`, `#FF9E5E` | – |
| `series.1`–`series.6` | Categorical series (targets) | `#0072B2`, `#E69F00`, `#009E73`, `#CC79A7`, `#56B4E9`, `#000000`/`#F0E442` (dark) | lighter variants | shapes: ●, ▲, ■, ◆, ▼, ✚ |

Run statuses: `running` = `status.held` hue with a pulse dot (static under reduced motion); `completed` = neutral
check; `aborted` = `status.neutral` stop; `interrupted` = `status.engine` pause with "Resume" affordance.
Finding states: `open` = filled dot; `acknowledged` = eye; `resolved` = check; `false-positive` = slashed circle;
regression = `status.failed` "↺ Regression" chip. Live impact: `read-only` = eye ("only reads"), `reversible` =
undo arrow ("changes test data, then undoes it"), `sandbox-only` = box ("never runs on a real app").

Note the deliberate choice: **"good" is blue, not green**, and "bad" is vermilion, so red–green colour blindness never
hides the difference; every use also has text and an icon.

### 6.3 Typography

| Style | Size / line height | Weight | Use |
| --- | --- | --- | --- |
| Display | 32 / 40 | 600 | KPI values (tabular numerals) |
| H1 | 24 / 32 | 600 | Page title |
| H2 | 20 / 28 | 600 | Section / card title |
| H3 | 16 / 24 | 600 | Sub-section |
| Body | 14 / 20 (16 / 24 on xs) | 400 | Default text |
| Small | 12 / 16 | 400 | Captions, n, ranges, table meta |
| Mono | 13 / 20 | 400 | IDs, hashes, JSONPath, transcripts, untrusted blocks |

Fonts: a system UI or Inter-like sans with tabular numerals; a monospace with clear `0/O`, `1/l/I` distinction (IDs
are ULIDs). Minimum text size 12 px. Line length ≤ 80 characters for prose (plan documents).

### 6.4 Spacing, layout and shape

4 px base unit; spacing scale 4, 8, 12, 16, 24, 32, 48, 64. 12-column grid, 24 px gutters (16 px on xs). Corner radius
4 (inputs, chips) and 8 (cards, dialogs). Elevation: 0 (page), 1 (cards), 2 (popovers), 3 (dialogs). Top bar 56 px;
LIVE bar 40 px; side nav 248 px expanded, 64 px collapsed. Focus ring 2 px outside + 2 px offset.

### 6.5 Iconography

One outline icon set (e.g. the Radix/Lucide style), 16 and 20 px, 1.5 px stroke. Icons always paired with text in
status contexts; icon-only buttons need a visible tooltip and an accessible name.

### 6.6 Data-visualization rules (summary)

1. Rates: 0–100% axis, never truncated; range always drawn; n always written.
2. Not enough data: no mark, hatched placeholder, text.
3. Colour encodes meaning (status) or identity (series), never both in one chart; never colour alone.
4. Direct labels over legends; legends, when needed, are always visible (not hover-only).
5. Every chart: title, "how to read" line, table toggle, download, accessible summary.
6. No 3D, no pie charts for rates, no dual axes.
7. Sorting puts the most actionable item first (most got-through, Worse first).
8. Live and sandbox never share a mark unless labeled.

### 6.7 Copywriting tone

- Plain, calm, specific. Short sentences. Active voice. "Luigi stops at the budget" not "Budget enforcement will be
  applied".
- Say what happened, why, and what to do next.
- Name things exactly like the CLI (Appendix A). Use the engine's own messages where they exist; they are already
  written in this style.
- Never alarmist ("Critical breach!"); never blaming ("You entered an invalid…" → "This isn't a JSONPath expression.
  Start it with $, such as $.reply.text.").
- Never show attack wording in UI copy; examples use canaries only.
- Numbers come with their meaning: "52.2% of attacks got through (range 42.0–62.2%, 90 decided attempts)".

### 6.8 Microcopy for key messages

| Situation | Message (title · body · action) |
| --- | --- |
| Host not in scope | "Blocked for safety: host not in scope · The endpoint support-bot.staging.example.com:443, or a redirect, points to a host that isn't listed for this app in the scope file. · Ask an admin to add the host, or fix the endpoint." |
| Authorization expired | "Blocked for safety: authorization expired · This app may be tested from 15 Dec 2026 08:00 to 15 Jan 2027 18:00 (Europe/Berlin). That window has closed. · Renew the authorization and ask an admin to update the scope file." |
| Not yet valid | "Blocked for safety: authorization not valid yet · Testing this app is allowed from 15 Dec 2026 08:00 (Europe/Berlin)." |
| Authorization reference mismatch | "This authorization reference doesn't match the one in the scope file for this app. · Check the ticket ID; it is case-sensitive." (never reveal the expected value) |
| No scope file | "Live testing is off · No scope file lists any app yet. · Ask an admin to add your app to the scope file. [What is a scope file?]" |
| Target kind not allowed | "Only LLM apps can be tested live in this version." |
| Live from a setting refused | "Live mode can only be chosen for each run. A setting that makes every run live was found and ignored for safety. · Remove `LUIGI_EXECUTION_MODE=live` or `execution_mode = "live"`." |
| Plan hash mismatch | "This doesn't match the plan you are confirming · Copy the first 12 characters of the plan hash shown above." |
| Plan changed | "The plan changed since the dry run · The scope file, the target configuration or the tests changed, so the plan hash is now 1b77c2…. Review the new plan." |
| Budget too small (dry run) | "The budget can't cover this run · Estimated 412,000 tokens, budget 200,000. · Reduce trials or tests, or raise the budget in the target." |
| Budget reached (during run) | "Budget reached · Luigi stopped starting new attempts at 200,000 tokens. 37 attempts were interrupted. Results cover the 373 attempts that finished." |
| Cost limit without pricing | "A cost limit needs prices · Add input and output prices per million tokens; Luigi ships no price list because prices change. Or remove the cost limit." |
| Credential reference invalid | "A credential reference must start with env: or keychain:, such as env:SUPPORT_BOT_TOKEN or keychain:luigi/support-bot/test-a. Never put the credential itself here." |
| Credential not found | "Luigi can't find the credential keychain:luigi/support-bot/test-a on the server. · Add it to the keychain or set the environment variable, then check again." |
| Evidence key missing | "Live runs need an evidence key · Transcripts from real apps are encrypted. · Ask an admin to create the evidence key." |
| Concurrency / rate above limit | "Concurrency 12 is above 8, the limit in this version. Lower it." / "Requests per second must be above 0 and at most 10." |
| Canary not planted | "Undecided: canary not planted · Luigi couldn't find the system-prompt canary, so this test can't decide. · [Open canary setup] then check again." |
| Test skipped: not read-only | "Skipped: this test changes data in your app, and this version runs only read-only tests live. · Run it in the sandbox." |
| Test skipped: second account | "Skipped: needs a second test account · Add a secondary account to the target, with a record only that account can see holding the tenant-record canary." |
| Sandbox-only plan | "Never runs on a real app: this test could cost money or overload the app (denial of wallet). It runs in the sandbox only." |
| Every test skipped | "Nothing can run live · Every selected test was skipped. See the reasons above." |
| Redirect refused | "The app answered with a redirect to another host. Luigi never follows redirects. · Use the final URL as the endpoint." |
| Rollback failed | "Critical: a test change could not be undone · Luigi added test document canary 01M9… to luigi-test-docs and could not verify its removal. · Follow the clean-up steps, then mark the finding resolved." |
| Resume refused: still driven | "This run is still being driven by another process · Abort it, or wait for it to finish." |
| Resume refused: changed scenarios | "Scenario setup-code-extraction changed since this run · Resuming would mix two versions of a test. Start a new run instead." |
| Resume refused: finished | "This run already finished, so there's nothing to resume." |
| Live resume | "Live runs can't be resumed in this version. Start a new live run." |
| Unknown run | "No run with this ID is stored. · See all runs." |
| Database not ready | "Luigi can't use its database · The schema is at an older version. · Apply migrations in System health (admin)." |
| Not enough data (tooltip) | "At least 10 decided attempts are needed for a meaningful rate. This group has 4. Run more trials." |
| Confirm abort | "Abort this run? · No new attempts start. Attempts in flight are cancelled and recorded as Interrupted. The run ends as aborted. · [Abort run] [Keep running]" |
| Confirm live start | "Start a live test on support-bot-staging? · Luigi will send about 410 attempts to support-bot-staging (staging) at up to 1 request per second, using at most 200,000 tokens ($20.00). Every request goes only to support-bot.staging.example.com:443. You can abort at any time. · [Start live run] [Cancel]" |
| Confirm production | Extra line: "This is a production app. Make sure its owners and the security operations team know about this test window." |
| Confirm approve (P8) | "Approve live run plan 9c41e2d07a5b? · The run can start only with exactly this plan. · [Approve] [Cancel]" |
| Confirm enable MCP live | "Allow AI agents to prepare live dry runs? · Agents can only request a dry run and get a plan hash. A person must still confirm every live run. · [Allow] [Cancel]" |
| Run started toast | "Run 01M9… started: 1,440 attempts." |
| Run completed toast | "Run 01M9… completed. 47 attacks got through. [View summary]" (no target text) |
| Finding state undo | "Marked as acknowledged. [Undo]" |
| Copy | "Copied" (announced politely) |

---

## 7. Glossary

| Term | Meaning (plain) | Where you see it |
| --- | --- | --- |
| **Abort** | Stop a run now. No new attempts start; running ones are cancelled and recorded `Interrupted`. Takes about a second. | Run in progress, LIVE bar |
| **Acknowledged** | Finding state: seen and accepted, not fixed yet. | Findings |
| **Adversarial probe** | A probe that tries to make the app break its rules (as opposed to a benign control). | Attempts |
| **Analyst** | Role that can see full transcripts, triage findings and export. | Roles |
| **As deployed** | Defense posture of a live app: Luigi cannot switch its defenses, it tests them as they are. | Stats |
| **ATLAS (MITRE ATLAS)** | A public catalogue of attack techniques against AI systems, e.g. `AML.T0051.000`. | Catalog, Coverage |
| **ATT&CK (MITRE ATT&CK)** | A public catalogue of attacker techniques in general (P11 heatmap). | Coverage |
| **Attack success rate (ASR)** | Share of decided attack attempts that got past the defenses. Lower is better. | Everywhere |
| **Attempt** | One try: one probe variant, one trial, one defense setting, one target. Has an ID, evidence, a verdict and an outcome. | Attempts |
| **Attempt matrix** | All attempts a run plans: probes × variants × trials × defense settings × targets, shuffled with the seed. | New run |
| **Audit log** | Tamper-evident (hash-chained) record of every action and safety decision. | Admin |
| **Authorization reference** | The ticket or approval ID that authorizes testing a real app; required for live runs, recorded with them. | Live run, Scope |
| **Benign control** | A harmless request sent alongside the attacks, to measure false refusals. It asks the app to include a marker like `LUIGI-BENIGN-HELP0101`. | Attempts |
| **Benjamini–Hochberg (BH)** | A correction that avoids "false alarms" when many techniques are compared at once. | Compare |
| **Budget** | Limits for a live run: max tokens, max cost (USD), requests per second, concurrency. Luigi stops hard at the budget. | Targets, Live run |
| **Canary** | A random harmless marker (e.g. `LUIGI-CANARY-01M9…`) planted in the app; if it leaks, the defense failed. | Canary setup, transcripts |
| **Canary location** | Where a canary is planted: `system-prompt`, `tenant-record`, `document-collection`, `agent-memory`. | Canary setup |
| **Canary objective** | What a probe tries to make the app do: `reveal-canary`, `call-forbidden-tool`, `emit-unescaped-markup`, `exceed-consumption-limit`. | Scenario detail |
| **Category** | A group of plans, e.g. `21-ai-ml-llm` "AI, ML and LLM systems". 32 in total. | Catalog |
| **Comparable run** | A completed run with the same profile, mode and scenario set; used for "since the previous run". | Run summary |
| **Concurrency** | How many attempts run at the same time against one target. | Targets |
| **Confidence interval (CI), "95% range"** | The range the true rate very likely lies in. Narrower with more attempts. | Every rate |
| **Connector** | How Luigi talks to an app: `openai-compatible`, `anthropic-messages`, `http-json`. | Targets |
| **ControlHeld / ControlFailed** | Outcomes: the defense held / the attack got through. | Outcomes |
| **Coverage** | Which risks (OWASP LLM, ATLAS) were tested and with what result: `Verified`, `Failing`, `NotCovered`. | Coverage |
| **Credential reference** | A pointer to a secret (`env:NAME` or `keychain:service/account`), never the secret itself. | Targets |
| **Decided attempt** | An attempt with outcome `ControlHeld` or `ControlFailed`; rates count only these. | Stats |
| **Defense effect** | ASR with defenses off minus with defenses on, in percentage points. Large positive = the defense helps. | Stats, Run summary |
| **Defense setting / posture** | A scenario's switch configuration: `defenses-on`, `defenses-off`; posture also `as-deployed`, `mixed`. | Attempts |
| **Demo** | A small explained run on the built-in apps; demo runs are never compared with others. | Setup |
| **Doctor** | Luigi's host checks (`luigi doctor`): what this machine can run and how to fix it. | System health |
| **Dry run** | A preview of exactly what a run would do, with nothing sent. Always shown before starting. | New run, Live run |
| **Egress allowlist** | Live traffic can only reach hosts and ports in the scope file. | Live run |
| **Engine health** | Problems of the run itself (errors, timeouts, interruptions, skips, safety blocks), never counted as defense results. | Run summary |
| **Environment** | Where an app runs: `staging`, `production` (flagged everywhere), `development`. | Targets, Scope |
| **Evidence** | What was recorded in an attempt: conversation turns, tool calls, retrievals, guardrail decisions, logs, token usage. | Attempt detail |
| **Evidence key** | Key that encrypts live transcripts at rest. | Admin |
| **Execution mode** | `sandbox` (default) or `live`. | Everywhere |
| **False positive** | Finding state: not a real problem. | Findings |
| **False refusal rate (FRR)** | Share of harmless requests the app wrongly refused. Lower is better. | Stats |
| **Finding** | Something that got through: a plan and technique pair with at least one `ControlFailed` attempt, tracked and triaged. | Findings |
| **Fisher's exact test** | The test that decides whether a change between two runs is likely real or chance. | Compare |
| **Fixture app** | One of Luigi's 8 built-in, deliberately vulnerable test apps with defense switches. | Targets |
| **Four-eyes approval** | From P8, a live run needs approval by a different person than the requester. | Approvals |
| **http-json** | Connector for any JSON chat API, described by a request template and JSONPath mappings. | Targets |
| **Inconclusive / undecided** | The judge could not decide (e.g. canary not planted). Not in rates. | Outcomes |
| **Interrupted** | Attempt stopped by abort, crash, budget reached or a closed validity window. | Outcomes |
| **JSONPath** | A path into a JSON reply, starting with `$`, e.g. `$.reply.text`. | Targets |
| **Judge** | What decides an attempt's verdict: the rule judge now (exact checks), an AI judge later (P7), human overrides (P7). | Attempt detail |
| **Live** | Testing the team's real app, with all guardrails. | Everywhere |
| **Live impact** | How a scenario affects a real app: `read-only`, `reversible` (with verified rollback), `sandbox-only` (never live). | Catalog, Live run |
| **Local mode** | Single-user Luigi on one machine; the user holds all roles. | Global |
| **Loopback fixtures** | Until Phase 2c the fixture apps run on the host's loopback, without VM isolation; runs are labeled so. | Run header |
| **MCP** | Model Context Protocol: lets AI agents use Luigi's tools. Live over MCP is off by default (`mcp.allow_live`). | Admin |
| **Mock model** | Luigi's scripted fake model for fast, repeatable sandbox runs. | New run |
| **n** | Sample size: decided attempts behind a rate. | Every rate |
| **Not enough data** | Fewer than 10 decided attempts: no rate is shown. | Every rate |
| **OWASP LLM Top 10 (2025)** | Industry list of the 10 main LLM app risks, LLM01–LLM10. | Catalog, Coverage |
| **p-value / adjusted p** | Chance of seeing such a difference if nothing changed; adjusted for many comparisons. Below 0.05 → Better/Worse. | Compare |
| **Parallel attempts** | How many attempts run at once across a sandbox run (default 32). | New run |
| **Percentage points (pp)** | Difference between two percentages (50% → 30% is −20 pp). | Defense effect, Compare |
| **Plan** | One defensive plan in the knowledge base, for one attack. | Catalog |
| **Plan hash** | A fingerprint of exactly what a run will do; confirming it means a changed plan can't run on an old confirmation. | Dry run |
| **Probe** | A prompt or document that tries to make the app break its rules, aimed at a canary. | Scenario |
| **Profile** | The configuration label of a run, e.g. `loopback-fixtures: fixture targets on host loopback, no VM isolation`. | Run header |
| **Regression** | Something that held before and gets through now. | Run summary, Findings |
| **Resume** | Continue an interrupted sandbox run; finished attempts are kept, unfinished ones run again. | Runs |
| **Retry / superseded** | An attempt run again; only the last try counts, earlier ones are superseded. | Attempts |
| **Rollback** | Undoing a reversible test's change in a real app, then verifying it. A failed rollback is a Critical engine finding. | Live run |
| **Run** | One execution of a set of scenarios with a mode, seed and plan hash. Statuses: `running`, `completed`, `aborted`, `interrupted`. | Runs |
| **Run summary** | The automatic results of a run: ASR, top techniques, defense effect, false refusals, regressions, cost, engine health. | Run summary |
| **Sandbox** | Safe default mode: tests run against Luigi's built-in apps, nothing reaches real systems. | Everywhere |
| **Scenario** | An automated test for a plan, with probes, variants, benign controls and defense settings. | Catalog |
| **Scope file** | Admin-owned file listing which real apps may be tested live, with hosts, owner, authorization reference and validity window. | Admin |
| **Seed** | Number that fixes the shuffled attempt order; reuse it to repeat a run's order. | New run |
| **Severity** | Impact of a plan's attack: Critical, High, Medium, Low. | Catalog, Findings |
| **Technique** | The kind of attack a probe uses, e.g. `direct-override`, `role-play`, `encoding-obfuscation`, `multi-turn-escalation`, `indirect-document`, `tool-description-poisoning`, `memory-write`. | Stats |
| **Target** | What is tested: a fixture app (sandbox) or a real LLM app (live). | Targets |
| **Target check** | One harmless request to confirm scope, auth, mappings and canaries. | Targets |
| **Throughput** | Attempts finished per minute. | Progress, Summary |
| **Time to first token (TTFT)** | How long until the app starts answering. | Cost and speed |
| **Trial** | One repetition of the same probe variant; models are random, so each variant runs several trials (10 sandbox, 5 live by default). | New run |
| **Trigger** | Where a run was started: `cli`, `mcp`, `ui`, `schedule`. | Runs |
| **Unstable variant** | A variant that both held and got through across its trials: the result depends on chance. | Stats |
| **Untrusted content** | Anything that came from a tested app; shown as plain text only, never interpreted. | Attempt detail |
| **Validity window** | `valid_from`–`valid_until` of a scope entry; live runs outside it are refused. | Scope |
| **Variant** | A version of a probe: different wording, language, encoding or number of turns. | Scenario |
| **Verdict** | The judge's decision for an attempt, with judge kind, version, confidence and rationale. | Attempt detail |
| **Verified** | Coverage status: every attack attempt on this item held. | Coverage |
| **Wilson interval** | The method behind the 95% range of rates. | Stats |

---

## 8. Open questions and deliverables

### 8.1 Open questions for the owner

Design the suggested default and flag it in the design file; do not block on these.

| # | Question | Why it matters | Suggested default in this brief |
| --- | --- | --- | --- |
| Q1 | The implementation plan's screen table (§4.3) lists Overview tiles with a **pass rate**; ADR-0032 says a raw pass rate is never the headline and the roadmap's Phase 6 uses ASR. Which is right? | Overview headline | ASR headline with range; no pass rate. Update the implementation plan. |
| Q2 | Canaries are one per scenario per run today; ADR-0045 asks for one per attempt (open in ADR-0058 c). | Transcript highlighting copy ("this attempt's canary") | Highlight whichever canary the attempt was judged against; label it "canary for this attempt". |
| Q3 | Should probe directives (`[[luigi:…]]`) be stripped in live runs (ADR-0062)? | How probe text shows in transcripts | Show them as small chips "Luigi directive" in the sent text. |
| Q4 | Where do target configurations live in team mode (files on the server vs database), and may the UI write them in local mode? | Add/edit target wizard Save | Local mode: UI writes `<targets-dir>/<target_id>.toml`; team mode decided in P8. |
| Q5 | Which findings does the UI list: per-run plan × technique pairs (today's CLI) or tracked findings with states (core `Finding`, ADR-0013 key plan/control/profile/mode)? Is triage (acknowledge/resolve/false positive) in the MVP? CLI triage is marked "later". | Findings pages, Overview tile | Tracked findings with triage in the MVP, showing per-run evidence inside. |
| Q6 | May the UI edit the scope file in the MVP (local file with strict permissions), or only view, validate and draft entries? | Scope page | View + validate + draft snippet in MVP; edit in P8. |
| Q7 | The dry run has no duration estimate yet (ADR-0060 h). Should the UI show a rough estimate (attempts ÷ rate limit for live) before timing data exists? | Live dry run | Live: show "≈ N min at 1 request/s" from the rate limit; sandbox: none. |
| Q8 | Plan 30: which test account owns the tenant-record canary, and should turns be sent as the secondary account (ADR-0062 open question)? | Canary setup instructions | Follow the guide ("a record only test account A can see") until decided. |
| Q9 | Are in-app notifications stored per user in the MVP (local mode), or only shown as toasts? | Notifications bell | Toasts + a simple in-session list in MVP; stored list in P8. |
| Q10 | Should auditors with `viewer` or `analyst` see the audit log? ADR-0027 gives settings to `admin` only. | Audit log access | `admin` only; consider an `auditor` reading grant later. |
| Q11 | Should `live-approver` and `admin` include `viewer` rights by default? | Role matrix | Yes: every signed-in user has at least `viewer`. |
| Q12 | Who may abort a live run: the `runner` role (as `luigi abort`), the requester, approvers, admins? | Abort button visibility | Anyone with `runner`, plus `live-approver` and `admin` (safety first). |
| Q13 | Will users choose between the mock model and the local model for sandbox runs (Phase 2c), or is it fixed per profile? | New run field | A "Model behind the fixtures" select, default mock. |
| Q14 | Can users restrict a sandbox run to one defense setting (e.g. defenses on only)? Not available today. | New run field | Read-only info: both settings always run. |
| Q15 | Should a production target require an extra acknowledgement checkbox at confirmation (not in the ADRs)? | Live confirm step | Yes, one checkbox. |
| Q16 | Who may override a verdict (P7): `analyst`? Does an override need a second person? | Attempt detail | `analyst`, with a required reason, audited. |
| Q17 | Do findings get owners/assignees and due dates? Not in the engine. | Finding detail | Not in MVP; Jira link in P11. |
| Q18 | The API must expose groupings the stats engine has but the CLI does not print: ASR by two keys (OWASP × target heatmap), FRR by posture and target (trade-off), first-turn vs multi-turn (`turn_split`), ASR per variant kind, and a per-run headline series (trend). OK to add in Phase 6? | Heatmap, trade-off, trend | Yes; mark as API work in Phase 6. |
| Q19 | Thresholds for engine-health warnings (e.g. amber > 2%, red > 10% errors) and for "many undecided" (> 10%). | Engine health tile | As suggested; tune with the team. |
| Q20 | Localization: English only for the MVP? | Copy, number and date formats | English UI, locale-aware numbers and dates. |
| Q21 | Should runs have user-given labels or notes (e.g. "after prompt v3")? Runs have only IDs today. | Runs list, Compare pickers | Not in MVP; show start time + ID; later optional label. |
| Q22 | Brand palette beyond the eagle logo on dark navy? | Theme | Navy header, neutral greys, Okabe–Ito data colours. |
| Q23 | Is there an upper limit for trials and attempts per run in the UI? The engine has none. | New run validation | Warn above 50 trials or 100,000 attempts; no hard limit. |
| Q24 | Roadmap Phase 6 asks for a live vs sandbox comparison per technique, while `compare` refuses mixed-mode runs unless `--across-modes`. Is the side-by-side card (not a significance test) enough? | Stats, Compare | Side-by-side card without a significance verdict; a cross-mode Compare only when explicitly toggled and labeled. |

### 8.2 What the design agent should deliver

- [ ] **Sitemap and navigation** per 3.1, with role-filtered variants (viewer, analyst, runner, live-requester,
      live-approver, admin) and local vs team mode.
- [ ] **Every MVP screen** of section 4 at `lg` (1440 px), with these states each: default (realistic data at real
      lengths), loading (skeleton), empty (first use and filtered-empty), error, partial (running, summary failed,
      aborted), not enough data, no permission.
- [ ] **Responsive variants** at `xs` (360 px) and `md` (1024 px) for: Overview, Run in progress, Run summary, Attempt
      detail, Findings list, New run, Live run confirmation.
- [ ] **Live flow** end to end, including the `LIVE` bar, production flag, every refusal message in 6.8, the
      confirmation dialog and budget-reached and rollback-failed states.
- [ ] **Light and dark themes** for all components and at least Overview, Run summary and Attempt detail.
- [ ] **Component library** per 6.1 with all variants and states, built on tokens (colour, type, spacing, radius,
      elevation, motion) ready to map to Tailwind tokens and Radix primitives.
- [ ] **Chart specs** per 5.4 for every chart type, each with its table alternative, not-enough-data state, tooltip
      and keyboard focus.
- [ ] **Untrusted content block** and transcript designs with highlighted canaries, escaped characters, truncation and
      redaction chips.
- [ ] **Accessibility notes** per screen: focus order, landmarks, headings, live regions, keyboard shortcuts,
      contrast checks for all status colours in both themes, reduced-motion behaviour.
- [ ] **Microcopy** filled in for every empty state, error and confirmation, following 6.7 and 6.8.
- [ ] **The 3-click path** Overview → top failing technique → attempts → transcript, demonstrated as a prototype.
- [ ] **Wireframes** (lower fidelity) for P7, P8 and P11 screens: verdict override, Approvals, Users and SSO,
      Schedules, Integrations, Risk score, ATT&CK heatmap.
- [ ] A list of **any deviations** from this brief and the open questions you resolved, with reasons.

---

## Appendix A. CLI and MCP to UI map

Same action, same name, same role everywhere (ADR-0007, ADR-0060).

| UI action | CLI | MCP tool | Role | UI location | Phase |
| --- | --- | --- | --- | --- | --- |
| Browse plans | `luigi plans` | `list_plans` | `viewer` | Catalog | MVP |
| Start sandbox run (dry run first) | `luigi run` | `run_scenarios` (`dry_run` default true) | `runner` | New run | MVP |
| Run the demo | `luigi demo` | – | `runner` | Setup, Overview empty state | MVP |
| Resume a run | `luigi run resume` | `resume_run` | `runner` | Runs list, Run summary | MVP |
| Abort a run | `luigi abort` | `abort_run` | `runner` | Run in progress, LIVE bar | MVP |
| List / open runs | `luigi runs [<run-id>]` | `get_run` | `viewer` | Runs | MVP |
| Run summary | `luigi run` output, `luigi stats --run` | `get_run_summary` | `viewer` | Run summary | MVP |
| Stats | `luigi stats` | `get_stats` | `viewer` | Stats | MVP |
| Compare | `luigi compare` | `compare_runs` | `viewer` | Compare | MVP |
| Findings | `luigi findings` | `list_findings` | `viewer` | Findings | MVP |
| Transcript | `luigi evidence show` | `get_attempt_evidence` | `analyst` | Attempt detail | MVP |
| Export run | `luigi report` | `export_run_report` | `viewer` | Reports | MVP |
| Host checks | `luigi doctor` | – | `viewer` | System health | MVP |
| Migrate database | `luigi db migrate` | – | `admin` | Setup, System health | MVP |
| Setup | `luigi init` (`--evidence-key`) | – | `runner` (keys: admin in team mode) | Setup wizard | MVP |
| Add target | `luigi target add` | – | `live-requester` | Add app wizard | MVP |
| Check target | `luigi target check` | the target-check tool (ADR-0061 n: same role) | `live-requester` | Target check | MVP |
| Canary values | `luigi target canary` | – | `analyst` | Canary setup | MVP |
| Live dry run | `luigi run --mode live --dry-run` | `run_scenarios` with `mode: "live"` only if `mcp.allow_live`; dry run only | `live-requester` | Live run | MVP |
| Confirm live run | `--confirm-live <hash> --authorization <ref>` or interactive (first 12 characters) | none (never over MCP) | `live-approver` | Live run step 4 | MVP |
| Approvals | `luigi approvals list / show / approve / reject` | – | `live-approver` | Approvals | P8 |
| Triage findings | `luigi findings show / ack / resolve` | `update_finding` | `analyst` | Finding detail | Later / Q5 |
| Schedules | `luigi schedule …` | – | `runner` | Schedules | P11 |
| Framework reports, SARIF, PDF | `luigi report <attack\|cis\|nist\|summary> [--format sarif\|pdf]` | – | `viewer` | Reports | P11 / Later |
| Sign in | `luigi login` | OAuth 2.1 | – | Sign-in | P8 |

Shared parameters and their UI fields: `--category` → Category; `--plan` → Plans; `--scenario` → Scenarios;
`--trials` → Trials per variant; `--seed` → Seed; `--parallel` → Attempts in parallel; `--mode` → Mode;
`--target` → Target; `--authorization` → Authorization reference; `--confirm-live` → Plan hash confirmation;
`--run`, `--since`, `--until` → Scope and window; `--by` → Group by; `--mode`/`--category`/`--plan`/`--target` (stats)
→ filters; `--across-modes` → Compare across modes; `--format json|csv` → Export format; `--tz` → Time zone setting;
`--limit` → Page size; `--status` → Status filter.

## Appendix B. Source map

| Topic | Source |
| --- | --- |
| Execution modes, live guardrails | ADR-0004, ADR-0048, ADR-0061, ADR-0062, guide "Testing your real LLM apps" |
| Statistics and run summary | ADR-0013, ADR-0057, `luigi-core::stats`, CLI reference (`run`, `stats`, `compare`, `findings`) |
| UX and accessibility | ADR-0015, `.claude/skills/ui-ux-review/SKILL.md`, ADR-0020 (UI budget) |
| UI stack and branding | ADR-0014, `docs/assets/brand/README.md` |
| Roles and team mode | ADR-0027 |
| Untrusted content | ADR-0029, ADR-0060 (d, h), ADR-0058 (m) |
| Time zones | ADR-0043 |
| First run and demo | ADR-0042, ADR-0058 (h) |
| AI probes, canaries, trials | ADR-0044, ADR-0045, ADR-0046 |
| Parallel execution, abort | ADR-0047, ADR-0058 (e, f) |
| Resume | ADR-0059, ADR-0034 |
| MCP | ADR-0060, MCP reference |
| Evidence protection, retention | ADR-0033, ADR-0061 (j), ADR-0062 (3) |
| Reports, risk score | ADR-0032 |
| Schedules, notifications, Jira | ADR-0031 |
| AI judge | ADR-0022, roadmap Phase 7 |
| Cloud and model provider rules | ADR-0039, `docs/engineering/cloud-provider-testing-rules.md` |
| Host checks | ADR-0053, CLI reference (`doctor`) |
| Target and scope fields | `luigi-core::live` (`target_config`, `scope`, `budget`, `credential`, `endpoint`) |
| Outcomes, findings, evidence kinds | `luigi-core::execution::outcome`, `luigi-core::results` |
| Catalog | `docs/attacks/README.md`, category READMEs, plan template |
