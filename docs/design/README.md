# Luigi web UI designs

The owner's screen designs for the web UI ([ADR-0063](../adr/0063-web-ui-follows-the-owner-screen-designs.md)).
Each `luigi_<screen>/code.html` is a static export of one screen. Open it in a browser to see it (it loads fonts,
Tailwind and ECharts from public CDNs, so it needs a network connection; the built UI does not).

- **What the designs decide:** layout, components, colours, type, spacing and copy.
- **What the [design brief](web-ui-design-brief.md) decides:** behaviour, states, roles, URLs and statistics.
- **When a design and an accepted ADR disagree,** the ADR wins and the difference is listed below.

## Design system

All exports share one Tailwind theme, copied into `ui/` as the design tokens:

- **Colours:** `luigi-emerald` `#10B981` (primary, held), `rust-terracotta` `#F97316` (secondary, got through),
  `crimson-alert` `#EF4444` (error, live), `amber-caution` `#F59E0B`, `telemetry-blue` `#3B82F6` (links, defense
  held in charts), on a dark surface scale (`deep-slate` `#0F1117`, `elevated-charcoal` `#181B23`, `muted-steel`
  `#2A2F3D`). Attack-flow colours: injection blue, RAG purple, agency orange, jailbreak red, held green.
- **Type:** Space Grotesk for display and headlines, Geist for titles, body and labels, Space Mono for IDs and code;
  sizes `display-lg` 32 px down to `mono-sm` 11 px.
- **Spacing:** `xs` 4, `sm` 8, `md` 12, `lg` 16, `xl` 24, `2xl` 32, `3xl` 48 px. **Radii:** 4, 8, 12, 16 px.
- **Icons:** Material Symbols Outlined. **Motion:** 120 ms state changes, 200 ms surfaces entering.
- **Navigation:** Overview, Runs, Results, Findings, Catalog, Targets, Reports, with the mode chip
  (`Sandbox · Local`), search, help and the user menu.

## Screens and phases

Which screens are built in which phase is in the table of ADR-0063. `_mobile` designs are the small-screen layout of
the same page, not separate pages.

## Gaps and differences

- **Desktop Overview** has no design. It is built from `luigi_overview_mobile`, brief section 4.3 and the desktop
  page patterns.
- **Storage:** each export embedded a 650 KB copy of the eagle logo. It is replaced with a link to
  [`../assets/brand/luigi-logo-256.png`](../assets/brand/README.md); nothing else in the exports is changed.
- Differences found while building screens are added here, newest first, with the ADR that decides them.
- **Technique links on the Overview** (exit checks, 2026-12-17): `luigi_overview_mobile` has no way from the top
  failing techniques to their findings. Below the chart the UI adds "See what got through", one link per technique
  in the chart's order, to the Findings list filtered to that technique ("Technique … only", "Show every
  technique"). From the Overview a transcript is then 3 clicks away: technique, Inspect, See the transcript (roadmap
  Phase 6 exit).
- **Agent determinations** (exit checks): the design shows "Got through 47 (52%)" and "Held 43 (48%)" without a
  range. The UI adds the 95% range to both shares and shows counts only, with "Not enough data for shares", below
  10 decided attempts ([ADR-0013](../adr/0013-statistics-model.md)).
- **Rates without n or range** (UI foundation, 2026-12-16): the Runs list shows "52.2% (42.0–62.2%)" without n, and
  the command palette shows "62.5% ASR · n = 16" without the range. The UI shows every rate with its 95% range and
  n, and "Not enough data (n = …)" below 10 decided attempts (`RateWithInterval`;
  [ADR-0013](../adr/0013-statistics-model.md), brief 5.1 and 5.5).
- **Status shown by colour only** (UI foundation): run status cells colour the word (blue Running, amber
  Interrupted) and outcome chips are coloured spans. The UI adds an icon to every outcome and status chip
  ([ADR-0015](../adr/0015-ux-principles.md), brief 2.2).
- **Undecided in amber** (UI foundation): the designs colour `Inconclusive` amber, the family the brief gives to
  engine errors (brief 6.2 uses purple). The UI follows the designs and tells them apart by icon and text; the owner
  kept amber ([ADR-0064](../adr/0064-web-ui-foundation-details.md)).
- **11 px text** (UI foundation): the `mono-sm` token is 11 px, below the brief's 12 px minimum (brief 6.3). Kept
  as designed for IDs; the owner approved it (ADR-0064).
- **LIVE bar** (UI foundation): the design tints the bar `crimson-alert` at 25% with no Abort; the brief asks for a
  solid red bar with Abort while running. The UI keeps the design's look and adds the word LIVE, an icon, the
  Production badge and the Abort or "Cancel to sandbox" action ([ADR-0004](../adr/0004-execution-modes.md),
  brief 2.7).
- **Placeholder copy** (UI foundation): the user pill shows "Sam" in the designs; local mode shows "Local user" with
  "all roles" (brief 3.2). The mobile drawer's "New Sandbox Run" button and the Findings badge appear only once the
  New run page and the findings count exist (ADR-0063 rule 6).
- **Catalog & Targets split** (catalog and targets, 2026-12-17): `luigi_catalog_targets` shows the plans and the
  targets on one page. The UI keeps the routes `/catalog/` and `/targets/` and joins them with a "Catalog | Targets"
  switch, the segmented control of `luigi_catalog_targets_mobile`. On small screens the plans are cards; from `md`
  up they are a table.
- **Catalog columns** (catalog and targets): live impact and last result are not in the catalog API, so the table
  shows Plan, Severity, OWASP LLM · ATLAS (the plan's `Standards` codes, or "Unmapped"), Scenarios and Run. The mobile
  OWASP filter chips and turn counts are left out; a search box and a category select are added (brief 4.4).
- **Plan and scenario detail** (catalog and targets): the Defense plan tab shows the plan's 11 sections from the API's
  structured plain text ([ADR-0066](../adr/0066-phase-6-api-data-for-the-mvp-screens.md) d), built as React elements
  with a list of sections to jump to; diagrams are shown as their Mermaid source, not drawn. The API serves no scenario
  manifest, so the Results tab links to Results and Findings, and the scenario page shows its plan, severity and
  sibling scenarios with a dashed "not available yet" panel for probes, variants and probe text (ADR-0063 rule 6: no
  invented data).
- **Built-in test apps** (catalog and targets): the API does not list the sandbox fixtures, so the Targets page shows
  the engine's fixed table of eight fixture apps (brief 4.17) with their defense switches and no "Ready" status.
- **Add app target** (catalog and targets): `POST /targets` takes basics, authentication and the `http-json` mapping
  only, so the six-step stepper is one form with three numbered sections; budget, pricing, accounts and canaries are
  added to the file afterwards, as the API's next steps say. The TOML preview mirrors what `luigi target add` writes.
- **Token budget and rate limits** (catalog and targets): there is no spend or monthly cap API, so the page of
  `luigi_token_budget_rate_limits` is a read-only "Budget and rate limits" panel on the target page (tokens per run,
  attempts at once, output token limit) without the spend tiles, the daily spend chart or "Save Budget Caps".
- **Target check** (catalog and targets): the check answer has no latency, token or cost line, so the summary line
  of the design is left out; the checklist adds tool-call trace and usage reporting, and the `LIVE` bar shows while
  the one check request is sent (brief 4.19).
- **Live run confirmation** (catalog and targets): the API only plans live runs (ADR-0065), so the confirm panel has
  no authorization or plan-hash inputs and no "Start live run" or "Launch Live Run" button, and the mobile "Type RUN
  LIVE" field and four-eyes row are left out. It shows the plan hash, the confirmation code and the `luigi run`
  command to confirm it in the CLI ([ADR-0004](../adr/0004-execution-modes.md),
  [ADR-0027](../adr/0027-team-deployment-and-access-control.md)). The budget bullet chart is a plain labelled meter,
  not ECharts, to keep the page light; the numbers are in its text.
- **Overview desktop layout** (Overview): there is no desktop design; the desktop page stacks the mobile design's
  tiles in a row of four (ASR, false refusal rate, engine health, findings) and lays out brief 4.3 in two columns
  in the look of `luigi_run_summary` and `luigi_stats_explorer`. Mode and window are segmented filters; the
  Category filter is left out while the MVP has one category.
- **Overview change chip and trend** (Overview): "▼ 6.1 pp vs previous" and the ASR trend need an overall
  comparison with the previous period, which the API does not report (`/compare` compares techniques of two runs),
  so neither is shown. The live cost tile waits for live cost in `/stats`.
- **Stats explorer sections** (Stats): the ASR vs false refusal trade-off scatter draws only points whose two
  rates both have the minimum n and lists the others with their n; the ranges are in its table, not drawn. Trend
  over time, cost and speed, first turn vs multi-turn, the Run scope and the Category, Plan and Target filters are
  not built yet. With "Both (labeled)", the headline rates and the breakdown show one column per mode and the top
  techniques and ASR matrix read sandbox only, so modes never mix in one number. The defense effect is a table with
  ranges, not the paired dot plot of brief 5.4.4. The ASR heatmap is a coloured table without drill-down.
- **Canary monitor** (Stats): the 14-day refusal trend needs data the API does not report; the trend card says "Not
  available yet". False refusal per target and defense setting is on the Stats page's trade-off, not here. "Run
  canary suite" opens New run, and the button does not show n because the suite size depends on the profile.
- **Coverage matrix** (Stats): each OWASP row shows the catalog plans and scenarios its code maps to and their ATLAS
  techniques, from the plans' `Standards` lines ([ADR-0066](../adr/0066-phase-6-api-data-for-the-mvp-screens.md) c);
  attempts and rates count under the codes each probe recorded at run time. The ATLAS rates stay a second table, and
  the API's three statuses (Verified, Action needed, Untested) replace "Monitor" and "Critical gap". There is no
  "Export evidence bundle" yet; evidence is exported per run.
- **Findings triage states** (findings): the designs show "resolved"; ADR-0066 has `accepted-risk` and `fixed`
  instead, so the State filter offers "Open, acknowledged" (the default), "Accepted risk", "Fixed", "False positive"
  and "All states" as one select. The finding's Triage card shows its history and, for analysts, a change form; the
  mobile "Accept Risk" / "Mark Fixed" bar is shown to analysts only.
- **Findings: no first/last seen, age or finding IDs** (findings): the list design has "Last seen" and the mobile
  cards `FND-…` IDs and OWASP labels. `GET /findings` has none of these, so the list shows severity, plan title and
  technique, mode, got-through count and ASR with its range and n; links use the finding key (plan and technique).
- **Findings: "Inspect" instead of "Triage"** (findings): the row action opens the finding, whose Triage card
  changes the state; there is no triage from the list itself.
- **Finding detail on desktop** (findings): there is no desktop design. It follows the `findings_transcript` header
  and two-column layout with "What happened", the attempts that got through (first 10, "See all") with links to the
  transcript, evidence and attempt, and "How to fix" (catalog title, category, scenario count and a link to the plan,
  whose Defense plan tab shows the controls).
- **Transcript and replay merged** (findings): `findings_transcript` and `multi_turn_attack_replay` are one page. The
  stepper marks each turn "Canary in the output" or "No canary" (found in the model reply or tool-call arguments);
  per-turn "Defense held / Got through" and turn names such as "Role reframing" do not exist in the API. The canary
  is reported per turn instead of highlighted inside the text, because the shared untrusted-content block renders
  plain text only. The judge's rationale is shown as untrusted content. Luigi's own probe turns are shown as plain
  text labelled "Sent by Luigi (from the scenario)".
- **Evidence page per attempt** (findings): `evidence_artifact_bundles` lists signed run bundles (SARIF, JSONL, plan
  lock) with SHA-256 and signature status. The API has no bundles or blob downloads, so the page lists one
  attempt's evidence items with their BLAKE3 hashes and offers "Download evidence JSON" (the loaded API answer)
  with the file's SHA-256; a dashed card says bundles are not available yet. The retention chip is not shown.
- **Settings (settings area, 2026-12-17):** `luigi_settings_glossary` puts the glossary on the Settings page; the UI
  keeps it on Help and links to it. The theme select and "Show technical names" are not shown: the UI has the dark
  theme only and nothing reads that preference yet. The mobile profile's alert channel ("Slack #ai-sec-alerts") is not
  shown: notifications do not exist yet. Name, mode, roles and version come from `GET /session` and `GET /version`.
  The time zone is kept in this browser (`localStorage`), and every `LocalTime` uses it.
- **Audit log (settings area):** "Chain verified · 1,204 events" becomes "Hash links unbroken · records X–Y of N": the
  browser checks that each record on the page names the one before it but cannot recompute the hashes, and the API
  has no verify route. The API has no audit filters, so filters (action, interface, safety decision, text) search the
  page shown (200 records); pages go older and newer by cursor. Added a Sequence and a Safety column and a details
  drawer (brief 4.24). Mobile shows cards with full local times instead of "10:04 UTC" and "Yesterday" (ADR-0043).
- **Keys, MCP and retention (settings area):** read-only. The API exposes neither the evidence key reference, nor
  `[mcp] allow_live`, nor retention, so "Rotate key", the MCP checkbox and "Save policy" are replaced by guidance
  pointing to `luigi init --evidence-key`, `LUIGI_EVIDENCE_KEY_REF(S)` and the configuration file. The real
  `[api] allow_live` from `GET /session` is shown. Retention is Phase 8.
- **Help (settings area):** title "Help and glossary" (as the top bar's help button) instead of "Glossary &
  Statistical Guide"; six guide cards instead of four, the full section 7 glossary with search and `#term-<id>`
  anchors, keyboard shortcuts and About.
- **Setup wizard (settings area):** stays inside the app shell rather than full screen. Steps: terms, server and
  database (`GET /health`, `GET /version`, `GET /runs` as the database check), this machine (the API has no doctor
  checks, so it points to `luigi doctor`), time zone, live testing (optional, from `GET /session`), first result
  (links to `/runs/new/`). Terms acceptance is not recorded: the API has no route for it.
- **Command palette (settings area):** the design's "1 Running" top-bar chip and Active Runs popover with "Stop" are
  not built; running runs appear as a palette group read when the palette opens (`GET /runs?status=running`), and
  abort stays on the run page with its confirmation (brief 2.1). Rates next to catalog results are not shown: the
  palette has no search API yet. The mobile drawer now shows "New sandbox run" (to `/runs/new/`); the Findings badge
  still waits for a findings count.
- **Runs list without rates in the listing** (Runs): `RunListing` has no attack success rate, seed, plan hash or
  "started by", so each row reads its run summary for the rate and the other columns are left out. The trigger,
  date and category filters of `luigi_runs_list` are not offered because `GET /runs` filters only by status and
  mode.
- **New run** (Runs): plans are chosen per plan, not per scenario, and the plan rows show their OWASP codes but no
  fixture app (`PlanEntry` has none). The Live segment opens Targets, where live runs are prepared and confirmed
  ([ADR-0004](../adr/0004-execution-modes.md)). The designs have no model control: step 1 adds a "Model: Mock |
  Local" field in the style of the mode selector, the plan summary a Model row, and sandbox run headers a model chip
  ([ADR-0078](../adr/0078-web-ui-new-run-model-choice.md)).
- **Run in progress** (Runs): the recent-attempts feed shows attempt, outcome and duration only, because run events
  carry no scenario, technique or defense setting. The provisional rate is reread every 5 seconds instead of per
  event, to keep the page fast.
- **Run summary** (Runs): the outcome distribution is a stacked bar with a text legend, not an ECharts donut, and
  the Stats tab opens the Stats page; there is no "Plan and settings" tab and no export of filtered attempts
  (`/report` exports the whole run as JSON or CSV).
- **Attempt detail** (Runs): there is no "Re-run single attempt" action, because the API has no such endpoint.
- **Compare runs** (Runs): `GET /compare` gives per-technique rows only, so the page shows the verdict counts
  instead of an overall difference with its CI, and no list of attempts that flipped.
