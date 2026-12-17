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
- **Overview desktop layout** (Overview): there is no desktop design; the desktop page stacks the mobile design's
  tiles in a row of four (ASR, false refusal rate, engine health, findings) and lays out brief 4.3 in two columns
  in the look of `luigi_run_summary` and `luigi_stats_explorer`. Mode and window are segmented filters; the
  Category filter is left out while the MVP has one category.
- **Overview change chip and trend** (Overview): "▼ 6.1 pp vs previous" and the ASR trend need an overall
  comparison with the previous period, which the API does not report (`/compare` compares techniques of two runs),
  so neither is shown. The live cost tile waits for live cost in `/stats`.
- **Open findings** (Overview): the API has no triage state, so the tile counts every finding in the window and is
  labelled "Findings".
- **Stats explorer sections** (Stats): the ASR vs false refusal trade-off scatter needs false refusal per defense
  posture and target, which the API does not report; it shows a "Not available yet" card. Trend over time, cost
  and speed, first turn vs multi-turn, the Run scope and the Category, Plan and Target filters are not built yet.
  With "Both (labeled)", the headline rates and the breakdown show one column per mode and the top techniques and
  ASR matrix read sandbox only, so modes never mix in one number. The defense effect is a table with ranges, not
  the paired dot plot of brief 5.4.4. The ASR heatmap is a coloured table without drill-down.
- **Canary monitor** (Stats): the 14-day refusal trend and per-target false refusal rates need data the API does
  not report; the trend card says "Not available yet". "Run canary suite" opens New run, and the button does not
  show n because the suite size depends on the profile.
- **Coverage matrix** (Stats): the API maps attempts to OWASP categories and ATLAS techniques separately, so the
  matrix shows two tables instead of one ATLAS column per OWASP row, attempts (n) instead of scenario counts, and
  the API's three statuses (Verified, Action needed, Untested) instead of "Monitor" and "Critical gap". There is no
  "Export evidence bundle" yet; evidence is exported per run.
