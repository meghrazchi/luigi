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
