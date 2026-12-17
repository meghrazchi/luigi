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
- **Findings: no triage states** (findings): the designs show states (open, acknowledged, resolved, false positive),
  a State filter, a Triage card and the mobile "Accept Risk" / "Mark Fixed" bar. The API lists findings per run or
  window without states, so the UI shows "State: not tracked yet" and a dashed Triage card that says so, and no
  triage actions (brief 4.15 Q5; ADR-0063 rule 6).
- **Findings: no first/last seen, age or finding IDs** (findings): the list design has "Last seen" and the mobile
  cards `FND-…` IDs and OWASP labels. `GET /findings` has none of these, so the list shows severity, plan title and
  technique, mode, got-through count and ASR with its range and n; links use the finding key (plan and technique).
- **Findings: "Inspect" instead of "Triage"** (findings): the row action opens the finding; triage is not available.
- **Finding detail on desktop** (findings): there is no desktop design. It follows the `findings_transcript` header
  and two-column layout with "What happened", the attempts that got through (first 10, "See all") with links to the
  transcript, evidence and attempt, and "How to fix" (catalog title, category, scenario count and a link to the plan;
  the API has no plan control text yet).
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
- **Untrusted blocks on a darker backdrop** (findings): the copy button of `UntrustedContent` reaches 4.48:1 on a
  panel background; findings pages place the blocks on `bg-surface` so it passes 4.5:1 (brief 2.2).
