# ADR-0063: The web UI follows the owner's screen designs

[← ADR index](README.md)

- **Status:** Accepted
- **Date:** 2026-12-16
- **Decider:** Project owner ("follow design for implementation of ui", 2026-12-16); the engineering details below
  are proposed for review

## Context

[ADR-0014](0014-web-ui-stack.md) fixes the UI stack (Next.js static export, React, TypeScript, Tailwind design tokens,
Apache ECharts). The [design brief](../design/web-ui-design-brief.md) describes every page. The owner then supplied
64 screen designs as static HTML exports (`docs/design/luigi_*/code.html`), desktop and mobile, and asked that the UI
be implemented from them.

The exports share one Tailwind configuration (colours, spacing, radii, type scale, motion), load fonts and icons from
Google Fonts and Tailwind and ECharts from public CDNs, and each embedded the same 650 KB copy of the eagle logo
(35 MB in total). Some screens show features the brief does not ask for, and several need features the engine does
not have yet.

## Decision

1. **The designs are the visual source of truth.** Layout, components, colours, type and copy follow
   `docs/design/luigi_*/code.html`. The brief stays the source for behaviour, states, roles and statistics. When a
   design and an accepted ADR disagree (statistics, accessibility, untrusted content, live-mode safety), the ADR wins
   and the difference is listed in the design notes (`docs/design/README.md`).
2. **Tokens are copied, not reinterpreted.** The shared Tailwind theme of the exports becomes the `ui/` theme
   (`ui/src/design-system/tokens`), with the same names (`luigi-emerald`, `deep-slate`, `headline-lg`, `xl`, ...).
   One test compares the `ui/` tokens with the exports so they cannot drift.
3. **No CDN at run time.** Space Grotesk, Geist, Space Mono and Material Symbols Outlined are self-hosted from npm
   packages with their licences recorded; Tailwind is compiled at build time; ECharts comes from npm through the
   `<Chart>` wrapper. The UI works offline and air-gapped and keeps a strict Content Security Policy.
4. **Exports are stored lean.** The embedded logo in each export is replaced with a link to
   `docs/assets/brand/luigi-logo-256.png` (35 MB to under 1 MB, no visible change). The exports are otherwise
   unchanged and are not built or served; they are reference files only.
5. **Mobile designs are breakpoints, not pages.** A `_mobile` design is the small-screen layout of the same route.
   A page with only one design gets the other layout from the shared patterns. The desktop Overview has no design; it
   is built from the mobile Overview, brief section 4.3 and the desktop page patterns.
6. **Screens are built with their feature.** Phase 6 builds the screens whose backend exists or is part of Phase 6
   (table below). Other screens are built in the phase that adds their feature. The UI never shows invented data: the
   sample numbers in the exports are used only as fixtures for stories and tests.

| Phase | Screens (design folder without the `luigi_` prefix) |
| --- | --- |
| 6, MVP | `setup_wizard`, `overview_mobile` (+ desktop), `runs_list`, `runs_mobile`, `new_run_dry_run`, `new_run_mobile`, `run_in_progress`, `run_in_progress_mobile`, `run_summary`, `run_summary_mobile`, `attempts_list`, `attempt_detail_retry_chain`, `findings_transcript`, `multi_turn_attack_replay`, `findings_list`, `findings_mobile`, `finding_detail_mobile`, `stats_explorer`, `stats_explorer_mobile`, `canary_false_refusal_monitor`, `compare_runs`, `compare_runs_mobile`, `catalog_targets`, `catalog_targets_mobile`, `plan_detail`, `scenario_detail`, `add_app_target`, `target_check_canaries`, `token_budget_rate_limits`, `live_run_confirm`, `live_run_confirm_mobile`, `owasp_atlas_compliance_matrix`, `evidence_artifact_bundles`, `audit_log`, `audit_log_mobile`, `settings_glossary`, `settings_profile_mobile`, `glossary_statistical_guide`, `keys_mcp_retention`, `empty_safety_states`, `command_palette_active_runs`, `mobile_navigation_drawer` |
| 7, AI judge | `ai_judge_verdict_override` |
| 8, team server | `sign_in_workspace_sso`, `users_roles_sso`, `approvals_four_eyes`, `live_run_approvals_mobile`, `workspaces_environments`, `transcript_redaction_privacy` |
| 11, continuous validation | `schedules_regressions`, `behavioral_drift_regression_alerts`, `integrations_webhooks`, `ci_cd_quality_gate_sarif`, `reports_admin`, `reports_posture_mobile`, `executive_report_preview`, `risk_score_posture` |
| Not planned yet | `model_provider_comparison`, `system_prompt_diff_hardening`, `guardrail_rules_policies`, `rag_corpus_poisoning_audit`, `custom_scenario_builder`, `attack_playbooks_suites`, `mcp_server_tool_inspector` |

   "Not planned yet" screens need a roadmap item and their own ADR before they are built.

## Consequences

- The UI looks like the designs from the first screen, and every component has a story with the design's sample data.
- Twenty-two screens wait for their features; the navigation shows only what exists, so no page is a dead end.
- A design change is a change to the exports plus a token test update, reviewed like code.

## History

Newest first. Add a line for every in-place change made before the decision is implemented.

- 2026-12-16: Created.
