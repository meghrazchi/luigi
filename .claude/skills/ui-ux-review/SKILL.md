---
name: ui-ux-review
description: Design and review Luigi web UI screens and components for clarity, simplicity and accessibility (WCAG 2.2 AA) per ADR-0015. Use when building or changing anything in ui/, designing a screen, or when asked whether the UI/UX is clear and easy to use.
---

# UI/UX review

Principles (ADR-0015): clear before clever, one primary action per screen, safe by default.

## While designing
1. Name the user's job for the screen in one sentence. If you can't, the screen is doing too much.
2. Choose **one** primary action and make it visually dominant. Secondary actions go in a menu or as text buttons.
3. Use the same words as the CLI and MCP (outcome names, IDs, metric names). Show outcomes in text **and** color with an icon.
4. Show a dry-run preview before running anything. Keep Abort visible while a run is active.
5. Design every state: loading (skeleton after 300 ms), empty (explains the next step and gives one action), error (what, why, how to fix), partial data, very long lists (virtualized).
6. Use design tokens only. No ad-hoc colors, spacing or font sizes.

## Before merging
- [ ] Keyboard only: every action is reachable, focus is visible, the order is logical, Escape closes dialogs.
- [ ] axe: 0 violations in Playwright for every state of the screen.
- [ ] Contrast is at least 4.5:1 for text. Works in light and dark themes and with `prefers-reduced-motion`.
- [ ] Any primary journey can be reached within 3 clicks from Overview.
- [ ] Responsive from 360 px to wide desktop.
- [ ] Vitest coverage is 100%. A Playwright test covers the journey.
- [ ] Charts have a text or table alternative, and units are labeled.
- [ ] Bundle budget (initial route 200 KB gzip) still holds.
