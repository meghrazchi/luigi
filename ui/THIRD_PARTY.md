# Third-party code and assets in the web UI

[← UI README](README.md) · Decisions: [ADR-0063](../docs/adr/0063-web-ui-follows-the-owner-screen-designs.md),
[ADR-0064](../docs/adr/0064-web-ui-foundation-details.md)

Everything below ships inside the built UI (`ui/out/`), which the `luigi` binary embeds. Nothing is loaded from a
CDN at run time. Build and test tools (Storybook, Vitest, Playwright, ESLint, Tailwind CSS) are not shipped and are
not listed. Exact versions are pinned in `package.json` and `pnpm-lock.yaml`.

## Fonts and icons

| Package | Asset | Licence | Notes |
| --- | --- | --- | --- |
| `@fontsource/space-grotesk` | Space Grotesk 500, 600, 700 | SIL Open Font License 1.1 | Display and headline type |
| `@fontsource/geist` | Geist 400, 500, 600 | SIL Open Font License 1.1 | Titles, body and labels |
| `@fontsource/space-mono` | Space Mono 400, 700 | SIL Open Font License 1.1 | IDs, hashes and code |
| `@fontsource/material-symbols-outlined` | Material Symbols Outlined, weight 400, latin | SIL Open Font License 1.1 as shipped by Fontsource (Google's upstream repository `google/material-design-icons` is Apache-2.0) | Icons; the font file is loaded from `ui/src/app/globals.css` |

The OFL lets the fonts be bundled and redistributed with software as long as the licence travels with them and the
fonts are not sold on their own. The licence texts are in each package's `LICENSE` file under `node_modules/`.

## JavaScript libraries

| Package | Licence |
| --- | --- |
| `next`, `react`, `react-dom` | MIT |
| `@radix-ui/react-dialog`, `-dropdown-menu`, `-select`, `-tabs`, `-toast`, `-tooltip` | MIT |
| `@tanstack/react-query`, `@tanstack/react-table`, `@tanstack/react-virtual` | MIT |
| `echarts` (Apache ECharts) | Apache-2.0 |
| `zrender` (ECharts' renderer, a dependency of `echarts`) | BSD-3-Clause |

## Images

| File | Source | Licence |
| --- | --- | --- |
| `public/luigi-logo-64.png`, `src/app/icon.png` | Copies of `docs/assets/brand/luigi-logo-64.png` and `luigi-logo-32.png` | Project brand asset, MIT with the repository |
