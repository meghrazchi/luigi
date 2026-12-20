# ADR-0064: Web UI foundation details

[← ADR index](README.md)

- **Status:** Accepted
- **Date:** 2026-12-16
- **Decider:** Project owner (engineering proposal, accepted as proposed)

## Context

[ADR-0014](0014-web-ui-stack.md) fixes the stack (Next.js static export, React, TypeScript strict, Radix UI,
Tailwind tokens, TanStack, Apache ECharts behind one `<Chart>`, Storybook, Vitest, axe, Playwright, budgets) and
[ADR-0063](0063-web-ui-follows-the-owner-screen-designs.md) makes the owner's 64 screen exports the visual source
of truth. Building the `ui/` foundation (Phase 6) needed choices neither ADR makes: versions, the Tailwind setup,
font packages, the workspace layout, test tooling and how a strict Content Security Policy works with a Next.js
static export.

## Decision

1. **Workspace layout.** `ui/` is its own pnpm project with its own `pnpm-lock.yaml` and `pnpm-workspace.yaml`
   (settings only). The root `package.json` keeps only the commit tooling, so `pnpm commitlint` and the CI
   commitlint job never install the UI dependencies. Lefthook already runs the UI commands with `root: ui/`.
2. **Versions** (pinned exactly, updated by Renovate): Next.js 16.5, React 19.3, TypeScript 6.0 (typescript-eslint
   does not support TypeScript 7 yet), ESLint 10 (flat config), Vitest 5 with `@vitest/coverage-v8`, Storybook 11
   with `@storybook/nextjs-vite`, Playwright 1.66, Apache ECharts 6.1, TanStack Query 5, TanStack Table 8.21,
   TanStack Virtual 3. `eslint-plugin-jsx-a11y` 6.10 declares ESLint up to 9; it is allowed with ESLint 10 through
   `peerDependencyRules` and works with the flat config.
3. **Tailwind CSS 3.4, compiled at build time, with a TypeScript config.** The designs were made with the Tailwind
   3 runtime and a v3 JavaScript config; v3 gives the same class semantics (for example `max-w-sm` and the custom
   `sm`/`md`/`xl` spacing keys, which collide in Tailwind 4). `tailwind.config.ts` reads the tokens from
   `ui/src/design-system/tokens/tokens.ts`. Moving to Tailwind 4 is a later, separate decision.
4. **Tokens.** Names and values are the designs' theme, unchanged. Colours are exposed as CSS variables
   (`--color-<name>` holding `R G B`) and Tailwind colours read them with `<alpha-value>`, so a light theme only adds
   a variable set. `tokens.test.ts` parses the `tailwind-config` script of every `docs/design/luigi_*/code.html`
   and fails on any difference. Charts get the same colours through a registered ECharts theme.
5. **Fonts and icons from Fontsource npm packages**: `@fontsource/space-grotesk` (500, 600, 700),
   `@fontsource/geist` (400, 500, 600), `@fontsource/space-mono` (400, 700) and
   `@fontsource/material-symbols-outlined` (weight 400; declared in `globals.css` with `font-display: block`, as in
   the designs). Licences are recorded in `ui/THIRD_PARTY.md`.
6. **Test tooling.** Vitest with jsdom, Testing Library and `axe-core` run inside component tests (colour contrast is
   left to Playwright, which has real layout); 100% lines, branches, functions and statements are enforced in
   `vitest.config.mts` for everything in `src/` except tests, stories and test helpers. Playwright runs the built
   export on a desktop and a mobile Chromium project in parallel, with `@axe-core/playwright` (WCAG 2.2 AA tags).
7. **Content Security Policy by hashes.** The App Router static export needs inline scripts (the React Server
   Components payload) and emits a few inline `style` attributes. `pnpm build` writes `out/csp-manifest.json`, a
   policy per HTML file with `default-src 'none'`, `script-src 'self'` plus the SHA-256 of each inline script, and
   `style-src 'self' 'unsafe-hashes'` plus the hash of each inline style attribute; never `'unsafe-inline'`.
   `luigi serve` sends each file's policy as its header (a `<meta>` tag cannot carry `frame-ancestors`). The
   Playwright server does the same and the smoke tests fail on any CSP error. `next/image` is not used (it adds an
   inline style and the export has no optimiser).
8. **Bundle budget check.** `scripts/check-bundle-size.mjs` gzips (level 9) every script a page's HTML loads,
   excluding `nomodule` legacy polyfills that modern browsers skip, and fails above 200 KB per page or when ECharts
   (`_echarts_instance_`) is part of any first load. Lighthouse CI for LCP and INP comes with the first data pages.
9. **ECharts registration.** Only bar (also stacked), line, scatter, heatmap and custom (confidence whiskers) series
   and the aria, grid, tooltip, legend, dataZoom, visualMap and markLine components are registered, with canvas and
   SVG renderers. `ChartOption` is the matching `ComposeOption`, so an unregistered type does not compile.
10. **Layer boundaries in lint.** ESLint `no-restricted-imports` enforces design system → components → app, and
    keeps `src/data/` free of UI imports. `dangerouslySetInnerHTML`, `innerHTML` and `outerHTML` are lint errors
    (ADR-0029). Names are at least 3 characters (`id-length`, same allowlist as clippy).
11. **Routes use trailing slashes** (`trailingSlash: true`), so every page is `<route>/index.html` and the Rust
    server maps paths to files without rewrites. Results links to `/stats/`, the first Results page.

## Alternatives considered

- **One pnpm workspace for the root and `ui/`.** One lockfile, but every commitlint run would install the UI's
  ~700 MB of dependencies, or need filters in every CI job.
- **Tailwind 4 with `@config`.** Current, but its theme namespaces change how the designs' classes resolve; the risk
  of silent visual drift is higher than the benefit now.
- **Google Fonts or CDN loading.** Ruled out by ADR-0063 (offline, air-gapped, strict CSP).
- **CSP with a nonce.** Needs a server that rewrites each HTML response; hashes work with fixed files.
- **`size-limit`.** A dependency for what a 60-line script does with the exported HTML.

## Consequences

- The UI gate in CI is one `ui` job: lint, typecheck, tests with coverage, build, bundle budget, Storybook build and
  Playwright.
- The first load of an empty shell page is about 188 KB of the 200 KB budget (React, Next.js runtime, Radix, TanStack
  Query); page code must stay small or load lazily.
- `luigi serve` (Phase 6 API work) must read `csp-manifest.json` and send its headers. Done: `luigi-api` builds the
  manifest into a table and sends each HTML file's policy (ADR-0065 (i)).
- Owner decisions on the open questions (2026-12-17, "accept all as proposed"):
  - 11 px (`mono-sm`) text stays, for IDs and other monospace metadata only; body text keeps the brief's 12 px
    minimum.
  - Undecided (Inconclusive) stays amber, as in the designs; icon and text tell it apart from engine errors.
  - Material Symbols ships unsubsetted for now; subsetting is a later build step if the first-load budget needs it.
  - Tailwind 3.4 is approved now; a move to Tailwind 4 is a later, separate decision.

## History

Newest first. Add a line for every in-place change made before the decision is implemented.

- 2026-12-17: The project owner approved measuring the Lighthouse LCP budget on the local server with no simulated
  network or CPU slowdown, as below.
- 2026-12-17: Lighthouse CI and the run page budget (`pnpm lighthouse`, last step of the `ui` CI job). Playwright
  serves the export with the per-page CSP, and every Chromium page gets an API token and the fixture API of
  `ui/e2e/all-routes-api.ts`, so Lighthouse measures six main pages with data (Overview, Runs, a run, Findings, a
  finding, Stats), three runs each, median run asserted by `lhci assert` (`@lhci/cli` 0.17.0 with `lighthouse`
  13.8.0). The desktop preset runs with `throttlingMethod: "provided"`, because ADR-0014 sets LCP "on the local
  server"; under Lighthouse's simulated desktop network the same pages take 1.6–2.3 s. Lab mode cannot measure
  interaction to next paint, so total blocking time under 200 ms is its stand-in; layout shift under 0.1 and an
  accessibility score of 100 are asserted too. The run-page budget (no long task over 50 ms at 1,000 events per
  second) is a Playwright test in the same suite, which runs one test at a time. To stay under the layout-shift
  budget the shell starts loading every web font face at once, and the sections below a loading section render
  only once it has loaded.
- 2026-12-17: Lazy pages and the scroll-lock style. Every page is a small wrapper made with `lazyPage`
  (`ui/src/app/_shell/lazy-page.tsx`: `React.lazy` and `Suspense`, not `next/dynamic`, which adds about 2 KB per
  page) around a view that loads on demand. The app shell imports only the session context, navigation and token
  gate; `useApiQuery` and `useRunEvents` live in their own modules that only pages import, and the command palette,
  mobile drawer and token screen load when first needed. First loads went from about 203 KB to 193–194 KB gzip.
  Radix dialogs and menus lock scrolling with `react-remove-scroll`, whose scroll-bar part injected a `<style>`
  that the CSP blocks; a pnpm patch (`ui/patches/`) drops the injection and `globals.css` holds the same rules
  statically, with `scrollbar-gutter: stable` instead of the measured padding. No policy gains `'unsafe-inline'`.
- 2026-12-17: Routing convention for detail pages: they are static routes (such as `/runs/run/?id=RUN`) that read
  their IDs from the query string with `useSearchParams`, never `[id]` dynamic segments, because the static export
  cannot pre-render a page per ID and the server falls back to `index.html`.
- 2026-12-17: Accepted by the project owner, with the open questions answered as proposed.
- 2026-12-16: Created.
