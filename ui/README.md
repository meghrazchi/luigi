# Luigi web UI

[← Project README](../README.md) · Stack: [ADR-0014](../docs/adr/0014-web-ui-stack.md) · Designs:
[ADR-0063](../docs/adr/0063-web-ui-follows-the-owner-screen-designs.md) · Foundation details:
[ADR-0064](../docs/adr/0064-web-ui-foundation-details.md) · Licences: [THIRD_PARTY.md](THIRD_PARTY.md)

The dashboard of Luigi: Next.js (App Router, static export), React, TypeScript strict, Tailwind CSS design tokens
copied from the owner's designs, Radix UI, TanStack Query/Table/Virtual and Apache ECharts. The build is a folder
of static files (`out/`) that the `luigi` binary serves; there is no Node server.

## Run it

Node 24 and pnpm 10 (`corepack enable`). `ui/` is its own pnpm project with its own lockfile.

```sh
cd ui
pnpm install
pnpm dev              # http://localhost:3000, hot reload
pnpm storybook        # http://localhost:6006, every component in every state
pnpm build            # static export to out/ plus out/csp-manifest.json
```

There is no API yet, so pages are placeholders around the app shell. Design sample data appears only in stories and
tests.

## Check it

The same gate runs in CI (`ui` job) and in the git hooks (`lefthook.yml`):

```sh
pnpm typecheck                  # tsc --noEmit, strict
pnpm lint                       # ESLint (typescript-eslint strict, jsx-a11y strict, layers) + Prettier
pnpm test                       # Vitest + Testing Library + axe, 100% coverage enforced
pnpm build && pnpm bundle-size  # first load under 200 KB gzip per page, ECharts never in a first load
pnpm e2e                        # Playwright smoke tests on desktop and mobile, axe and the CSP
pnpm build-storybook
```

Playwright needs its Chromium once: `pnpm exec playwright install chromium`.

## Layout

| Folder | Layer | May import |
| --- | --- | --- |
| `src/design-system/` | 1. Tokens and generic components, no knowledge of Luigi | itself |
| `src/components/` | 2. Luigi components (app shell, outcome chip, rates, untrusted content, …) | design system |
| `src/data/` | Data plumbing: API client seam, Query provider, SSE hook | itself |
| `src/app/` | 3. Pages (Next.js routes) that connect components to data hooks | everything |
| `src/test-support/` | Test helpers (axe, fake EventSource, providers) | everything |

ESLint enforces the import direction. Components are presentational: data comes in through typed props, and data
fetching lives in hooks under `src/data/`.

## Add a component

1. Pick the layer: generic (button, table) goes in `src/design-system/`, Luigi-specific in `src/components/`.
2. Create a folder `src/<layer>/<kebab-name>/` with `<Name>.tsx` (a short doc comment on the component and its
   props), `<Name>.test.tsx`, `<Name>.stories.tsx` and `index.ts`.
3. Use the design tokens only: the class names of the designs (`bg-surface-container`, `text-label-sm`, `p-xl`,
   `rounded-lg`, …). No hex colours, pixel sizes or one-off font sizes. In the exports, `rounded-DEFAULT` is the
   class `rounded`.
4. Write a story for every state (default, loading, empty, error, partial, no permission, disabled as they apply),
   using the design's sample numbers as fixtures.
5. Test behaviour with Testing Library, include `expectNoAxeViolations` from `src/test-support/axe.ts`, and keep
   coverage at 100%.
6. Never render text from a tested app as HTML: use `<UntrustedContent>` and keep it out of titles, toasts and
   dialogs (ADR-0029). `dangerouslySetInnerHTML` and `innerHTML` fail the lint.

## Design tokens

`src/design-system/tokens/tokens.ts` is the Tailwind theme of the designs, value for value. The test next to it reads
every `docs/design/luigi_*/code.html` and fails if a token differs. Colours reach Tailwind through CSS variables, so a
light theme is one more entry in `colorThemes` and needs no class changes.

## Charts

Use `<Chart>` from `src/design-system/chart`. It loads ECharts on demand, turns on `aria` and decal patterns,
updates the existing instance with `setOption` at most 4 times a second, and offers "Show as table". Only the
chart types registered in `echarts-setup.ts` type-check; add a type there (and to `chart-option.ts`) when a design
needs one.

## Content Security Policy

`pnpm build` writes `out/csp-manifest.json`: one policy per HTML file, with SHA-256 hashes for the few inline
scripts and style attributes that Next.js emits, so no policy needs `'unsafe-inline'`. `luigi serve` must send the
policy of each file as its `Content-Security-Policy` header. `scripts/serve-static.mjs` does the same for the
Playwright tests, which fail on any CSP error.
