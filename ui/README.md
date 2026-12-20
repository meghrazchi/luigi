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

The pages read the API of `luigi serve` on the same origin; Reports is a placeholder until Phase 11. Design sample
data appears only in stories and tests. In `pnpm dev` there is no API: the token screen appears, and a token cannot
be checked.

## Check it

The same gate runs in CI (`ui` job) and in the git hooks (`lefthook.yml`):

```sh
pnpm typecheck                  # tsc --noEmit, strict
pnpm api-types:check            # src/data/api-client/schema.gen.ts matches crates/luigi-api/openapi.json
pnpm lint                       # ESLint (typescript-eslint strict, jsx-a11y strict, layers) + Prettier
pnpm test                       # Vitest + Testing Library + axe, 100% coverage enforced
pnpm build && pnpm bundle-size  # first load under 200 KB gzip per page, ECharts never in a first load
pnpm e2e                        # Playwright smoke tests on desktop and mobile, axe and the CSP
pnpm build-storybook
pnpm lighthouse                 # performance budgets: Lighthouse CI and the run page at 1,000 events/s
```

Playwright needs its Chromium once: `pnpm exec playwright install chromium`. The tests answer `/api/v1` themselves
with `fakeApi` from `e2e/support.ts` and fail on any console error, CSP violation, axe violation or missing page
(only the "Failed to load resource" lines of API answers a test chose to fail are ignored).

`e2e/all-routes-api.ts` is one consistent fake API for every page. `e2e/all-routes.spec.ts` visits every page with
it and checks axe (it fails when a page is added without being listed), and `e2e/exit-check.spec.ts` walks from the
Overview to a transcript of the top failing technique in 3 clicks (roadmap Phase 6 exit).

## Performance budgets

`pnpm lighthouse` (after `pnpm build`) checks the budgets of [ADR-0014](../docs/adr/0014-web-ui-stack.md) with
`playwright.performance.config.ts`, one test at a time on port 4174:

- `e2e/performance/lighthouse.run.ts` runs Lighthouse (desktop preset) three times on each of Overview, Runs, a run,
  Findings, a finding and Stats. Each run is a fresh Chromium whose pages have an API token and the fixture API, so
  Lighthouse measures the pages with data, not the token screen. The budget is "on the local server", so there is no
  simulated network or CPU throttling (`throttlingMethod: "provided"`), and the fixture answers are instant: the
  numbers measure the UI, not API latency. The reports go to `.lighthouseci/`.
- `lhci assert` (`lighthouserc.json`) checks the median run of each page: largest contentful paint ≤ 1,500 ms, total
  blocking time ≤ 200 ms (the lab stand-in for interaction to next paint, which needs a real user), cumulative
  layout shift ≤ 0.1 and an accessibility score of 100.
- `e2e/performance/run-stream.run.ts` streams 1,000 run events per second into a running run's page for 3 s and fails
  on any long task over 50 ms, or when the page falls behind the stream.

The first-load budget (200 KB gzip) is `pnpm bundle-size`. To keep layout shift low, the shell starts loading every
web font face at once (`src/app/_shell/warm-web-fonts.ts`), and a section below a loading section renders only once
that section has loaded (`useRevealedOnce`).

## Layout

| Folder | Layer | May import |
| --- | --- | --- |
| `src/design-system/` | 1. Tokens and generic components, no knowledge of Luigi | itself |
| `src/components/` | 2. Luigi components (app shell, outcome chip, rates, untrusted content, …) | design system |
| `src/data/` | Data plumbing: typed API client, API session, Query provider, SSE hooks | itself |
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

## API client

`luigi serve` serves the API under `/api/v1` on the origin that serves the UI ([API reference](../docs/reference/api.md),
[ADR-0065](../docs/adr/0065-luigi-api-local-mode.md)).

- **Types.** `src/data/api-client/schema.gen.ts` is generated from `crates/luigi-api/openapi.json` by
  `openapi-typescript`. After an API change run `pnpm api-types` and commit the file; `pnpm api-types:check` (and CI)
  fails when it is stale. Never edit it by hand.
- **Calls.** `createApiClient` in `src/data/api-client/` is a small `fetch` wrapper typed by those paths:
  `client.get("/runs/{run_id}", { path: { run_id } })` only compiles with the right parameters and returns the
  documented answer. Errors are `ApiError` with the API's RFC 9457 `problem` (`detail`, `hint`, `kind`).
- **Hooks.** Pages read with `useApiQuery(path, request)` (TanStack Query; the key is the path and its parameters) from
  `src/data/api-session/use-api-query.ts` and follow a run with `useRunEvents({ runId, onBatch })` from
  `use-run-events.ts`. Only pages import these two modules; the app shell imports `ApiSessionProvider` only, so the
  Query observer and the event-stream reader stay out of the shared first load.
- **Token.** Every call sends `Authorization: Bearer <token>`. `ApiSessionGate` asks for the token once per browser
  tab (`TokenEntry`), checks it with `GET /session` and keeps it in `sessionStorage` only, never in `localStorage`,
  a URL or a log. A 401 forgets it and asks again.
- **Run events.** `EventSource` cannot send headers, so `createFetchEventSource` reads the stream with `fetch`,
  reconnects with `Last-Event-ID` and stops after `completed` or `stream-error`.

## Pages load lazily

Every page is a small wrapper, so its first load is the app shell plus well under 1 KB (budget: 200 KB gzip, ADR-0014):

```tsx
"use client";

import { Skeleton } from "@/design-system/skeleton/Skeleton";

import { lazyPage } from "../_shell/lazy-page";

const RunsListContent = lazyPage(
  () => import("./RunsListContent").then((module) => module.RunsListContent),
  <Skeleton label="Loading the runs" className="h-96" />,
);

export default function RunsPage() {
  return <RunsListContent />;
}
```

`lazyPage` is `React.lazy` with `Suspense`; do not use `next/dynamic`, which adds about 2 KB to every page. The
view renders in the browser only: the static prerender stops at the token gate. Keep heavy parts of a view (charts,
long tables) behind their own `lazy`, and keep the shell (`src/app/_shell/`, `src/components/app-shell/`) free of data
hooks. Tests import the lazily loaded modules at the top (`import "./RunsListContent";`) so they wait on data, not
on module loading, and fill text fields with `enterText` from `src/test-support/enter-text.ts` unless they test
typing itself.

## Design tokens

`src/design-system/tokens/tokens.ts` is the Tailwind theme of the designs, value for value. The test next to it reads
every `docs/design/luigi_*/code.html` and fails if a token differs. Colours reach Tailwind through CSS variables, so a
light theme is one more entry in `colorThemes` and needs no class changes.

## Rates

Every rate is shown through `RateWithInterval` (or `ApiRate` for an API `Rate`): the value, its 95% range and n, and
"Not enough data (n = …)" below 10 decided attempts or whenever the API says so ([ADR-0013](../docs/adr/0013-statistics-model.md)).
Never format a rate with `formatPercent` in a page or component: `src/components/rate-with-interval/rate-display-guard.test.ts`
lists the few reviewed files that may, and fails on any other.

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

Code that injects `<style>` elements at run time is blocked. Radix dialogs and menus lock scrolling with
`react-remove-scroll`; its injected style is patched out (`patches/react-remove-scroll-bar@2.3.9.patch`, listed in
`pnpm-workspace.yaml`) and `src/app/globals.css` has the same rules. After a Renovate update of that package, check
that the patch still applies (`pnpm install` fails if it does not).
