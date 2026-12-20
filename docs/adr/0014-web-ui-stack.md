# ADR-0014: Web UI stack: Next.js, React and Apache ECharts, served by the Rust API

[← ADR index](README.md)

- **Status:** Accepted
- **Date:** 2026-12-11
- **Decider:** Project owner (Next.js, React, Apache ECharts, reusable components, real-time and performance goals, 2026-12-16); the build and performance details are an engineering proposal inside that decision

## Context

The owner wants a UI with excellent, simple UX. Rust is primary, but the strongest UI ecosystem for accessible components and testing is TypeScript.

On 2026-12-16 the owner chose **Next.js and React** for the dashboard and **Apache ECharts for every chart**, and asked
for reusable, testable components, a design that scales, very fast screens and real-time data that changes while a run
is in progress. The design brief for the screens is [docs/design/web-ui-design-brief.md](../design/web-ui-design-brief.md).

## Decision

### Stack

- **Next.js (App Router) + React + TypeScript (strict)** in `ui/`, with pnpm. Radix UI primitives and Tailwind design
  tokens for components, TanStack Query for server data, TanStack Table and TanStack Virtual for large tables.
- **Static export only** (`output: "export"`): every page is a client-rendered page built to static files. No Node
  server, no server-side rendering, no server actions and no Next.js API routes. Pages with IDs (`/runs/<id>`) read the
  ID on the client from the URL. All data comes from the Rust API (`luigi-api`), so there is one source of truth and
  one place where roles are checked.
- **Apache ECharts for every chart**, through one `<Chart>` wrapper component. Import from `echarts/core` with only the
  chart types and components used (tree-shaken). Canvas renderer by default; SVG only for small charts that are
  printed or exported. ECharts `aria` is on for every chart, with `decal` patterns so no chart depends on colour alone
  (WCAG 2.2 AA, [ADR-0015](0015-ux-principles.md)). Every chart also has a table view of the same numbers.
- API types are generated from the Rust OpenAPI spec (openapi-typescript; the spec comes from `schemars`, not utoipa, per [ADR-0065](0065-luigi-api-local-mode.md)), so the UI cannot drift from the
  backend.
- The built UI is embedded in the `luigi` binary (a `build.rs` file table, not `rust-embed`, per ADR-0065) and served by `luigi serve`; one binary to install.
- Optional later: wrap it with Tauri for a desktop app.
- **App logo:** the eagle logo in `docs/assets/brand/` is the app icon, favicon and UI logo. Platform icon files are
  generated from the 1024 px master at build time ([brand assets](../assets/brand/README.md)).

### Reusable, testable components

- Three layers, imported only downward:
  1. `ui/src/design-system/`: tokens and generic components (button, table, KPI tile, chip, dialog, form fields,
     `<Chart>`), with no knowledge of Luigi.
  2. `ui/src/components/`: Luigi components built from the design system (outcome chip, ASR tile with interval, run
     progress, transcript viewer, untrusted-content block, `LIVE` bar).
  3. `ui/src/app/`: pages that compose components and connect them to data hooks.
- Components are presentational: data comes in through typed props, and data fetching lives in hooks
  (`ui/src/data/`). So every component can be rendered in a test or a story with fixed data.
- Every reusable component has a Storybook story for each state (loading, empty, error, partial, no permission), a
  Vitest + Testing Library test, and an axe accessibility check. Playwright covers the main journeys. Coverage
  follows [ADR-0016](0016-test-coverage-policy.md) (100%).
- Each component lives in its own folder with its test, story and a short doc comment, so people and AI coding agents
  can find, reuse and change it safely.

### Real-time data and speed

- Live updates come from the API over **Server-Sent Events** (one stream per open run). Events update the TanStack
  Query cache; components never keep their own copy of server data.
- Updates are **batched**: events are collected and applied at most once per animation frame (and at most 4 times a
  second for charts), so a run with thousands of attempts per second does not re-render the page for each one.
- Charts update with ECharts `setOption` on the existing instance (no re-creation). Large series use ECharts sampling
  (`sampling: "lttb"`), `large` mode and `dataZoom`; the API sends aggregates, not raw attempts.
- Lists and tables over 100 rows are virtualized. Lists that can grow without limit (attempts, audit) use cursor
  pagination from the API.
- Routes and heavy parts (ECharts, transcript viewer) are code-split and loaded on demand.
- **Performance budgets** (checked in CI with Lighthouse CI and bundle-size limits):
  - first load under 200 KB of JavaScript (compressed) before the first chart;
  - largest contentful paint under 1.5 s on the local server;
  - interaction to next paint under 200 ms;
  - a run page stays smooth (no long tasks over 50 ms) at 1,000 events per second.

### Team mode, time zones and setup

- In team mode the UI is served by the team server, with OIDC sign-in, secure session cookies and CSRF protection.
  Screens show only the actions the user's role allows ([ADR-0027](0027-team-deployment-and-access-control.md)).
- Times are shown in the user's time zone ([ADR-0043](0043-time-zones.md)). The first-run wizard and demo tour are part
  of the UI ([ADR-0042](0042-first-run-setup-and-demo.md)).

## Alternatives considered

- **Vite + React** (this ADR's earlier choice). Smaller and simpler, but the owner prefers Next.js. The static export
  keeps what mattered about the Vite choice: one binary, no Node server.
- **Next.js with its own server (SSR, server actions).** It would need Node.js next to the Rust binary in every
  install, a second place to check roles, and a second API. Static export avoids all three.
- **Other chart libraries** (Recharts, visx, Chart.js). The owner chose Apache ECharts. It also handles large and
  fast-changing data on canvas, and has built-in accessibility (`aria`, `decal`).
- **Leptos or Dioxus** (all-Rust): younger component and accessibility ecosystem, fewer testing tools.
- **A TUI only:** not enough for dashboards.

## Consequences

Two languages in the repo. Mitigated by generated types and separate lint/test gates for `ui/`. If the owner prefers all-Rust, supersede this with a Leptos ADR.

- Static export rules out Next.js server features (SSR, server actions, middleware, image optimization). Code review
  rejects them; `next build` fails on most of them with `output: "export"`.
- ECharts is large: it must stay behind the `<Chart>` wrapper with `echarts/core` imports and load on demand, or the
  first-load budget fails.
- Phase 6 adds an SSE endpoint per run to `luigi-api` and aggregate endpoints for the heatmap, trade-off and trend
  charts (design brief question Q18).
- The UI gate in CI grows: Storybook build, Vitest with 100% coverage, axe, Playwright, Lighthouse CI and bundle-size
  limits.

## History

- 2026-12-17: The OpenAPI spec comes from `schemars` and the UI is embedded by a `build.rs` file table
  (ADR-0065, accepted by the owner).
- 2026-12-16: The owner chose Next.js (static export), React and Apache ECharts, with reusable and testable
  components, real-time updates and performance budgets. Vite and the unnamed chart library are replaced.
- 2026-12-11: Added the app logo and brand assets.
- 2026-12-11: Accepted by the project owner.
- 2026-12-11: Added team sign-in, time zones and the first-run wizard.
- 2026-12-11: Created.
