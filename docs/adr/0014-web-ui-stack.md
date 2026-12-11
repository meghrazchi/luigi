# ADR-0014: Web UI stack: React + TypeScript, served by the Rust API

[← ADR index](README.md)

- **Status:** Accepted
- **Date:** 2026-12-11
- **Decider:** Engineering proposal, accepted by the project owner

## Context

The owner wants a UI with excellent, simple UX. Rust is primary, but the strongest UI ecosystem for accessible components and testing is TypeScript.

## Decision

- React + TypeScript (strict) + Vite, Radix UI primitives with Tailwind design tokens, TanStack Query and Router, a chart library with accessible output.
- API types are generated from the Rust OpenAPI spec (utoipa → openapi-typescript), so the UI cannot drift from the backend.
- The built UI is embedded in the `luigi` binary (`rust-embed`) and served by `luigi serve`; one binary to install.
- Optional later: wrap it with Tauri for a desktop app.
- **App logo:** the eagle logo in `docs/assets/brand/` is the app icon, favicon and UI logo. Platform icon files are generated from the 1024 px master at build time ([brand assets](../assets/brand/README.md)).

- In team mode the UI is served by the team server, with OIDC sign-in, secure session cookies and CSRF protection. Screens show only the actions the user's role allows ([ADR-0027](0027-team-deployment-and-access-control.md)).
- Times are shown in the user's time zone ([ADR-0043](0043-time-zones.md)). The first-run wizard and demo tour are part of the UI ([ADR-0042](0042-first-run-setup-and-demo.md)).

## Alternatives considered

Leptos/Dioxus (all-Rust, but younger component and a11y ecosystem, fewer testing tools); a TUI only (not enough for dashboards).

## Consequences

Two languages in the repo. Mitigated by generated types and separate lint/test gates for `ui/`. If the owner prefers all-Rust, supersede this with a Leptos ADR.

## History

- 2026-12-11: Added the app logo and brand assets.
- 2026-12-11: Accepted by the project owner.
- 2026-12-11: Added team sign-in, time zones and the first-run wizard.
- 2026-12-11: Created.
