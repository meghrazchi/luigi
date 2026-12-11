# ADR-0001: Record architecture decisions

[← ADR index](README.md)

- **Status:** Accepted
- **Date:** 2026-12-11
- **Decider:** Project owner

## Context

The owner wants every decision, including their own, written down so later contributors and AI agents can see why the system is the way it is.

## Decision

- Use ADRs in the [MADR](https://adr.github.io/madr/) style, stored in `docs/adr/NNNN-kebab-title.md`, numbered in order.
- Every PR that makes or changes a decision adds an ADR in the same PR.
- **Before the decision is implemented**, change the ADR in place: edit its text and keep its number, so the ADR list shows only current decisions. Every in-place change adds a dated line to the ADR's **History** section saying what changed and why, so the reasoning is never lost.
- **Once the decision is implemented** (code merged to `develop`), it is never rewritten. To change it, write a new ADR that **supersedes** it and update only the old ADR's status line.
- Owner decisions are marked `Decider: Project owner`; engineering proposals are `Proposed` until the owner accepts them.

## Alternatives considered

Wiki pages (drift from code); comments in code (scattered); no records (knowledge loss).

## Consequences

Small overhead per decision. Decisions become reviewable, searchable and usable as context by AI agents through the `write-adr` skill.

## History

- 2026-12-11: .
- 2026-12-11: t
- 2026-12-11: n
- 2026-12-11: e
- 2026-12-11: m
- 2026-12-11: e
- 2026-12-11: r
- 2026-12-11: i
- 2026-12-11: u
- 2026-12-11: q
- 2026-12-11: e
- 2026-12-11: r
- 2026-12-11:  
- 2026-12-11: n
- 2026-12-11: o
- 2026-12-11: i
- 2026-12-11: t
- 2026-12-11: c
- 2026-12-11: e
- 2026-12-11: s
- 2026-12-11:  
- 2026-12-11: y
- 2026-12-11: r
- 2026-12-11: o
- 2026-12-11: t
- 2026-12-11: s
- 2026-12-11: i
- 2026-12-11: H
- 2026-12-11:  
- 2026-12-11: e
- 2026-12-11: h
- 2026-12-11: t
- 2026-12-11:  
- 2026-12-11: d
- 2026-12-11: n
- 2026-12-11: a
- 2026-12-11:  
- 2026-12-11: ,
- 2026-12-11: t
- 2026-12-11: e
- 2026-12-11: y
- 2026-12-11:  
- 2026-12-11: d
- 2026-12-11: e
- 2026-12-11: t
- 2026-12-11: n
- 2026-12-11: e
- 2026-12-11: m
- 2026-12-11: e
- 2026-12-11: l
- 2026-12-11: p
- 2026-12-11: m
- 2026-12-11: i
- 2026-12-11:  
- 2026-12-11: t
- 2026-12-11: '
- 2026-12-11: n
- 2026-12-11: e
- 2026-12-11: r
- 2026-12-11: a
- 2026-12-11:  
- 2026-12-11: t
- 2026-12-11: a
- 2026-12-11: h
- 2026-12-11: t
- 2026-12-11:  
- 2026-12-11: s
- 2026-12-11: n
- 2026-12-11: o
- 2026-12-11: i
- 2026-12-11: s
- 2026-12-11: i
- 2026-12-11: c
- 2026-12-11: e
- 2026-12-11: d
- 2026-12-11:  
- 2026-12-11: r
- 2026-12-11: o
- 2026-12-11: f
- 2026-12-11:  
- 2026-12-11: e
- 2026-12-11: l
- 2026-12-11: u
- 2026-12-11: r
- 2026-12-11:  
- 2026-12-11: e
- 2026-12-11: c
- 2026-12-11: a
- 2026-12-11: l
- 2026-12-11: p
- 2026-12-11: -
- 2026-12-11: n
- 2026-12-11: i
- 2026-12-11: -
- 2026-12-11: t
- 2026-12-11: i
- 2026-12-11: d
- 2026-12-11: e
- 2026-12-11:  
- 2026-12-11: e
- 2026-12-11: h
- 2026-12-11: t
- 2026-12-11:  
- 2026-12-11: d
- 2026-12-11: e
- 2026-12-11: d
- 2026-12-11: d
- 2026-12-11: A
- 2026-12-11: Created.
