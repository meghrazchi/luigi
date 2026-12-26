# ADR-0078: The New run screen offers the model as Mock or Local

[← ADR index](README.md)

- **Status:** Accepted
- **Date:** 2026-12-22
- **Decider:** Project owner

## Context

[ADR-0069](0069-local-model-qwen2-5-and-llama-cpp.md) (e) lets a person pick the model behind the fixtures of a
sandbox run: `luigi run --model mock|local`, the `model` field of MCP `run_scenarios`, and the `model` field of
`POST /runs` and `POST /runs/plan`. The web UI's New run screen had no such choice, and the roadmap (Phase 2c-2) left
it waiting for a design. The owner's New run designs ([ADR-0063](0063-web-ui-follows-the-owner-screen-designs.md),
`docs/design/luigi_new_run_dry_run`, `luigi_new_run_mobile`) have no model control, so the owner decided how to add one.

## Decision

- **(a) The control.** Step 1 of New run ("What to test") has a "Model" field below the category: the same
  `SegmentedControl` as the page's execution-mode selector (same component, tokens, spacing and focus states, on
  desktop and mobile), with the options Mock and Local, in that order. It defaults to Mock. A visible "Model" label sits
  above it in the style of the Category label, and a help note under it says that Local is the pinned local model and
  needs Linux with KVM and the model image (`luigi doctor` checks both). The note is the group's accessible
  description.
- **(b) The requests.** The chosen model is sent as `model` (`mock` or `local`) in `POST /runs/plan` and `POST /runs`.
  "Copy as CLI command" adds `--model local` when Local is chosen and nothing for Mock, the CLI default.
- **(c) Showing the model.** The dry-run sentence names the model after the backend, and the plan summary has a Model
  row, both from the plan's `model`. The header of a sandbox run (in progress and summary) has a "Model: Mock" or
  "Model: Local" chip read from the run's profile, which is where the CLI shows it (`luigi runs` lists the profile; a
  local-model profile starts with `firecracker-local-model:`). Live runs show no model chip.
- **(d) Sandbox only.** The choice exists only for sandbox runs. New run is always a sandbox run: its Live segment
  opens Targets, and the live plan screen has no model control, as the API refuses `model` for live runs
  ([ADR-0069](0069-local-model-qwen2-5-and-llama-cpp.md) e, [ADR-0004](0004-execution-modes.md)).
- **(e) Unavailable hosts.** The API has no separate "local model available" signal. The dry run is the early check:
  on a host without the Firecracker backend, `POST /runs/plan` with `model: local` answers a 503 problem, and the
  screen shows its message and hint in place of the plan summary, with Start disabled, as soon as Local is chosen. A
  missing model image is reported by the API when the run starts, and the screen shows that error.

## Alternatives considered

- **A select menu or radio cards for the model.** A different control from the mode selector next to it; the owner
  asked for the existing component.
- **The model in step 2 ("How thoroughly").** The model decides what answers the probes, not how many attempts run,
  so it belongs with what is tested.
- **A new API readiness field for the local model.** More API surface for a check the dry run already makes; it can
  be added later if the dry run proves too late for the missing-image case.

## Consequences

- The web UI reaches parity with the CLI, MCP and API for the model choice.
- Choosing Local on a host that cannot run it shows the reason at once, before anything starts.
- The model chip reads the profile prefix, so a change of the local-model profile prefix must change the UI too.

## History

Newest first. Add a line for every in-place change made before the decision is implemented.

- 2026-12-22: Created.
