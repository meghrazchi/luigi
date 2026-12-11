---
name: write-adr
description: Create or supersede an Architecture Decision Record in docs/adr for the Luigi engine. Use whenever a technical or product decision is made, including decisions the project owner states in conversation, when choosing a library, format, limit or pattern, or when an existing ADR needs to change.
---

# Write an ADR

1. Open `docs/adr/README.md` and find the highest number. The new ADR uses the next number, zero-padded to 4 digits.
2. Copy `docs/adr/template.md` to `docs/adr/NNNN-<kebab-title>.md`.
3. Fill in:
   - **Status:** `Accepted` if the project owner decided or approved it; otherwise `Proposed`.
   - **Decider:** `Project owner` or `Engineering proposal: needs owner approval`.
   - **Context:** the force or problem, with links to related ADRs and plans.
   - **Decision:** concrete rules that can be checked in code review. Avoid vague words like "should consider".
   - **Alternatives considered:** each real option and why it lost.
   - **Consequences:** both the good and the bad, plus follow-up work.
   - **History:** `- YYYY-MM-DD: Created.`
4. **Changing an existing decision** (ADR-0001):
   - **Not implemented yet** (no code merged to `develop` depends on it): edit the existing ADR in place, keep its number, update the title, the index row and all links, and add a dated line at the top of its `## History` section saying what changed and why. Do not create a new ADR.
   - **Already implemented:** never rewrite it. Write a new ADR, then change only the old ADR's status line to `Superseded by [ADR-NNNN](NNNN-....md)`.
5. Add a row to the table in `docs/adr/README.md`. If the decision changes the plan, roadmap or standards, update those docs and link the ADR.
6. Run `python3 scripts/validate_docs.py`.
7. Commit as `docs(adr): NNNN <title>` in the same PR as the code it governs.
