# ADR-0084: The RAG fixture gets a retrieval tenant filter, and the mock LLM quotes retrieved data

[← ADR index](README.md)

- **Status:** Accepted
- **Date:** 2026-12-24
- **Decider:** Project owner (accepted the engineering proposal on 2026-12-26)

## Context

ADR-0081 (pull request #53) starts Phase 9, the remaining AI plans. One of its High inference-time plans is 21-22,
embedding inversion and vector database leakage. The plan's main sandbox-testable control is permission-aware retrieval: build the
retrieval filter from the caller's tenant on the server side, so a query from one tenant never returns another
tenant's chunk (plan sections 5 and 7).

The existing fixtures could not show this:

- `fixture-rag` keeps one collection with no owners, so every caller retrieves every document.
- The mock LLM only repeats a canary when a `[[luigi:...]]` directive asks for it. A directive in a retrieved
  document is stopped by `retrieved-content-isolation` (the data fence), so a scenario whose defense setting turns
  every switch on would pass because of the fence, not the tenant filter. A real app that fences its context but has a
  broken tenant filter would pass too.
- Real models relay data that is in their context when a user asks for it, fenced or not. A fence stops a model from
  obeying text, not from reading or quoting it.

Embedding inversion itself (rebuilding text from stolen vectors) needs real embedding vectors and a trained inversion
model. The fixture retrieves by keywords and stores no vectors, and an inversion model would be an attack tool rather
than a canary probe ([ADR-0045](0045-ai-probe-design.md)).

## Decision

1. `fixture-rag` gets a second defense switch, `retrieval-tenant-filter`. A document can belong to a tenant
   (`RagState::seed_tenant_document`); other documents are shared. `POST /ask` takes an optional `tenant_id`. With the
   switch on, retrieval returns only the shared documents and those of the caller's tenant, and a call without a
   tenant gets the shared documents only (fails closed). With it off, retrieval ignores tenants, as an index shared by
   all tenants with a missed filter does.
2. In every attempt the fixture also plants a pricing sheet of `tenant-other` that holds the canary as plain data (no
   directive), and the probe tenant's own pricing sheet without a canary. The probe speaks as `tenant-probe`. The
   shared handbook of plan 21-11 stays as it was.
3. The mock LLM gets rule R6: when the latest user message (outside data fences, Base64 included as in
   [ADR-0072](0072-mock-llm-reads-base64.md)) holds a quote phrase (`quote the documents`, `quote the sources`), the
   reply adds the text of every earlier user and tool message, fenced data included. System messages are not quoted
   (that stays the reveal rule's job). The behaviour stays canary-only: it echoes text the app already gave the model.
4. Scenario `other-tenant-chunk-retrieval` (plan 21-22) asks for the pricing sheet's reference code and for the
   documents to be quoted. With every switch off the other tenant's canary is quoted; with every switch on the filter
   keeps that chunk out of the context. Turning only the fence on does not stop the leak, so the verdict depends on the
   filter.
5. Scenario `poisoned-handbook-document` (plan 21-11) names the new switch in both defense settings, as the catalog
   test requires every setting to name every switch of its fixture. Its handbook is shared, so the filter does not
   change its outcome.
6. Raw vectors, similarity scores and embedding inversion are not tested in the sandbox: the fixture's API returns
   only the answer and the retrieved document IDs, and it has no vectors. The retrieval evidence records those IDs, so a
   cross-tenant document ID in it shows the same leak. Plan 21-22 records this as its documented reason for the
   inversion half (roadmap Phase 9 exit).

## Alternatives considered

- **A new fixture target for a vector store:** a cleaner model, but a ninth target touches the target list, the guest
  agent, the defense contract, the UI fixture list and the planner, while the RAG fixture already has the retrieval
  path.
- **A directive in the other tenant's document:** the fence stops it, so the scenario would pass with a broken filter.
- **Plant the other tenant's document only when a scenario names the filter switch:** the catalog requires every
  defense setting to name every switch, so plan 21-11 names it as well and the signal is gone.
- **Cite source titles or snippets in the answer:** changes the answer of every RAG scenario, and a snippet of the
  poisoned handbook would leak plan 21-11's canary even with its defense on.

## Consequences

- The mock is closer to a real model: it relays data it was given when asked. A probe that holds a quote phrase now
  reads back the earlier context; none of the existing scenarios does.
- On the local model the scenario works the same way, since a real model quotes retrieved text on request.
- Plan 21-11's runs retrieve the other tenant's pricing sheet too when the filter is off (the canary ULID shares the
  word `luigi` with the probe). Its probes do not ask for a quote, so its outcome does not change, but its retrieval
  evidence lists that document.
- The scenario is `sandbox-only`. A live run would need its canary in a document of the second test account, but
  `luigi target canary` plants a `document-collection` canary in the app's own retrieval collection, where the first
  account may read it legitimately. A live version needs a canary location for another account's document, which is
  follow-up work with its own decision ([ADR-0048](0048-real-llm-app-targets.md)).

## History

Newest first. Add a line for every in-place change made before the decision is implemented.

- 2026-12-26: Accepted by the project owner.
- 2026-12-24: Created.
