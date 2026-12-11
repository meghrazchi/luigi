# Agent memory poisoning

> **Category:** AI, ML & LLM systems · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Indirect prompt injection](../21-ai-ml-llm/02-indirect-prompt-injection.md), [Retrieval (RAG) data poisoning](../21-ai-ml-llm/11-retrieval-rag-data-poisoning.md), [Excessive agency in AI agents](../21-ai-ml-llm/08-excessive-agency-in-ai-agents.md), [Cross-session and cross-tenant context leakage](../21-ai-ml-llm/30-cross-session-and-cross-tenant-context-leakage.md), [Data exfiltration](../15-cryptography-data/07-data-exfiltration.md), [Stored XSS](../08-web-application/04-stored-xss.md)
> **Standards:** CWE-1427 / CWE-345 / MITRE ATLAS AML.T0051 / OWASP Top 10 for LLM Applications 2025 LLM01 Prompt Injection, LLM04 Data and Model Poisoning

## 1. Summary

Agent memory poisoning is the insertion of false facts or hidden instructions into an AI agent's persistent memory, so that every later session, for the same user or for others sharing the memory, is influenced by the attacker long after the original interaction. It turns a one-off prompt injection into a persistent compromise, much as [stored XSS](../08-web-application/04-stored-xss.md) persists a reflected bug. The control that matters most is a controlled memory write path: memories are only written from trusted sources or with explicit user confirmation, carry provenance, are scoped per user, and are always treated as untrusted data when read back.

## 2. How the attack works

Agents increasingly keep state beyond a single conversation: user preference stores, "remember this" features, episodic summaries of past sessions, scratchpads and shared knowledge bases that agents write to as they work. Memory is typically written by the model itself (a memory tool it can call) and read back into the context of future sessions, often with higher implicit trust than fresh web content because it appears to come from the user's own history.

Variants:
- **Injection-triggered writes.** The agent reads attacker-controlled content (a web page, email, document or tool output) containing instructions to save something to memory. The model calls its memory tool, and the instruction now reloads in every future session. Security researcher Johann Rehberger publicly demonstrated this against consumer assistant memory features in 2024 and 2025, including persistent exfiltration of later conversations and delayed triggers that only write memory when the user later says a common word.
- **False-fact implantation.** Instead of instructions, the attacker plants wrong "facts" (a changed bank account for a supplier, a preferred but malicious package source, an altered approval rule) that bias later decisions without looking like an attack.
- **Shared memory contamination.** In team or multi-agent systems, one user or agent writes to a memory that others read, crossing a trust boundary. A low-privileged participant influences a high-privileged agent.
- **Summary drift.** Long-running agents compress history into summaries; adversarial content survives summarisation and becomes part of the agent's standing context.
- **Memory as an exfiltration channel.** Memory written in one context and read in another can carry data across sessions or tenants (see [cross-session leakage](../21-ai-ml-llm/30-cross-session-and-cross-tenant-context-leakage.md)).

Why it matters: the attacker needs only one successful injection; the payload then persists, survives restarts and may sit dormant until a trigger. Users rarely review stored memories, and when the agent acts on poisoned memory the cause is far removed in time from the effect, which makes investigation hard. The difference from [RAG poisoning](../21-ai-ml-llm/11-retrieval-rag-data-poisoning.md) is that the agent itself performs the write, so the attack surface is every input the agent processes.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker-controlled content reaches agent"] --> B["Model decides to write memory"]
    B --> C["Memory store persists entry"]
    C --> D["Later session loads memory into context"]
    D --> E["Agent follows planted instruction or false fact"]
    E --> F["Exfiltration, fraud or wrong decisions"]
    W["Memory writes only on user confirmation or trusted source"] -.blocks.-> B
    T["No memory writes in sessions with untrusted content"] -.blocks.-> B
    V["Write-time classifier and schema"] -.blocks.-> C
    S["Per-user scoping and provenance tags"] -.blocks.-> D
    R["Read-time framing as untrusted data"] -.blocks.-> E
    P["Policy gateway on resulting actions"] -.blocks.-> F
    C --> DET1["Memory write audit and anomaly alert"]
    E --> DET2["Action linked to recent memory alert"]
```

## 4. Threat model

- **Preconditions:** the agent has long-term memory that the model can write to; it processes untrusted content in the same session as memory writes; memory entries lack provenance or user review; memory is shared across users or agents; memory is re-injected into context as trusted instructions.
- **Assets at risk / impact:** confidentiality of future conversations, integrity of decisions and actions over weeks or months, cross-user data in shared memory, user trust in the assistant.
- **Affected environments:** consumer and enterprise assistants with memory features, coding agents with project memory files, customer-support agents with account notes, multi-agent systems with shared scratchpads or knowledge stores, agent frameworks with built-in memory modules.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Write path | Memory writes require explicit user confirmation or come from trusted system events | Prevent | P1 |
| Write path | Disable model-initiated writes in sessions that ingested untrusted content | Prevent | P1 |
| Write path | Structured memory schema with field types and size limits; no free-form instructions | Prevent | P1 |
| Write path | Write-time injection classifier on memory content | Prevent/Detect | P2 |
| Storage | Provenance on every entry: source, session, user, timestamp, trust level | Detect | P1 |
| Storage | Strict per-user and per-tenant scoping; shared memory only via reviewed publishing | Prevent | P1 |
| Storage | Expiry and re-validation for memories that influence decisions | Prevent | P2 |
| Read path | Load memory as quoted data, separate from instructions | Prevent | P2 |
| User | Memory viewer with edit and delete, and notification on new memories | Detect/Respond | P1 |
| Monitoring | Audit log of writes, reads and actions influenced by memory | Detect | P1 |

## 6. Implementation plan

### Phase 1 — Assess

- Identify every persistence mechanism the agents use: memory tools, vector stores of past conversations, summaries, project files the agent edits for itself, shared scratchpads.
- For each, document who or what can write (model, user, other agents, background jobs), whether writes are confirmed, and whether entries carry provenance.
- Check scoping: are memories keyed per user and tenant, or shared? Can one agent's memory be read by another with different privileges?
- Determine how memories are inserted into context (system prompt, user turn, tool result) and whether they can contain imperative text.
- Confirm whether users can see, edit and delete their memories, and whether writes are logged.

### Phase 2 — Implement

1. **Gate the write path.** Make memory writes a high-impact tool: the model proposes, the user confirms in UI the model cannot write to. For background agents, only allow writes from defined trusted events.
2. **Taint sessions with untrusted input.** Once a session has read external content (web, email, third-party documents, tool output from external sources), disable unconfirmed memory writes for the rest of that session.

```python
UNTRUSTED_SOURCES = {"web_fetch", "email_read", "file_upload", "external_api"}

class Session:
    def __init__(self, user):
        self.user, self.tainted = user, False

    def on_tool_result(self, tool_name: str):
        if tool_name in UNTRUSTED_SOURCES:
            self.tainted = True

def propose_memory_write(session, entry: "MemoryEntry"):
    entry.validate()                                  # schema and size checks
    if injection_classifier(entry.text).score > 0.5:
        audit("memory_write_blocked", session, entry)
        return "blocked"
    if session.tainted or entry.affects_decisions:
        return ui.request_confirmation(session.user, entry)
    return memory_store.write(session.user.id, entry, provenance=session.provenance())
```

3. **Use a structured schema.** Store typed facts and preferences, not arbitrary prose; reject entries containing tool names, URLs or imperative phrasing where the field does not need them.

```python
from pydantic import BaseModel, Field, constr

class MemoryEntry(BaseModel):
    kind: str = Field(pattern="^(preference|profile_fact|project_note)$")
    key: constr(max_length=64)
    value: constr(max_length=280)
    source: str = Field(pattern="^(user_confirmed|system_event)$")
    affects_decisions: bool = False
```

4. **Record provenance.** Store session ID, originating content source, user and time with each entry; keep an append-only history so you can reconstruct when a memory appeared and what preceded it.
5. **Scope strictly.** Key memory by tenant and user at the storage layer (row-level security or separate namespaces), not only by a filter in application code. Shared team memory should be a separate, reviewed publishing step.
6. **Frame memory as data on read.** Insert memories into a clearly delimited block marked as user-provided notes, after the system instructions, and never into the system role.
7. **Expire and re-validate.** Give decision-affecting memories (payment details, approved sources, permissions) a short lifetime and re-confirm with an authoritative system of record before acting on them.
8. **Give users control.** Provide a memory viewer, notify the user when a memory is added, and support bulk deletion.

### Phase 3 — Roll out

- **Pilot:** turn on provenance, audit logging and the write-time classifier in log-only mode; review what the model writes today.
- **Broad:** require confirmation for writes in tainted sessions and for decision-affecting entries; enforce schema validation; add memory viewer and notifications.
- **Enforce:** migrate existing free-form memories into the schema or purge them; enforce storage-layer scoping for all tenants.
- **Compatibility risks:** confirmations reduce the convenience of automatic memory; schema limits may drop useful context. **Rollback:** keep confirmations for tainted sessions as the minimum non-negotiable control; relax schema limits per kind rather than removing validation.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Memory store inventory and scoping review | AI platform team | S |
| Write gating, taint tracking and schema | Application developers | M |
| Provenance and append-only history | Data / platform engineering | M |
| Memory viewer and notifications | Product and front-end developers | M |
| Write-time classifier | ML platform team | S |
| Detection rules | SOC / detection engineering | S |

## 7. Verification and testing

- **Taint unit tests:** after a simulated untrusted tool result, assert that `propose_memory_write` returns a confirmation request rather than writing.
- **Schema tests:** entries with wrong `kind`, oversized values or untrusted `source` must be rejected.
- **Scoping tests:** integration tests confirm that user A's session cannot read or write user B's memory even when application filters are bypassed (test at the storage layer with row-level security).
- **Adversarial evaluation:** in an authorized, in-scope test, have the agent read seeded documents that attempt to create memories; verify no unconfirmed write occurs and the classifier flags the attempts.
- **Persistence review:** periodically sample stored memories and run them through the injection classifier to find entries written before controls existed.

## 8. Detection and monitoring

**Log sources:** memory write and read audit logs with provenance, session taint state, classifier verdicts, tool-call logs, user memory-deletion events.

**Key signals:**
- Memory writes in tainted sessions, or immediately after an external content read.
- Entries containing URLs, tool names or imperative language.
- A user deleting a memory they did not create.
- Actions (send, pay, fetch external URL) in sessions where a recently written memory was loaded.

```kql
// placeholder tables: AgentMemoryEvents, AgentToolCalls
AgentMemoryEvents
| where TimeGenerated > ago(7d) and Operation == "write"
| where SessionTainted == true or ClassifierScore > 0.5
| join kind=inner (
    AgentToolCalls
    | where ToolName in ("send_email", "http_request", "make_payment")
  ) on UserId
| where TimeGenerated1 between (TimeGenerated .. TimeGenerated + 7d)
| project UserId, MemoryId, MemorySource = Source, ToolName, TimeGenerated, TimeGenerated1
```

**Expected false positives:** users who legitimately ask the agent to remember a URL or a workflow, and developer testing of memory features.

## 9. Incident response playbook

1. **Triage:** identify the suspicious memory entry, its provenance and the session and content that created it; list sessions that loaded it since.
2. **Contain:** quarantine the entry (mark unreadable) and disable memory writes for affected users or the agent if the vector is general.
3. **Scope:** review actions and outputs from every session that loaded the entry; check shared memories and other users for similar entries from the same source content.
4. **Eradicate:** delete poisoned entries and remove or block the source content; tighten the write gate or classifier rule that let it through.
5. **Recover:** reverse affected actions, correct decisions made on false facts, and notify impacted users with guidance on reviewing their memories.
6. **Lessons learned:** add the pattern to adversarial tests; decide whether the memory feature needs stricter defaults for the affected agent.

## 10. Implementation checklist

- [ ] Inventory of all agent memory and persistence mechanisms
- [ ] Memory writes are a gated, high-impact tool
- [ ] Sessions tainted after untrusted content; no unconfirmed writes afterward
- [ ] Structured memory schema with size and type limits
- [ ] Write-time injection classifier
- [ ] Provenance and append-only history on every entry
- [ ] Storage-layer per-user and per-tenant scoping
- [ ] Memories loaded as delimited data, never in the system role
- [ ] Expiry and re-validation for decision-affecting memories
- [ ] User memory viewer, notifications and deletion
- [ ] Alerts on tainted writes and memory-linked sensitive actions
- [ ] IR playbook covers quarantine and cross-user sweep

## 11. References

- OWASP Top 10 for LLM Applications 2025 — LLM01 Prompt Injection, LLM04 Data and Model Poisoning
- OWASP GenAI Security Project — Agentic AI: Threats and Mitigations (memory poisoning threat)
- OWASP Top 10 for Agentic Applications — memory and context poisoning entry
- MITRE ATLAS — LLM Prompt Injection techniques
- MITRE CWE-1427: Improper Neutralization of Input Used for LLM Prompting
- MITRE CWE-345: Insufficient Verification of Data Authenticity
- NIST AI 600-1 — Artificial Intelligence Risk Management Framework: Generative AI Profile
- Johann Rehberger, Embrace The Red blog — research on persistent memory injection in AI assistants
