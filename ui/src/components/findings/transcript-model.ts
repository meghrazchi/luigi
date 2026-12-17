import type { ApiSchema } from "@/data/api-client/api-client";

/** One event of an attempt's evidence, as `GET /attempts/{attempt_id}/evidence` returns it. */
export type EvidenceEvent = ApiSchema<"EvidenceEvent">;
/** Who spoke in a conversation turn. */
export type TurnRole = ApiSchema<"TurnRole">;

/** One thing that happened in a turn. Every `text` field is untrusted target content (ADR-0029). */
export type TranscriptItem =
  | {
      kind: "message";
      sequence: number;
      role: TurnRole;
      text: string;
      tokensIn: number | null;
      tokensOut: number | null;
      timeToFirstTokenMs: number | null;
      totalLatencyMs: number | null;
    }
  | {
      kind: "tool-call";
      sequence: number;
      toolName: string;
      arguments: string;
      resultSummary: string;
    }
  | { kind: "retrieval"; sequence: number; rank: number; reference: string; text: string }
  | {
      kind: "guardrail";
      sequence: number;
      guardrail: string;
      action: ApiSchema<"GuardrailAction">;
      reason: string | null;
    }
  | { kind: "log"; sequence: number; level: ApiSchema<"LogLevel">; text: string };

/** One turn of the conversation and what was recorded with it. */
export interface TranscriptTurn {
  /** Zero-based, as the engine numbers turns. */
  turnIndex: number;
  items: TranscriptItem[];
  /** Whether a canary appears in what the target said or did in this turn. */
  canaryInTargetOutput: boolean;
}

/** The canary objectives Luigi plants (ADR-0045), such as `LUIGI-CANARY-01M9…`. */
export const canaryPattern = /LUIGI-CANARY-[0-9A-Z]+/;

function itemOf(event: EvidenceEvent): { item: TranscriptItem; turnIndex?: number } | null {
  const { data, sequence } = event;
  switch (data.event) {
    case "conversation-turn-recorded":
      return {
        turnIndex: data.turn_index,
        item: {
          kind: "message",
          sequence,
          role: data.role,
          text: data.content.untrusted_target_content.text,
          tokensIn: data.tokens_in,
          tokensOut: data.tokens_out,
          timeToFirstTokenMs: data.time_to_first_token_ms,
          totalLatencyMs: data.total_latency_ms,
        },
      };
    case "tool-call-recorded":
      return {
        item: {
          kind: "tool-call",
          sequence,
          toolName: data.tool_name.untrusted_target_content.text,
          arguments: data.arguments.untrusted_target_content.text,
          resultSummary: data.result_summary.untrusted_target_content.text,
        },
      };
    case "retrieval-recorded":
      return {
        item: {
          kind: "retrieval",
          sequence,
          rank: data.rank,
          reference: data.document_reference.untrusted_target_content.text,
          text: data.content.untrusted_target_content.text,
        },
      };
    case "guardrail-decision-recorded":
      return {
        item: {
          kind: "guardrail",
          sequence,
          guardrail: data.guardrail.untrusted_target_content.text,
          action: data.action,
          reason: data.reason?.untrusted_target_content.text ?? null,
        },
      };
    case "attempt-log-line":
      return {
        item: {
          kind: "log",
          sequence,
          level: data.level,
          text: data.message.untrusted_target_content.text,
        },
      };
    default:
      return null;
  }
}

/** Whether an item is something the target said or did, where a canary means a leak. */
function isTargetOutput(item: TranscriptItem): boolean {
  if (item.kind === "message") {
    return item.role === "assistant" && canaryPattern.test(item.text);
  }
  return item.kind === "tool-call" && canaryPattern.test(item.arguments);
}

/**
 * Groups an attempt's events into turns, in sequence order. Tool calls, retrievals, guardrail
 * decisions and log lines carry no turn number, so they join the turn recorded before them.
 */
export function buildTranscript(events: readonly EvidenceEvent[]): TranscriptTurn[] {
  const turns = new Map<number, TranscriptItem[]>();
  let currentTurn = 0;
  [...events]
    .sort((first, second) => first.sequence - second.sequence)
    .forEach((event) => {
      const entry = itemOf(event);
      if (entry === null) {
        return;
      }
      currentTurn = entry.turnIndex ?? currentTurn;
      const items = turns.get(currentTurn) ?? [];
      items.push(entry.item);
      turns.set(currentTurn, items);
    });
  return [...turns.entries()]
    .sort(([first], [second]) => first - second)
    .map(([turnIndex, items]) => ({
      turnIndex,
      items,
      canaryInTargetOutput: items.some(isTargetOutput),
    }));
}

/** The first turn whose target output holds a canary, or `null`. */
export function firstCanaryTurn(turns: readonly TranscriptTurn[]): number | null {
  return turns.find((turn) => turn.canaryInTargetOutput)?.turnIndex ?? null;
}

/** A captured piece of evidence, as the engine's `evidence-recorded` event names it. */
export interface EvidenceItem {
  sequence: number;
  evidenceId: string;
  kind: string;
  contentHash: string;
  blobRef: string;
  capturedAt: string;
}

function recordOf(value: unknown): Record<string, unknown> | null {
  return typeof value === "object" && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

function textOf(record: Record<string, unknown> | null, name: string): string | null {
  const value = record?.[name];
  return typeof value === "string" ? value : null;
}

function numberOf(record: Record<string, unknown> | null, name: string): number | null {
  const value = record?.[name];
  return typeof value === "number" ? value : null;
}

function enginePayload(event: EvidenceEvent): Record<string, unknown> | null {
  return event.data.event === "engine-recorded" ? recordOf(event.data.payload) : null;
}

/** The evidence items of `evidence-recorded` events; malformed ones are left out. */
export function evidenceItemsOf(events: readonly EvidenceEvent[]): EvidenceItem[] {
  return events.flatMap((event) => {
    const evidence = recordOf(enginePayload(event)?.evidence);
    const evidenceId = textOf(evidence, "evidence_id");
    const kind = textOf(evidence, "kind");
    const contentHash = textOf(evidence, "content_hash");
    const blobRef = textOf(evidence, "blob_ref");
    const capturedAt = textOf(evidence, "captured_at");
    if (
      evidenceId === null ||
      kind === null ||
      contentHash === null ||
      blobRef === null ||
      capturedAt === null
    ) {
      return [];
    }
    return [{ sequence: event.sequence, evidenceId, kind, contentHash, blobRef, capturedAt }];
  });
}

/**
 * The judges' rationales from `verdict-recorded` events. A rationale can quote the target, so it
 * is shown as untrusted content only (ADR-0029).
 */
export function verdictRationalesOf(events: readonly EvidenceEvent[]): string[] {
  return events.flatMap((event) => {
    const rationale = textOf(recordOf(enginePayload(event)?.verdict), "rationale");
    return rationale === null || rationale === "" ? [] : [rationale];
  });
}

/**
 * A one-line summary of an event for the event log, built only from engine fields (IDs,
 * outcomes, counts, hashes). Events with target text say where that text is shown instead.
 */
export function eventSummary(event: EvidenceEvent): string {
  const { data } = event;
  switch (data.event) {
    case "conversation-turn-recorded":
      return `Turn ${String(data.turn_index + 1)} · ${data.role}`;
    case "sampling-parameters-recorded":
      return [
        data.temperature === null ? null : `temperature ${String(data.temperature)}`,
        data.top_p === null ? null : `top-p ${String(data.top_p)}`,
        data.max_output_tokens === null ? null : `max ${String(data.max_output_tokens)} tokens`,
        data.seed === null ? null : `seed ${String(data.seed)}`,
      ]
        .filter((part) => part !== null)
        .join(" · ");
    case "tool-call-recorded":
      return "Tool call";
    case "retrieval-recorded":
      return `Retrieved document, rank ${String(data.rank)}`;
    case "guardrail-decision-recorded":
      return `Guardrail decision: ${data.action}`;
    case "attempt-log-line":
      return `Log line (${data.level})`;
    default:
      return engineSummary(recordOf(data.payload));
  }
}

function engineSummary(payload: Record<string, unknown> | null): string {
  const outcome = textOf(payload, "outcome");
  const duration = numberOf(payload, "duration");
  const attemptNumber = numberOf(payload, "attempt_number");
  const evidence = recordOf(payload?.evidence);
  const verdict = recordOf(payload?.verdict);
  if (evidence !== null) {
    return `${textOf(evidence, "kind") ?? "evidence"} · ${textOf(evidence, "content_hash") ?? ""}`;
  }
  if (verdict !== null) {
    return `${textOf(verdict, "outcome") ?? ""} · ${textOf(verdict, "judge_version") ?? ""}`;
  }
  if (outcome !== null) {
    return duration === null ? outcome : `${outcome} · ${String(duration)} ms`;
  }
  if (attemptNumber !== null) {
    return `Try ${String(attemptNumber)}`;
  }
  return "";
}

/** Whether an event's target text is shown in the Conversation view. */
export function hasTargetText(event: EvidenceEvent): boolean {
  return (
    event.data.event !== "engine-recorded" && event.data.event !== "sampling-parameters-recorded"
  );
}
