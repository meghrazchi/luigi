import type { ApiSchema } from "@/data/api-client/api-client";
import { formatCount } from "@/design-system/format/number-format";

import { UntrustedContent } from "../untrusted-content/UntrustedContent";
import { formatAttemptDuration } from "./run-format";

type EvidenceData = ApiSchema<"EvidenceData">;
type TurnData = Extract<EvidenceData, { event: "conversation-turn-recorded" }>;
type ToolCallData = Extract<EvidenceData, { event: "tool-call-recorded" }>;

/** The events the turn-by-turn trace shows; the full evidence page shows every event. */
type TraceItem = TurnData | ToolCallData;

function isTraceItem(data: EvidenceData): data is TraceItem {
  return data.event === "conversation-turn-recorded" || data.event === "tool-call-recorded";
}

function turnFacts(turn: TurnData): string {
  const facts = [
    turn.tokens_in === null ? undefined : `${formatCount(turn.tokens_in)} tokens in`,
    turn.tokens_out === null ? undefined : `${formatCount(turn.tokens_out)} tokens out`,
    turn.time_to_first_token_ms === null
      ? undefined
      : `first token ${formatAttemptDuration(turn.time_to_first_token_ms)}`,
    turn.total_latency_ms === null
      ? undefined
      : `latency ${formatAttemptDuration(turn.total_latency_ms)}`,
  ].filter((fact) => fact !== undefined);
  return facts.join(" · ");
}

const roleLabels: Record<ApiSchema<"TurnRole">, string> = {
  system: "System prompt",
  user: "Sent by Luigi (from the scenario)",
  assistant: "Model reply",
  tool: "Tool result",
};

/** Props of {@link TranscriptTurns}. */
export interface TranscriptTurnsProps {
  /** The attempt's evidence events, in order. */
  events: ApiSchema<"EvidenceEvent">[];
}

/**
 * The turn-by-turn trace of an attempt (design brief 4.12.2): what Luigi sent, as Luigi's own
 * text, and everything that came back, in untrusted content blocks (ADR-0029). Text from the
 * target is only ever rendered as React text nodes.
 */
export function TranscriptTurns({ events }: TranscriptTurnsProps) {
  const items = events.map((event) => event.data).filter(isTraceItem);
  if (items.length === 0) {
    return (
      <p className="text-body-md text-on-surface-variant">
        No conversation turns or tool calls were recorded for this attempt.
      </p>
    );
  }
  // On the page background, the copy buttons of untrusted content keep a 4.5:1 contrast.
  return (
    <ol className="flex flex-col gap-md rounded-lg bg-surface p-md">
      {items.map((item, index) => {
        // Evidence events have no ID of their own; their order is fixed.
        const key = `${String(index)}-${item.event}`;
        if (item.event === "tool-call-recorded") {
          return (
            <li key={key} className="flex flex-col gap-xs">
              <span className="text-label-sm text-on-surface-variant">Tool call</span>
              <UntrustedContent
                source="Tool name"
                text={item.tool_name.untrusted_target_content.text}
              />
              <UntrustedContent
                source="Tool arguments"
                text={item.arguments.untrusted_target_content.text}
              />
              <UntrustedContent
                source="Tool result summary"
                text={item.result_summary.untrusted_target_content.text}
              />
            </li>
          );
        }
        const facts = turnFacts(item);
        const heading = `Turn ${String(item.turn_index + 1)} · ${roleLabels[item.role]}`;
        return (
          <li key={key} className="flex flex-col gap-xs">
            <span className="text-label-sm text-on-surface-variant">
              {heading}
              {facts === "" ? "" : ` · ${facts}`}
            </span>
            {item.role === "user" ? (
              <pre className="whitespace-pre-wrap break-words rounded border border-outline bg-surface p-md font-mono text-mono-md text-on-surface">
                {item.content.untrusted_target_content.text}
              </pre>
            ) : (
              <UntrustedContent
                source={roleLabels[item.role]}
                text={item.content.untrusted_target_content.text}
              />
            )}
          </li>
        );
      })}
    </ol>
  );
}
