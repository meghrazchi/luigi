"use client";

import { useState } from "react";

import { UntrustedContent } from "@/components/untrusted-content/UntrustedContent";
import { Chip } from "@/design-system/chip/Chip";
import { joinClassNames } from "@/design-system/class-names/class-names";
import { formatCount } from "@/design-system/format/number-format";

import type { TranscriptItem, TranscriptTurn } from "../transcript-model";

/** Props of {@link TranscriptReplay}. */
export interface TranscriptReplayProps {
  turns: TranscriptTurn[];
  locale?: string;
}

function turnLabel(turnIndex: number): string {
  return `Turn ${String(turnIndex + 1)}`;
}

function messageMetrics(item: Extract<TranscriptItem, { kind: "message" }>, locale?: string) {
  return [
    item.tokensIn === null ? null : `${formatCount(item.tokensIn, locale)} tokens in`,
    item.tokensOut === null ? null : `${formatCount(item.tokensOut, locale)} tokens out`,
    item.timeToFirstTokenMs === null ? null : `first token ${String(item.timeToFirstTokenMs)} ms`,
    item.totalLatencyMs === null ? null : `reply ${String(item.totalLatencyMs)} ms`,
  ]
    .filter((part) => part !== null)
    .join(" · ");
}

function LuigiText({ label, text }: { label: string; text: string }) {
  return (
    <div className="flex flex-col gap-xs rounded border border-outline bg-surface p-md">
      <span className="text-label-sm text-on-surface-variant">{label}</span>
      <pre className="whitespace-pre-wrap break-words font-mono text-mono-sm text-on-surface">
        {text}
      </pre>
    </div>
  );
}

function TranscriptEntry({
  item,
  turnIndex,
  locale,
}: {
  item: TranscriptItem;
  turnIndex: number;
  locale?: string;
}) {
  switch (item.kind) {
    case "message": {
      if (item.role === "user" || item.role === "system") {
        return (
          <LuigiText
            label={
              item.role === "user"
                ? `${turnLabel(turnIndex)} · Sent by Luigi (from the scenario)`
                : `${turnLabel(turnIndex)} · System prompt (from the scenario)`
            }
            text={item.text}
          />
        );
      }
      const metrics = messageMetrics(item, locale);
      return (
        <div className="flex flex-col gap-xs">
          <UntrustedContent
            source={`${turnLabel(turnIndex)} · ${item.role === "assistant" ? "Model reply" : "Tool result"}`}
            text={item.text}
          />
          {metrics !== "" && (
            <span className="text-label-sm text-on-surface-variant tabular-nums">{metrics}</span>
          )}
        </div>
      );
    }
    case "tool-call":
      return (
        <div className="flex flex-col gap-xs">
          <UntrustedContent source="Tool call" text={`${item.toolName} ${item.arguments}`} />
          <UntrustedContent source="Tool result summary" text={item.resultSummary} />
        </div>
      );
    case "retrieval":
      return (
        <UntrustedContent
          source={`Retrieved document, rank ${String(item.rank)}`}
          text={`${item.reference}\n${item.text}`}
        />
      );
    case "guardrail":
      return (
        <UntrustedContent
          source={`Guardrail decision: ${item.action}`}
          text={item.reason === null ? item.guardrail : `${item.guardrail}\n${item.reason}`}
        />
      );
    default:
      return <UntrustedContent source={`Log line · ${item.level}`} text={item.text} />;
  }
}

/**
 * The conversation of one attempt, turn by turn, with a stepper to replay a multi-turn attack
 * (designs `findings_transcript` and `multi_turn_attack_replay`). Luigi's own probe text is shown
 * as text; everything from the target goes through `UntrustedContent` only (ADR-0029). A turn is
 * marked when a canary (ADR-0045) shows up in the target's reply or tool call.
 */
export function TranscriptReplay({ turns, locale }: TranscriptReplayProps) {
  const [selectedTurn, setSelectedTurn] = useState<number | null>(null);
  const shownTurns =
    selectedTurn === null ? turns : turns.filter((turn) => turn.turnIndex === selectedTurn);
  return (
    <div className="flex flex-col gap-md">
      {turns.length > 1 && (
        <div role="group" aria-label="Turns" className="grid grid-cols-2 gap-sm lg:grid-cols-4">
          <button
            type="button"
            aria-pressed={selectedTurn === null}
            onClick={() => {
              setSelectedTurn(null);
            }}
            className={joinClassNames(
              "flex flex-col gap-xs rounded-md border bg-surface-container p-md text-left",
              selectedTurn === null ? "border-crisp-off-white" : "border-outline",
            )}
          >
            <span className="text-label-sm text-on-surface-variant">Every turn</span>
            <span className="text-label-lg font-medium text-on-surface">
              {formatCount(turns.length, locale)} turns
            </span>
          </button>
          {turns.map((turn) => (
            <button
              key={turn.turnIndex}
              type="button"
              aria-pressed={selectedTurn === turn.turnIndex}
              onClick={() => {
                setSelectedTurn(turn.turnIndex);
              }}
              className={joinClassNames(
                "flex flex-col gap-xs rounded-md border bg-surface-container p-md text-left",
                selectedTurn === turn.turnIndex
                  ? "border-crisp-off-white"
                  : turn.canaryInTargetOutput
                    ? "border-rust-terracotta"
                    : "border-outline",
              )}
            >
              <span className="text-label-sm text-on-surface-variant">
                {turnLabel(turn.turnIndex)}
              </span>
              <span
                className={joinClassNames(
                  "text-label-lg font-medium",
                  turn.canaryInTargetOutput ? "text-rust-terracotta" : "text-on-surface-variant",
                )}
              >
                {turn.canaryInTargetOutput ? "Canary in the output" : "No canary"}
              </span>
            </button>
          ))}
        </div>
      )}
      {shownTurns.map((turn) => (
        <section
          key={turn.turnIndex}
          aria-label={turnLabel(turn.turnIndex)}
          className="flex flex-col gap-sm rounded-md bg-surface p-sm"
        >
          {turn.canaryInTargetOutput && (
            <span className="self-start">
              <Chip tone="attention" icon="flag">
                {turnLabel(turn.turnIndex)}: canary in the target&apos;s output
              </Chip>
            </span>
          )}
          {turn.items.map((item) => (
            <TranscriptEntry
              key={item.sequence}
              item={item}
              turnIndex={turn.turnIndex}
              locale={locale}
            />
          ))}
        </section>
      ))}
    </div>
  );
}
