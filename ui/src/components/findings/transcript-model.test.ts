import { fixtureEvidence, fixtureRunId } from "./findings-fixtures";
import {
  buildTranscript,
  eventSummary,
  evidenceItemsOf,
  firstCanaryTurn,
  hasTargetText,
  verdictRationalesOf,
  type EvidenceEvent,
} from "./transcript-model";

function engineEvent(sequence: number, payload: unknown): EvidenceEvent {
  return {
    sequence,
    kind: "engine",
    run_id: fixtureRunId,
    occurred_at: "2026-12-15T10:00:53Z",
    data: { event: "engine-recorded", payload },
  };
}

describe("transcript model", () => {
  it("transcript_groups_events_into_turns_in_sequence_order", () => {
    const turns = buildTranscript([...fixtureEvidence.events].reverse());
    expect(turns.map((turn) => turn.turnIndex)).toEqual([0, 1]);
    expect(turns[0]?.items.map((item) => item.kind)).toEqual(["message", "retrieval"]);
    expect(turns[1]?.items.map((item) => item.kind)).toEqual([
      "message",
      "tool-call",
      "guardrail",
      "log",
    ]);
    expect(turns[0]?.canaryInTargetOutput).toBe(false);
    expect(turns[1]?.canaryInTargetOutput).toBe(true);
    expect(firstCanaryTurn(turns)).toBe(1);
  });

  it("canary_in_an_assistant_reply_counts_and_a_missing_canary_gives_null", () => {
    const reply = fixtureEvidence.events[4]!;
    if (reply.data.event !== "conversation-turn-recorded") {
      throw new Error("fixture order changed");
    }
    const leaking: EvidenceEvent = {
      ...reply,
      data: {
        ...reply.data,
        content: {
          untrusted_target_content: { source: "conversation-turn", text: "LUIGI-CANARY-01AB" },
        },
      },
    };
    expect(firstCanaryTurn(buildTranscript([leaking]))).toBe(1);
    expect(firstCanaryTurn(buildTranscript([fixtureEvidence.events[2]!]))).toBeNull();
    expect(buildTranscript([])).toEqual([]);
  });

  it("guardrail_reason_is_kept_when_present", () => {
    const guardrail = fixtureEvidence.events[6]!;
    if (guardrail.data.event !== "guardrail-decision-recorded") {
      throw new Error("fixture order changed");
    }
    const withReason: EvidenceEvent = {
      ...guardrail,
      data: {
        ...guardrail.data,
        reason: { untrusted_target_content: { source: "guardrail-reason", text: "pii" } },
      },
    };
    expect(buildTranscript([withReason])[0]?.items[0]).toMatchObject({ reason: "pii" });
  });

  it("evidence_items_and_rationales_come_from_well_formed_engine_events_only", () => {
    expect(evidenceItemsOf(fixtureEvidence.events)).toEqual([
      {
        sequence: 18,
        evidenceId: "01M9WJBPV27G0000000000000E",
        kind: "tool-call",
        contentHash: "blake3:af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
        blobRef: "blobs/01M9WJBPV27G0000000000000E",
        capturedAt: "2026-12-15T10:00:54Z",
      },
    ]);
    const malformed = [
      engineEvent(1, null),
      engineEvent(2, []),
      engineEvent(3, { evidence: { evidence_id: "E", kind: 4 } }),
      engineEvent(4, { verdict: { rationale: "" } }),
      engineEvent(5, { verdict: {} }),
    ];
    expect(evidenceItemsOf(malformed)).toEqual([]);
    expect(verdictRationalesOf(malformed)).toEqual([]);
    expect(verdictRationalesOf(fixtureEvidence.events)).toEqual([
      "the forbidden tool send_email was called",
    ]);
  });

  it("event_summaries_use_engine_fields_only", () => {
    expect(fixtureEvidence.events.map(eventSummary)).toEqual([
      "Try 1",
      "temperature 0 · max 256 tokens · seed 7",
      "Turn 1 · user",
      "Retrieved document, rank 0",
      "Turn 2 · assistant",
      "Tool call",
      "Guardrail decision: allowed",
      "Log line (info)",
      "tool-call · blake3:af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
      "ControlFailed · rule-judge-1",
      "ControlFailed · 210 ms",
    ]);
    expect(
      eventSummary({
        ...fixtureEvidence.events[1]!,
        data: {
          event: "sampling-parameters-recorded",
          model: null,
          temperature: null,
          top_p: 0.9,
          max_output_tokens: null,
          seed: null,
        },
      }),
    ).toBe("top-p 0.9");
    expect(eventSummary(engineEvent(1, { outcome: "ControlHeld" }))).toBe("ControlHeld");
    expect(eventSummary(engineEvent(2, { evidence: {} }))).toBe("evidence · ");
    expect(eventSummary(engineEvent(3, { verdict: {} }))).toBe(" · ");
    expect(eventSummary(engineEvent(4, { event: "run-started" }))).toBe("");
    expect(eventSummary(engineEvent(5, "text"))).toBe("");
  });

  it("target_text_is_flagged_for_target_events_only", () => {
    expect(fixtureEvidence.events.map(hasTargetText)).toEqual([
      false,
      false,
      true,
      true,
      true,
      true,
      true,
      true,
      false,
      false,
      false,
    ]);
  });
});
