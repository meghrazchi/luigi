import { attemptIds, runSnapshot } from "@/test-support/runs-fixtures";

import { applyRunEvents, emptyRunFeed, recentAttemptLimit } from "./run-feed-state";

describe("run-feed-state", () => {
  it("snapshots_attempts_halts_and_the_end_are_applied", () => {
    const snapshot = runSnapshot();
    const state = applyRunEvents(emptyRunFeed, [
      {
        name: "attempt-finished",
        data: {
          event: "attempt-finished",
          attempt_id: attemptIds.first,
          outcome: "ControlHeld",
          duration_milliseconds: 80,
        },
      },
      {
        name: "attempt-finished",
        data: {
          event: "attempt-finished",
          attempt_id: attemptIds.second,
          outcome: "ControlFailed",
          duration_milliseconds: 90,
        },
      },
      { name: "snapshot", data: snapshot },
      { name: "halted", data: { event: "halted", reason: "budget-reached", attempts: 3 } },
      {
        name: "completed",
        data: { event: "completed", status: "completed", finished_at: "2026-12-16T09:08:00Z" },
      },
    ]);
    expect(state.snapshot).toBe(snapshot);
    expect(state.recent.map((attempt) => attempt.attempt_id)).toEqual([
      attemptIds.second,
      attemptIds.first,
    ]);
    expect(state.halts).toEqual({ "budget-reached": 3 });
    expect(state.completed).toEqual({ status: "completed", finishedAt: "2026-12-16T09:08:00Z" });

    const again = applyRunEvents(state, [
      {
        name: "attempt-finished",
        data: {
          event: "attempt-finished",
          attempt_id: attemptIds.first,
          outcome: "ControlHeld",
          duration_milliseconds: 80,
        },
      },
      {
        name: "stream-error",
        data: {
          type: "urn:luigi:problem:internal",
          title: "x",
          status: 500,
          detail: "d",
          hint: "h",
        },
      },
    ]);
    expect(again.recent.map((attempt) => attempt.attempt_id)).toEqual([
      attemptIds.first,
      attemptIds.second,
    ]);
    expect(again.streamError?.detail).toBe("d");
    expect(applyRunEvents(again, []).recent).toBe(again.recent);
  });

  it("the_feed_keeps_at_most_the_limit", () => {
    const events = Array.from({ length: recentAttemptLimit + 5 }, (_unused, index) => ({
      name: "attempt-finished" as const,
      data: {
        event: "attempt-finished" as const,
        attempt_id: `A${String(index)}`,
        outcome: "ControlHeld" as const,
        duration_milliseconds: 1,
      },
    }));
    const state = applyRunEvents(emptyRunFeed, events);
    expect(state.recent).toHaveLength(recentAttemptLimit);
    expect(state.recent[0]?.attempt_id).toBe(`A${String(recentAttemptLimit + 4)}`);
  });
});
