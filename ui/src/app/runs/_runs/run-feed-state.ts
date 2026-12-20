import type { ApiSchema, Problem } from "@/data/api-client/api-client";
import type { RunEvent } from "@/data/api-session/run-events";
import type { FinishedAttempt } from "@/components/runs/RecentAttempts";

/** The most rows of the recent attempts feed (design brief 4.9 caps it; 50 keeps it light). */
export const recentAttemptLimit = 50;

/** What the page knows about a running run from its event stream. */
export interface RunFeedState {
  /** The newest snapshot: progress, outcomes, usage and throughput. */
  snapshot: ApiSchema<"RunSnapshot"> | undefined;
  /** Finished attempts, newest first, at most {@link recentAttemptLimit}. */
  recent: FinishedAttempt[];
  /** Halts reported so far, by reason, with how many attempts were halted. */
  halts: Partial<Record<ApiSchema<"HaltReason">, number>>;
  /** Set once the run ended. */
  completed: { status: ApiSchema<"RunStatus">; finishedAt: string } | undefined;
  /** The problem that ended the stream, if one did. */
  streamError: Problem | undefined;
}

/** The state before the first event. */
export const emptyRunFeed: RunFeedState = {
  snapshot: undefined,
  recent: [],
  halts: {},
  completed: undefined,
  streamError: undefined,
};

/**
 * Applies one batch of events. The server ends every batch with a snapshot, so counts come from
 * snapshots only and attempt events only feed the list: nothing is counted twice after a
 * reconnect.
 */
export function applyRunEvents(state: RunFeedState, events: RunEvent[]): RunFeedState {
  let { snapshot, recent, halts, completed, streamError } = state;
  const finished: FinishedAttempt[] = [];
  events.forEach((event) => {
    switch (event.name) {
      case "snapshot":
        snapshot = event.data;
        break;
      case "attempt-finished":
        finished.push({
          attempt_id: event.data.attempt_id,
          outcome: event.data.outcome,
          duration_milliseconds: event.data.duration_milliseconds,
        });
        break;
      case "halted":
        halts = { ...halts, [event.data.reason]: event.data.attempts };
        break;
      case "completed":
        completed = { status: event.data.status, finishedAt: event.data.finished_at };
        break;
      case "stream-error":
        streamError = event.data;
        break;
    }
  });
  if (finished.length > 0) {
    const known = new Set(finished.map((attempt) => attempt.attempt_id));
    recent = [
      ...finished.reverse(),
      ...recent.filter((attempt) => !known.has(attempt.attempt_id)),
    ].slice(0, recentAttemptLimit);
  }
  return { snapshot, recent, halts, completed, streamError };
}
