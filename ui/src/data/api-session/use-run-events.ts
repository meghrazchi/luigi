"use client";

import { useCallback } from "react";

import { apiBaseUrl, fillPath } from "../api-client/api-client";
import { createFetchEventSource } from "../event-stream/fetch-event-source";
import { useEventStream, type EventStreamState } from "../event-stream/use-event-stream";
import { useApiSession } from "./ApiSessionProvider";
import { parseRunEvent, runEventNames, terminalRunEventNames, type RunEvent } from "./run-events";
import { readSessionToken } from "./session-token";

// Only the run pages import this module, so the event stream reader stays out of the shared
// first load (ADR-0064 budget).

/** Options of {@link useRunEvents}. */
export interface UseRunEventsOptions {
  /** The run to follow; `null` keeps the stream closed. */
  runId: string | null;
  /** Receives events in batches, at most once per frame; usually updates the Query cache. */
  onBatch: (events: RunEvent[]) => void;
  /** Minimum time between batches; 250 for chart data. */
  minIntervalMs?: number;
}

/**
 * Follows a run's server-sent events with the session's token in a header (ADR-0065): the
 * stream is read with `fetch`, because `EventSource` cannot send headers and the token never
 * goes in a URL. A 401 forgets the token; the stream ends after `completed` or `stream-error`.
 */
export function useRunEvents({
  runId,
  onBatch,
  minIntervalMs,
}: UseRunEventsOptions): EventStreamState {
  const { status, handleUnauthorized, fetchImplementation } = useApiSession();
  const url =
    runId === null || status !== "ready"
      ? null
      : `${apiBaseUrl}${fillPath("/runs/{run_id}/events", { run_id: runId })}`;
  const createEventSource = useCallback(
    (streamUrl: string) =>
      createFetchEventSource(streamUrl, {
        getToken: readSessionToken,
        onUnauthorized: handleUnauthorized,
        terminalEvents: terminalRunEventNames,
        fetchImplementation,
      }),
    [handleUnauthorized, fetchImplementation],
  );
  return useEventStream<RunEvent>({
    url,
    parse: parseRunEvent,
    onBatch,
    eventNames: runEventNames,
    minIntervalMs,
    createEventSource,
  });
}
