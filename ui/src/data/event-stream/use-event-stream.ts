"use client";

import { useEffect, useRef, useState } from "react";

import { createFrameBatcher, type FrameScheduler } from "./frame-batcher";

/** The part of `EventSource` the hook uses, so tests can pass a fake. */
export interface EventSourceLike {
  readonly readyState: number;
  addEventListener: (type: string, listener: (event: MessageEvent<string>) => void) => void;
  removeEventListener: (type: string, listener: (event: MessageEvent<string>) => void) => void;
  close: () => void;
}

/** Connection state, for the "Live updates paused. Reconnecting…" banner (design brief 2.8). */
export type EventStreamStatus = "idle" | "connecting" | "open" | "reconnecting" | "closed";

/** Options of {@link useEventStream}. */
export interface UseEventStreamOptions<TEvent> {
  /** The SSE endpoint, such as `/api/v1/runs/<id>/events`; `null` keeps the stream closed. */
  url: string | null;
  /** Turns one event into a typed event; return `undefined` (or throw) to drop it. */
  parse: (data: string, eventName: string) => TEvent | undefined;
  /** Receives events in batches, at most once per frame; usually updates the Query cache. */
  onBatch: (events: TEvent[]) => void;
  /** The SSE event names to listen to; `["message"]` by default. */
  eventNames?: readonly string[];
  /** Minimum time between batches; 250 for chart data (at most 4 updates a second). */
  minIntervalMs?: number;
  /**
   * Opens the stream. The API needs a bearer token, which the browser's `EventSource` cannot
   * send, so API streams use `createFetchEventSource` (`useRunEvents` wires it).
   */
  createEventSource: (url: string) => EventSourceLike;
  scheduler?: FrameScheduler;
}

/** What the hook reports back. */
export interface EventStreamState {
  status: EventStreamStatus;
  /** `Date.now()` of the last applied batch, for "last update at …". */
  lastUpdateAt: number | undefined;
}

const eventSourceClosed = 2;
const defaultEventNames = ["message"] as const;

/**
 * Subscribes to a Server-Sent Events stream and hands parsed events to `onBatch` in batches,
 * applied at most once per animation frame (ADR-0014). The source reconnects by itself; the
 * hook reports `reconnecting` meanwhile and closes the stream on unmount.
 */
export function useEventStream<TEvent>({
  url,
  parse,
  onBatch,
  eventNames = defaultEventNames,
  minIntervalMs = 0,
  createEventSource,
  scheduler,
}: UseEventStreamOptions<TEvent>): EventStreamState {
  // The status belongs to one URL; a new URL starts as "connecting" without a state reset.
  const [connection, setConnection] = useState<{ url: string; status: EventStreamStatus } | null>(
    null,
  );
  const [lastUpdateAt, setLastUpdateAt] = useState<number | undefined>(undefined);
  const parseRef = useRef(parse);
  const onBatchRef = useRef(onBatch);
  const createRef = useRef(createEventSource);
  const schedulerRef = useRef(scheduler);

  useEffect(() => {
    parseRef.current = parse;
    onBatchRef.current = onBatch;
    createRef.current = createEventSource;
    schedulerRef.current = scheduler;
  });

  // A stable key, so a new array with the same names does not reopen the stream.
  const eventNamesKey = eventNames.join("\n");

  useEffect(() => {
    if (url === null) {
      return undefined;
    }
    const batcher = createFrameBatcher<TEvent>(
      (events) => {
        onBatchRef.current(events);
        setLastUpdateAt(Date.now());
      },
      { minIntervalMs, scheduler: schedulerRef.current },
    );
    const source = createRef.current(url);
    const onOpen = () => {
      setConnection({ url, status: "open" });
    };
    const onError = () => {
      setConnection({
        url,
        status: source.readyState === eventSourceClosed ? "closed" : "reconnecting",
      });
    };
    const onMessage = (event: MessageEvent<string>) => {
      let parsed: TEvent | undefined;
      try {
        parsed = parseRef.current(event.data, event.type);
      } catch {
        parsed = undefined;
      }
      if (parsed !== undefined) {
        batcher.push(parsed);
      }
    };
    source.addEventListener("open", onOpen);
    source.addEventListener("error", onError);
    const names = eventNamesKey.split("\n");
    names.forEach((name) => {
      source.addEventListener(name, onMessage);
    });
    return () => {
      source.removeEventListener("open", onOpen);
      source.removeEventListener("error", onError);
      names.forEach((name) => {
        source.removeEventListener(name, onMessage);
      });
      source.close();
      batcher.dispose();
    };
  }, [url, eventNamesKey, minIntervalMs]);

  let status: EventStreamStatus = "connecting";
  if (url === null) {
    status = "idle";
  } else if (connection?.url === url) {
    status = connection.status;
  }
  return { status, lastUpdateAt };
}
