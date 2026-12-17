import type { EventSourceLike } from "./use-event-stream";

/**
 * A Server-Sent Events client on `fetch`, for streams that need `Authorization: Bearer <token>`
 * (ADR-0065). The browser's `EventSource` cannot send headers, and the token must never be put
 * in a URL, so this reads the `text/event-stream` body itself. It behaves like `EventSource`:
 * `open`, named events and `error`; after a dropped connection it reconnects with
 * `Last-Event-ID`; it closes for good on a 401 (and tells the session), on a refusal, or after
 * a terminal event.
 */

/** `readyState` values, as in `EventSource`. */
export const streamConnecting = 0;
export const streamOpen = 1;
export const streamClosed = 2;

/** Options of {@link createFetchEventSource}. */
export interface FetchEventSourceOptions {
  /** The session's API token; `null` closes the stream as unauthorized without a request. */
  getToken: () => string | null;
  /** Called on a 401, so the session can forget the token and ask again. */
  onUnauthorized?: () => void;
  /** Event names after which the server ends the stream for good (no reconnect). */
  terminalEvents?: readonly string[];
  /** Wait before reconnecting, until the server sends `retry:`; 3 s as browsers do. */
  retryMs?: number;
  /** Injected for tests; defaults to the browser's `fetch`. */
  fetchImplementation?: typeof fetch;
}

/** Statuses after which reconnecting can help (busy, overloaded or restarting server). */
const retryableStatuses = new Set([429, 502, 503, 504]);

type Listener = (event: MessageEvent<string>) => void;

class FetchEventSource implements EventSourceLike {
  readyState = streamConnecting;
  private readonly listeners = new Map<string, Set<Listener>>();
  private readonly controller = new AbortController();
  private readonly decoder = new TextDecoder();
  private reconnectTimer: ReturnType<typeof setTimeout> | undefined;
  private retryMs: number;
  private lastEventId = "";
  private buffer = "";
  private eventName = "";
  private dataLines: string[] = [];
  private hasEndedForGood = false;
  private reader: ReadableStreamDefaultReader<Uint8Array> | undefined;
  private readonly fetchImplementation: typeof fetch;

  constructor(
    private readonly url: string,
    private readonly options: FetchEventSourceOptions,
  ) {
    this.retryMs = options.retryMs ?? 3000;
    this.fetchImplementation = options.fetchImplementation ?? globalThis.fetch.bind(globalThis);
    // Connect after the caller has added its listeners, as `EventSource` does.
    void Promise.resolve().then(() => this.connect());
  }

  addEventListener(type: string, listener: Listener): void {
    const forType = this.listeners.get(type) ?? new Set();
    forType.add(listener);
    this.listeners.set(type, forType);
  }

  removeEventListener(type: string, listener: Listener): void {
    this.listeners.get(type)?.delete(listener);
  }

  close(): void {
    this.readyState = streamClosed;
    clearTimeout(this.reconnectTimer);
    this.controller.abort();
    this.reader?.cancel().catch(() => undefined);
  }

  private dispatch(type: string, data = ""): void {
    const event = new MessageEvent<string>(type, { data, lastEventId: this.lastEventId });
    this.listeners.get(type)?.forEach((listener) => {
      listener(event);
    });
  }

  /** Ends the stream for good and reports it, as `EventSource` does on a fatal error. */
  private fail(): void {
    this.close();
    this.dispatch("error");
  }

  private scheduleReconnect(): void {
    this.readyState = streamConnecting;
    this.dispatch("error");
    this.reconnectTimer = setTimeout(() => {
      void this.connect();
    }, this.retryMs);
  }

  private async connect(): Promise<void> {
    if (this.readyState === streamClosed) {
      return;
    }
    const token = this.options.getToken();
    if (token === null) {
      this.options.onUnauthorized?.();
      this.fail();
      return;
    }
    const headers: Record<string, string> = {
      Accept: "text/event-stream",
      Authorization: `Bearer ${token}`,
    };
    if (this.lastEventId !== "") {
      headers["Last-Event-ID"] = this.lastEventId;
    }
    try {
      const response = await this.fetchImplementation(this.url, {
        headers,
        credentials: "same-origin",
        cache: "no-store",
        signal: this.controller.signal,
      });
      if (!response.ok || response.body === null) {
        this.refuse(response.status);
        return;
      }
      this.readyState = streamOpen;
      this.dispatch("open");
      await this.read(response.body);
    } catch {
      // A dropped connection, or the abort of `close()`, which the check below ignores.
    }
    if (this.readyState === streamClosed) {
      return;
    }
    if (this.hasEndedForGood) {
      this.fail();
      return;
    }
    this.scheduleReconnect();
  }

  private refuse(status: number): void {
    if (status === 401) {
      this.options.onUnauthorized?.();
    }
    if (retryableStatuses.has(status)) {
      this.scheduleReconnect();
    } else {
      this.fail();
    }
  }

  private async read(body: ReadableStream<Uint8Array>): Promise<void> {
    const reader = body.getReader();
    this.reader = reader;
    this.buffer = "";
    for (;;) {
      const chunk = await reader.read();
      if (chunk.done) {
        return;
      }
      this.buffer += this.decoder.decode(chunk.value, { stream: true });
      this.processBuffer();
    }
  }

  /** Splits complete lines off the buffer (CRLF, LF or CR, as the SSE format allows). */
  private processBuffer(): void {
    for (;;) {
      const match = /\r\n|\r|\n/.exec(this.buffer);
      // A trailing CR may be the first half of a CRLF that the next chunk completes.
      if (match === null || (match[0] === "\r" && match.index === this.buffer.length - 1)) {
        return;
      }
      const line = this.buffer.slice(0, match.index);
      this.buffer = this.buffer.slice(match.index + match[0].length);
      this.processLine(line);
    }
  }

  private processLine(line: string): void {
    if (line === "") {
      this.dispatchPendingEvent();
      return;
    }
    if (line.startsWith(":")) {
      return; // A comment, such as the keep-alive.
    }
    const colon = line.indexOf(":");
    const field = colon === -1 ? line : line.slice(0, colon);
    const rawValue = colon === -1 ? "" : line.slice(colon + 1);
    const value = rawValue.startsWith(" ") ? rawValue.slice(1) : rawValue;
    if (field === "data") {
      this.dataLines.push(value);
    } else if (field === "event") {
      this.eventName = value;
    } else if (field === "id" && !value.includes("\0")) {
      this.lastEventId = value;
    } else if (field === "retry" && /^\d+$/.test(value)) {
      this.retryMs = Number(value);
    }
  }

  private dispatchPendingEvent(): void {
    const name = this.eventName === "" ? "message" : this.eventName;
    const data = this.dataLines.join("\n");
    const hasData = this.dataLines.length > 0;
    this.eventName = "";
    this.dataLines = [];
    if (!hasData) {
      return;
    }
    if (this.options.terminalEvents?.includes(name) === true) {
      this.hasEndedForGood = true;
    }
    this.dispatch(name, data);
  }
}

/** Opens an authenticated Server-Sent Events stream; see {@link FetchEventSourceOptions}. */
export function createFetchEventSource(
  url: string,
  options: FetchEventSourceOptions,
): EventSourceLike {
  return new FetchEventSource(url, options);
}
