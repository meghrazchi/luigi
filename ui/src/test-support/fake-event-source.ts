import type { EventSourceLike } from "@/data/event-stream/use-event-stream";

/** A fake `EventSource` that tests drive by hand. */
export class FakeEventSource implements EventSourceLike {
  readyState = 0;
  closed = false;
  readonly url: string;
  private readonly listeners = new Map<string, Set<(event: MessageEvent<string>) => void>>();

  constructor(url: string) {
    this.url = url;
  }

  addEventListener(type: string, listener: (event: MessageEvent<string>) => void): void {
    const forType = this.listeners.get(type) ?? new Set();
    forType.add(listener);
    this.listeners.set(type, forType);
  }

  removeEventListener(type: string, listener: (event: MessageEvent<string>) => void): void {
    this.listeners.get(type)?.delete(listener);
  }

  close(): void {
    this.closed = true;
    this.readyState = 2;
  }

  listenerCount(type: string): number {
    return this.listeners.get(type)?.size ?? 0;
  }

  emit(type: string, data = ""): void {
    if (type === "open") {
      this.readyState = 1;
    }
    const event = new MessageEvent<string>(type, { data });
    this.listeners.get(type)?.forEach((listener) => {
      listener(event);
    });
  }
}

/** A scheduler whose frames run only when the test calls `runFrame`. */
export class ManualFrameScheduler {
  currentTime = 0;
  private nextHandle = 1;
  private readonly pending = new Map<number, () => void>();

  requestFrame = (callback: () => void): number => {
    const handle = this.nextHandle;
    this.nextHandle += 1;
    this.pending.set(handle, callback);
    return handle;
  };

  cancelFrame = (handle: number): void => {
    this.pending.delete(handle);
  };

  now = (): number => this.currentTime;

  get pendingFrames(): number {
    return this.pending.size;
  }

  /** Advances the clock by one frame (16 ms by default) and runs the callbacks queued before it. */
  runFrame(elapsedMs = 16): void {
    this.currentTime += elapsedMs;
    const callbacks = [...this.pending.values()];
    this.pending.clear();
    callbacks.forEach((callback) => {
      callback();
    });
  }
}
