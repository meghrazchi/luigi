/** The timing functions the batcher needs; tests pass a manual scheduler. */
export interface FrameScheduler {
  requestFrame: (callback: () => void) => number;
  cancelFrame: (handle: number) => void;
  now: () => number;
}

/** The browser's animation frames and clock. */
export const browserFrameScheduler: FrameScheduler = {
  requestFrame: (callback) => window.requestAnimationFrame(callback),
  cancelFrame: (handle) => {
    window.cancelAnimationFrame(handle);
  },
  now: () => performance.now(),
};

/** Collects events and applies them in batches. */
export interface FrameBatcher<TEvent> {
  push: (event: TEvent) => void;
  dispose: () => void;
}

/** Options of {@link createFrameBatcher}. */
export interface FrameBatcherOptions {
  /** Minimum time between two batches; 250 ms gives charts at most 4 updates a second. */
  minIntervalMs?: number;
  scheduler?: FrameScheduler;
}

/**
 * Batches events so they are applied at most once per animation frame, and no more often than
 * `minIntervalMs` (ADR-0014): a run with thousands of events a second re-renders a few times only.
 * Events keep their order; none is dropped until `dispose`.
 */
export function createFrameBatcher<TEvent>(
  apply: (events: TEvent[]) => void,
  options: FrameBatcherOptions = {},
): FrameBatcher<TEvent> {
  const minIntervalMs = options.minIntervalMs ?? 0;
  const scheduler = options.scheduler ?? browserFrameScheduler;
  let queue: TEvent[] = [];
  let frameHandle: number | undefined;
  let lastAppliedAt = Number.NEGATIVE_INFINITY;

  const onFrame = () => {
    frameHandle = undefined;
    if (scheduler.now() - lastAppliedAt < minIntervalMs) {
      frameHandle = scheduler.requestFrame(onFrame);
      return;
    }
    const batch = queue;
    queue = [];
    lastAppliedAt = scheduler.now();
    apply(batch);
  };

  return {
    push(event) {
      queue.push(event);
      frameHandle ??= scheduler.requestFrame(onFrame);
    },
    dispose() {
      if (frameHandle !== undefined) {
        scheduler.cancelFrame(frameHandle);
        frameHandle = undefined;
      }
      queue = [];
    },
  };
}
