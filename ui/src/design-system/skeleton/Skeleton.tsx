"use client";

import { joinClassNames } from "../class-names/class-names";
import { useDelayedVisibility } from "../motion/use-delayed-visibility";

/** Props of {@link Skeleton}. */
export interface SkeletonProps {
  /** What is loading, for screen readers, such as "Loading runs". */
  label: string;
  /** Size and shape classes of the final content, such as `h-24 w-full`. */
  className?: string;
  /** Nothing is shown before this delay (design brief 2.8: 300 ms). */
  delayMs?: number;
}

/**
 * A loading placeholder in the shape of the final layout. Shows nothing for the first 300 ms,
 * then a calm block (pulsing only when motion is allowed).
 */
export function Skeleton({ label, className, delayMs = 300 }: SkeletonProps) {
  const visible = useDelayedVisibility(delayMs);
  return (
    <div role="status" aria-live="polite" aria-busy="true" className={className}>
      <span className="sr-only">{label}</span>
      {visible && (
        <div
          aria-hidden="true"
          data-testid="skeleton-block"
          className={joinClassNames(
            "h-full min-h-sm w-full rounded bg-surface-container-high motion-safe:animate-pulse",
          )}
        />
      )}
    </div>
  );
}
