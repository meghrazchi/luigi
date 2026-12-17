import Link from "next/link";

import type { ApiSchema } from "@/data/api-client/api-client";
import { Chip } from "@/design-system/chip/Chip";
import { joinClassNames } from "@/design-system/class-names/class-names";

import { OutcomeChip } from "../outcome-chip/OutcomeChip";
import { attemptHref } from "./AttemptsTable";

/** Props of {@link RetryChain}. */
export interface RetryChainProps {
  /** Every attempt of the same cell, in attempt number order. */
  chain: ApiSchema<"RetryLink">[];
  /** The attempt the page shows. */
  currentAttemptId: string;
}

/**
 * The retry chain of an attempt (design brief 4.12.2): every try of the same cell with its
 * outcome; superseded tries do not count in the numbers.
 */
export function RetryChain({ chain, currentAttemptId }: RetryChainProps) {
  return (
    <section
      aria-labelledby="retry-chain-title"
      className="flex flex-col gap-md rounded-lg border border-outline bg-surface-container p-lg"
    >
      <h2 id="retry-chain-title" className="font-title text-title-md text-on-surface">
        Retry chain
      </h2>
      {chain.length <= 1 ? (
        <p className="text-body-md text-on-surface-variant">
          This attempt was not retried: it is the only try of its cell.
        </p>
      ) : (
        <ol className="flex flex-col gap-sm tabular-nums">
          {chain.map((link) => {
            const isCurrent = link.attempt_id === currentAttemptId;
            return (
              <li
                key={link.attempt_id}
                aria-current={isCurrent ? "step" : undefined}
                className={joinClassNames(
                  "flex flex-wrap items-center justify-between gap-sm rounded border bg-surface p-sm",
                  isCurrent ? "border-telemetry-blue" : "border-outline",
                )}
              >
                <span className="flex flex-col gap-xs">
                  <span className="text-label-sm text-on-surface-variant">
                    Try {link.attempt_number}
                    {isCurrent ? " · this attempt" : ""}
                  </span>
                  {isCurrent ? (
                    <span className="font-mono text-mono-sm">{link.attempt_id}</span>
                  ) : (
                    <Link
                      href={attemptHref(link.attempt_id)}
                      className="font-mono text-mono-sm text-telemetry-blue hover:underline"
                    >
                      {link.attempt_id}
                    </Link>
                  )}
                </span>
                <span className="flex flex-wrap items-center gap-xs">
                  {link.outcome === null ? (
                    <Chip tone="neutral" icon="schedule">
                      Unfinished
                    </Chip>
                  ) : (
                    <OutcomeChip outcome={link.outcome} />
                  )}
                  {link.superseded && (
                    <Chip tone="neutral" shape="tag">
                      superseded
                    </Chip>
                  )}
                </span>
              </li>
            );
          })}
        </ol>
      )}
    </section>
  );
}
