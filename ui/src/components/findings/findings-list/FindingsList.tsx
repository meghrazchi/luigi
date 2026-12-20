import Link from "next/link";

import { RateWithInterval } from "@/components/rate-with-interval/RateWithInterval";
import { Chip } from "@/design-system/chip/Chip";
import { formatCount } from "@/design-system/format/number-format";

import {
  findingHref,
  findingTitle,
  rateDisplayProps,
  type ExecutionMode,
  type FindingRow,
} from "../finding-model";
import { SeverityChip } from "../severity-chip/SeverityChip";
import { SeenAgainBadge, TriageChip } from "../triage-chip/TriageChip";

/** Props of {@link FindingsList}. */
export interface FindingsListProps {
  /** The rows to show, already filtered and sorted. */
  rows: FindingRow[];
  /** The mode and run the list was read for; links keep them. */
  mode: ExecutionMode;
  run?: string | null;
  locale?: string;
}

function TriageCell({ row }: { row: FindingRow }) {
  return (
    <span className="flex flex-wrap items-center gap-xs">
      <TriageChip state={row.triageState} />
      {row.seenAgain !== null && <SeenAgainBadge seenAgain={row.seenAgain} />}
    </span>
  );
}

function ModeChips({ modes }: { modes: ExecutionMode[] }) {
  return (
    <span className="flex flex-wrap gap-xs">
      {modes.map((mode) =>
        mode === "live" ? (
          <Chip key={mode} tone="danger" icon="sensors">
            LIVE
          </Chip>
        ) : (
          <Chip key={mode}>Sandbox</Chip>
        ),
      )}
    </span>
  );
}

/**
 * The findings, ordered by what to fix first: a table on wide screens (design `findings_list`)
 * and cards on phones (design `findings_mobile`), each with its triage state and a "Seen again"
 * badge when an attack got through after a fixed or accepted-risk mark. Every rate shows its
 * 95% range and n.
 */
export function FindingsList({ rows, mode, run = null, locale }: FindingsListProps) {
  return (
    <>
      <div className="hidden overflow-x-auto rounded border border-outline md:block">
        <table className="w-full border-collapse text-left">
          <caption className="sr-only">Findings, most urgent first</caption>
          <thead className="border-b border-outline bg-surface-container-high">
            <tr>
              {["Severity", "Finding", "State", "Mode", "Got through", "ASR (95% range)"].map(
                (header) => (
                  <th
                    key={header}
                    scope="col"
                    className="px-md py-sm text-label-sm text-on-surface-variant"
                  >
                    {header}
                  </th>
                ),
              )}
              <th
                scope="col"
                className="px-md py-sm text-right text-label-sm text-on-surface-variant"
              >
                Action
              </th>
            </tr>
          </thead>
          <tbody className="divide-y divide-outline text-body-md tabular-nums">
            {rows.map((row) => (
              <tr key={row.key} className="hover:bg-surface-container-high">
                <td className="px-md py-sm">
                  <SeverityChip severity={row.severity} />
                </td>
                <td className="px-md py-sm">
                  <div>{findingTitle(row)}</div>
                  <div className="font-mono text-mono-sm text-on-surface-variant">{row.planId}</div>
                </td>
                <td className="px-md py-sm">
                  <TriageCell row={row} />
                </td>
                <td className="px-md py-sm">
                  <ModeChips modes={row.modes} />
                </td>
                <td className="px-md py-sm">{formatCount(row.gotThrough, locale)}</td>
                <td className="px-md py-sm">
                  <RateWithInterval {...rateDisplayProps(row.rate)} locale={locale} />
                </td>
                <td className="px-md py-sm text-right">
                  <Link
                    href={findingHref("detail", row.key, { mode, run })}
                    className="text-label-sm text-telemetry-blue hover:underline"
                  >
                    Inspect<span className="sr-only"> {findingTitle(row)}</span> →
                  </Link>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <ul aria-label="Findings, most urgent first" className="flex flex-col gap-sm md:hidden">
        {rows.map((row) => (
          <li
            key={row.key}
            className="flex flex-col gap-sm rounded-md border border-outline bg-surface-container p-md"
          >
            <div className="flex items-center justify-between gap-sm">
              <span className="break-all font-mono text-mono-sm text-on-surface-variant">
                {row.planId}
              </span>
              <SeverityChip severity={row.severity} />
            </div>
            <h2 className="text-label-lg font-medium text-on-surface">{findingTitle(row)}</h2>
            <TriageCell row={row} />
            <div className="text-label-sm">
              <RateWithInterval {...rateDisplayProps(row.rate)} locale={locale} />
            </div>
            <div className="flex items-center justify-between gap-sm text-label-sm text-on-surface-variant">
              <span>{formatCount(row.gotThrough, locale)} got through</span>
              <Link
                href={findingHref("detail", row.key, { mode, run })}
                className="font-medium text-telemetry-blue"
              >
                Inspect<span className="sr-only"> {findingTitle(row)}</span> →
              </Link>
            </div>
          </li>
        ))}
      </ul>
    </>
  );
}
