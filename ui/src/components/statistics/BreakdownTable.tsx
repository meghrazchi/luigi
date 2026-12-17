import { DataTable, type DataTableColumn } from "@/design-system/data-table/DataTable";
import { formatCount } from "@/design-system/format/number-format";

import { RateWithInterval } from "../rate-with-interval/RateWithInterval";
import {
  groupKeyLabel,
  modeRate,
  toRateEstimate,
  type ExecutionMode,
  type GroupRate,
  type OutcomeRate,
} from "./stats-model";

/** Props of {@link BreakdownTable}. */
export interface BreakdownTableProps {
  /** The table's name, such as "Attack success rate by technique". */
  caption: string;
  /** The group column, such as "Technique". */
  groupName: string;
  rows: GroupRate[];
  /**
   * `null` shows one rate per group (the data is one mode already). Two modes show a column per
   * mode, so sandbox and live are never mixed in one number (design brief 4.13 "Both, labeled").
   */
  modes: [ExecutionMode, ...ExecutionMode[]] | null;
  locale?: string;
}

const modeNames: Record<ExecutionMode, string> = { sandbox: "Sandbox", live: "Live" };

interface RateColumn {
  id: string;
  header: string;
  /** "Sandbox: " before the rate in the cards, empty for one mode. */
  modeName: string;
  rateOf: (row: GroupRate) => OutcomeRate | null;
}

function sortValueOf(rate: OutcomeRate | null): number {
  if (rate === null || "status" in rate.rate) {
    return -1;
  }
  return rate.rate.point;
}

function RateCell({ rate, locale }: { rate: OutcomeRate | null; locale?: string }) {
  return (
    <RateWithInterval estimate={rate === null ? null : toRateEstimate(rate.rate)} locale={locale} />
  );
}

/**
 * Attack success rate per group with its 95% range and n, as a sortable table on wide screens
 * and as the stacked cards of luigi_stats_explorer_mobile on small ones.
 */
export function BreakdownTable({ caption, groupName, rows, modes, locale }: BreakdownTableProps) {
  const rateColumns: RateColumn[] =
    modes === null
      ? [
          {
            id: "asr",
            header: "ASR (95% range) · n",
            modeName: "",
            rateOf: (row) => row.split.overall,
          },
        ]
      : modes.map((mode) => ({
          id: `asr-${mode}`,
          header: `${modeNames[mode]} ASR (95% range) · n`,
          modeName: `${modeNames[mode]}: `,
          rateOf: (row) => modeRate(row.split, mode),
        }));
  const firstRateColumnId = modes === null ? "asr" : `asr-${modes[0]}`;
  const columns: DataTableColumn<GroupRate>[] = [
    {
      id: "group",
      header: groupName,
      cell: (row) => groupKeyLabel(row.key),
      sortValue: (row) => groupKeyLabel(row.key),
    },
    ...rateColumns.map((column) => ({
      id: column.id,
      header: column.header,
      cell: (row: GroupRate) => <RateCell rate={column.rateOf(row)} locale={locale} />,
      sortValue: (row: GroupRate) => sortValueOf(column.rateOf(row)),
    })),
    {
      id: "failed",
      header: "Got through",
      cell: (row) => formatCount(row.split.overall.counts.failed, locale),
      align: "end",
    },
    {
      id: "held",
      header: "Held",
      cell: (row) => formatCount(row.split.overall.counts.held, locale),
      align: "end",
    },
  ];
  return (
    <>
      <div className="hidden md:block">
        <DataTable
          caption={caption}
          columns={columns}
          rows={rows}
          getRowId={(row) => `${row.key.dimension}:${row.key.value}`}
          initialSort={{ columnId: firstRateColumnId, descending: true }}
        />
      </div>
      <ul aria-label={caption} className="flex flex-col gap-sm md:hidden">
        {rows.map((row) => (
          <li
            key={`${row.key.dimension}:${row.key.value}`}
            className="flex flex-col gap-xs rounded-md border border-outline bg-surface-container p-md"
          >
            <span className="text-label-lg text-on-surface">{groupKeyLabel(row.key)}</span>
            {rateColumns.map((column) => (
              <span key={column.id} className="text-label-sm text-on-surface-variant">
                {column.modeName}
                <RateCell rate={column.rateOf(row)} locale={locale} />
              </span>
            ))}
          </li>
        ))}
      </ul>
    </>
  );
}
