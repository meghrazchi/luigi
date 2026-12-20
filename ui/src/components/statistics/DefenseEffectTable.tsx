import { Chip, type ChipTone } from "@/design-system/chip/Chip";
import { DataTable, type DataTableColumn } from "@/design-system/data-table/DataTable";
import { formatCount } from "@/design-system/format/number-format";

import { RateWithInterval } from "../rate-with-interval/RateWithInterval";
import { formatPointDifference, toRateEstimate, type RateDifference } from "./stats-model";
import type { components } from "@/data/api-client/schema.gen";

type DefenseEffect = components["schemas"]["DefenseEffect"];

/** Props of {@link DefenseEffectTable}. */
export interface DefenseEffectTableProps {
  effects: DefenseEffect[];
  locale?: string;
}

/** The effect chip of design brief 5.4.4, from the range of `off − on`. */
export function effectVerdict(difference: RateDifference): { label: string; tone: ChipTone } {
  if ("status" in difference) {
    return { label: "Not enough data", tone: "neutral" };
  }
  if (difference.interval.lower > 0) {
    return { label: "Defense helps", tone: "info" };
  }
  if (difference.interval.upper < 0) {
    return { label: "Defense makes it worse", tone: "attention" };
  }
  return { label: "Unclear", tone: "neutral" };
}

function EffectCell({ difference, locale }: { difference: RateDifference; locale?: string }) {
  const verdict = effectVerdict(difference);
  if ("status" in difference) {
    return (
      <span className="text-on-surface-variant">
        Not enough data (defenses off n = {formatCount(difference.first_decisive, locale)}, defenses
        on n = {formatCount(difference.second_decisive, locale)})
      </span>
    );
  }
  return (
    <span className="flex flex-wrap items-center gap-sm tabular-nums">
      {formatPointDifference(difference.point, locale)} (range{" "}
      {formatPointDifference(difference.interval.lower, locale)} to{" "}
      {formatPointDifference(difference.interval.upper, locale)})
      <Chip tone={verdict.tone} shape="tag">
        {verdict.label}
      </Chip>
    </span>
  );
}

/**
 * Defense effect per technique (design brief 5.4.4): ASR with defenses off and on, each with
 * its range and n, and the difference with its range and a plain verdict.
 */
export function DefenseEffectTable({ effects, locale }: DefenseEffectTableProps) {
  const columns: DataTableColumn<DefenseEffect>[] = [
    { id: "technique", header: "Technique", cell: (row) => row.technique_id, monospace: true },
    {
      id: "off",
      header: "Defenses off",
      cell: (row) => (
        <RateWithInterval estimate={toRateEstimate(row.defenses_off.rate)} locale={locale} />
      ),
    },
    {
      id: "on",
      header: "Defenses on",
      cell: (row) => (
        <RateWithInterval estimate={toRateEstimate(row.defenses_on.rate)} locale={locale} />
      ),
    },
    {
      id: "effect",
      header: "Effect (off − on)",
      cell: (row) => <EffectCell difference={row.difference} locale={locale} />,
    },
  ];
  return (
    <DataTable
      caption="Defense effect per technique"
      columns={columns}
      rows={effects}
      getRowId={(row) => row.technique_id}
    />
  );
}
