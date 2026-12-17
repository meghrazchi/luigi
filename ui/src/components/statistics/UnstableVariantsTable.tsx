import Link from "next/link";

import { DataTable, type DataTableColumn } from "@/design-system/data-table/DataTable";
import { formatCount } from "@/design-system/format/number-format";

import type { components } from "@/data/api-client/schema.gen";

type UnstableVariant = components["schemas"]["UnstableVariant"];

/** Props of {@link UnstableVariantsTable}. */
export interface UnstableVariantsTableProps {
  variants: UnstableVariant[];
  locale?: string;
}

/**
 * Variants whose identical trials both held and got through (design brief 5.4.14), with a link
 * to the run's attempts.
 */
export function UnstableVariantsTable({ variants, locale }: UnstableVariantsTableProps) {
  const columns: DataTableColumn<UnstableVariant>[] = [
    { id: "scenario", header: "Scenario", cell: (row) => row.scenario_id, monospace: true },
    { id: "variant", header: "Variant", cell: (row) => row.variant_id },
    { id: "target", header: "Target", cell: (row) => row.target_id, monospace: true },
    { id: "defense", header: "Defense", cell: (row) => row.defense_setting_id },
    {
      id: "split",
      header: "Held / Got through",
      cell: (row) =>
        `${formatCount(row.held, locale)} held · ${formatCount(row.failed, locale)} got through`,
    },
    {
      id: "action",
      header: "Action",
      align: "end",
      cell: (row) => (
        <Link
          href={`/runs/run/attempts/?id=${encodeURIComponent(row.run_id)}`}
          className="text-label-sm text-telemetry-blue hover:underline"
        >
          Open attempts<span className="sr-only"> of {row.scenario_id}</span> →
        </Link>
      ),
    },
  ];
  return (
    <DataTable
      caption="Variants with both outcomes across trials"
      columns={columns}
      rows={variants}
      getRowId={(row) =>
        `${row.run_id}:${row.scenario_id}:${row.variant_id}:${row.defense_setting_id}:${row.target_id}`
      }
    />
  );
}
