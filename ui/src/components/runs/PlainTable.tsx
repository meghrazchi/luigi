import type { ReactNode } from "react";

import { joinClassNames } from "@/design-system/class-names/class-names";

/** One column of a {@link PlainTable}. */
export interface PlainColumn<Row> {
  id: string;
  header: string;
  cell: (row: Row) => ReactNode;
  align?: "start" | "end";
  monospace?: boolean;
}

/** Props of {@link PlainTable}. */
export interface PlainTableProps<Row> {
  /** Names the table for screen readers. */
  caption: string;
  columns: PlainColumn<Row>[];
  rows: Row[];
  getRowId: (row: Row) => string;
  /** Shown instead of the table when there are no rows. */
  emptyState?: ReactNode;
}

/**
 * The table of the designs without sorting or virtualization, for pages that show one page of
 * rows the API already sorted and paged. It keeps the page's first load small (ADR-0014 budget);
 * use the design system's `DataTable` where sorting or very long lists are needed.
 */
export function PlainTable<Row>({
  caption,
  columns,
  rows,
  getRowId,
  emptyState,
}: PlainTableProps<Row>) {
  if (rows.length === 0 && emptyState !== undefined) {
    return <>{emptyState}</>;
  }
  return (
    <div
      // Focusable so keyboard users can scroll it sideways (axe scrollable-region-focusable).
      tabIndex={0}
      role="region"
      aria-label={caption}
      className="w-full overflow-x-auto rounded border border-outline"
    >
      <table className="w-full border-collapse text-left">
        <caption className="sr-only">{caption}</caption>
        <thead className="border-b border-outline bg-surface-container-high">
          <tr>
            {columns.map((column) => (
              <th
                key={column.id}
                scope="col"
                className={joinClassNames(
                  "whitespace-nowrap px-md py-sm text-label-sm text-on-surface-variant",
                  column.align === "end" && "text-right",
                )}
              >
                {column.header}
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="divide-y divide-outline text-body-md tabular-nums">
          {rows.map((row) => (
            <tr key={getRowId(row)} className="hover:bg-surface-container-high">
              {columns.map((column) => (
                <td
                  key={column.id}
                  className={joinClassNames(
                    "px-md py-sm",
                    column.align === "end" && "text-right",
                    column.monospace === true && "font-mono text-mono-sm",
                  )}
                >
                  {column.cell(row)}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
