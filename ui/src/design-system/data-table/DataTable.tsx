"use client";

import {
  flexRender,
  getCoreRowModel,
  getSortedRowModel,
  useReactTable,
  type ColumnDef,
  type SortingState,
} from "@tanstack/react-table";
import { useVirtualizer } from "@tanstack/react-virtual";
import { useMemo, useRef, useState, type ReactNode } from "react";

import { joinClassNames } from "../class-names/class-names";
import { Icon } from "../icon/Icon";

/** One column of a {@link DataTable}. */
export interface DataTableColumn<Row> {
  id: string;
  header: string;
  /** Renders the cell. Return text or components, never HTML strings. */
  cell: (row: Row) => ReactNode;
  /** When set, the column can be sorted by this value. */
  sortValue?: (row: Row) => string | number;
  align?: "start" | "end";
  /** Monospace and small, for IDs and hashes. */
  monospace?: boolean;
}

/** Props of {@link DataTable}. */
export interface DataTableProps<Row> {
  /** Accessible name of the table, such as "Runs". */
  caption: string;
  columns: DataTableColumn<Row>[];
  rows: Row[];
  getRowId: (row: Row) => string;
  /** Shown instead of the table body when there are no rows. */
  emptyState?: ReactNode;
  /** Tables with more rows than this are virtualized (ADR-0014: over 100 rows). */
  virtualizeOver?: number;
  initialSort?: { columnId: string; descending: boolean };
}

/** The fixed row height that keeps virtualized scrolling smooth (design brief 2.10). */
export const dataTableRowHeightPx = 41;

function toColumnDefinitions<Row>(columns: DataTableColumn<Row>[]): ColumnDef<Row>[] {
  return columns.map((column) => ({
    id: column.id,
    header: column.header,
    ...(column.sortValue === undefined
      ? { enableSorting: false }
      : { accessorFn: column.sortValue }),
    sortDescFirst: false,
    cell: (context) => column.cell(context.row.original),
    meta: column,
  }));
}

const sortIcons = { asc: "arrow_upward", desc: "arrow_downward" } as const;

/**
 * The table of the designs on TanStack Table: sticky header, sortable columns with `aria-sort`,
 * fixed row height and virtualized rows above 100 rows (ADR-0014). Presentational: rows come in
 * through props, already paged by the API.
 */
export function DataTable<Row>({
  caption,
  columns,
  rows,
  getRowId,
  emptyState,
  virtualizeOver = 100,
  initialSort,
}: DataTableProps<Row>) {
  const columnDefinitions = useMemo(() => toColumnDefinitions(columns), [columns]);
  const [sorting, setSorting] = useState<SortingState>(
    initialSort === undefined ? [] : [{ id: initialSort.columnId, desc: initialSort.descending }],
  );
  // TanStack Table returns functions that change identity each render; React Compiler must skip it.
  // eslint-disable-next-line react-hooks/incompatible-library
  const table = useReactTable({
    data: rows,
    columns: columnDefinitions,
    state: { sorting },
    onSortingChange: setSorting,
    getRowId: (row) => getRowId(row),
    getCoreRowModel: getCoreRowModel(),
    getSortedRowModel: getSortedRowModel(),
  });
  const tableRows = table.getRowModel().rows;
  const virtualized = tableRows.length > virtualizeOver;
  const scrollContainer = useRef<HTMLDivElement>(null);
  const virtualizer = useVirtualizer({
    count: virtualized ? tableRows.length : 0,
    getScrollElement: () => scrollContainer.current,
    estimateSize: () => dataTableRowHeightPx,
    overscan: 12,
    initialRect: { width: 1024, height: 640 },
  });

  const virtualItems = virtualizer.getVirtualItems();
  const firstVirtual = virtualItems[0];
  const lastVirtual = virtualItems[virtualItems.length - 1];
  let visibleRows = tableRows.map((row, index) => ({ row, index }));
  let paddingTop = 0;
  let paddingBottom = 0;
  if (virtualized) {
    if (firstVirtual === undefined || lastVirtual === undefined) {
      // Not measured yet: render no rows, keep the scroll height.
      visibleRows = [];
      paddingBottom = virtualizer.getTotalSize();
    } else {
      visibleRows = visibleRows.slice(firstVirtual.index, lastVirtual.index + 1);
      paddingTop = firstVirtual.start;
      paddingBottom = virtualizer.getTotalSize() - lastVirtual.end;
    }
  }

  if (rows.length === 0 && emptyState !== undefined) {
    return <>{emptyState}</>;
  }

  return (
    <div
      ref={scrollContainer}
      // Focusable so keyboard users can scroll it: tables scroll sideways on small screens and
      // virtualized tables scroll down (axe scrollable-region-focusable).
      tabIndex={0}
      role="region"
      aria-label={caption}
      className={joinClassNames(
        "w-full overflow-x-auto rounded border border-outline",
        virtualized && "max-h-[640px] overflow-y-auto",
      )}
    >
      <table className="w-full border-collapse text-left" aria-rowcount={rows.length + 1}>
        <caption className="sr-only">{caption}</caption>
        <thead className="sticky top-0 z-10 border-b border-outline bg-surface-container-high">
          {table.getHeaderGroups().map((headerGroup) => (
            <tr key={headerGroup.id} aria-rowindex={1}>
              {headerGroup.headers.map((header) => {
                const column = header.column.columnDef.meta as DataTableColumn<Row>;
                const sortDirection = header.column.getIsSorted();
                const ariaSort =
                  sortDirection === "asc"
                    ? "ascending"
                    : sortDirection === "desc"
                      ? "descending"
                      : undefined;
                return (
                  <th
                    key={header.id}
                    scope="col"
                    aria-sort={header.column.getCanSort() ? (ariaSort ?? "none") : undefined}
                    className={joinClassNames(
                      "px-md py-sm text-label-sm text-on-surface-variant",
                      column.align === "end" && "text-right",
                    )}
                  >
                    {header.column.getCanSort() ? (
                      <button
                        type="button"
                        onClick={header.column.getToggleSortingHandler()}
                        className="inline-flex items-center gap-xs hover:text-on-surface"
                      >
                        {column.header}
                        {sortDirection !== false && (
                          <Icon name={sortIcons[sortDirection]} className="text-body-md" />
                        )}
                      </button>
                    ) : (
                      flexRender(header.column.columnDef.header, header.getContext())
                    )}
                  </th>
                );
              })}
            </tr>
          ))}
        </thead>
        <tbody className="divide-y divide-outline text-body-md tabular-nums">
          {paddingTop > 0 && (
            <tr aria-hidden="true">
              <td style={{ height: paddingTop }} colSpan={columns.length} />
            </tr>
          )}
          {visibleRows.map(({ row, index }) => (
            <tr
              key={row.id}
              aria-rowindex={index + 2}
              className="hover:bg-surface-container-high"
              style={{ height: dataTableRowHeightPx }}
            >
              {row.getVisibleCells().map((cell) => {
                const column = cell.column.columnDef.meta as DataTableColumn<Row>;
                return (
                  <td
                    key={cell.id}
                    className={joinClassNames(
                      "px-md py-sm text-on-surface",
                      column.align === "end" && "text-right",
                      column.monospace === true && "font-mono text-mono-sm",
                    )}
                  >
                    {flexRender(cell.column.columnDef.cell, cell.getContext())}
                  </td>
                );
              })}
            </tr>
          ))}
          {paddingBottom > 0 && (
            <tr aria-hidden="true">
              <td style={{ height: paddingBottom }} colSpan={columns.length} />
            </tr>
          )}
        </tbody>
      </table>
    </div>
  );
}
