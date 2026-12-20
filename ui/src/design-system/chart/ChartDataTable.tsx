/** The numbers behind a chart: column headers and one row per data point. */
export interface ChartTableData {
  columns: string[];
  rows: (string | number)[][];
}

/** Props of {@link ChartDataTable}. */
export interface ChartDataTableProps {
  caption: string;
  table: ChartTableData;
}

/** The "Show as table" view of a chart: the same numbers as a plain table (design brief 2.1). */
export function ChartDataTable({ caption, table }: ChartDataTableProps) {
  return (
    <div className="w-full overflow-x-auto rounded border border-outline">
      <table className="w-full border-collapse text-left">
        <caption className="sr-only">{caption}</caption>
        <thead className="border-b border-outline bg-surface-container-high">
          <tr>
            {table.columns.map((columnName) => (
              <th
                key={columnName}
                scope="col"
                className="px-md py-sm text-label-sm text-on-surface-variant"
              >
                {columnName}
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="divide-y divide-outline text-body-md tabular-nums text-on-surface">
          {table.rows.map((row, rowIndex) => (
            <tr key={rowIndex}>
              {row.map((cellValue, cellIndex) => (
                <td key={`${String(rowIndex)}-${String(cellIndex)}`} className="px-md py-sm">
                  {cellValue}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
