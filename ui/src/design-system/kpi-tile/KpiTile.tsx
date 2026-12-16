import type { ReactNode } from "react";

import { joinClassNames } from "../class-names/class-names";

/** Props of {@link KpiTile}. */
export interface KpiTileProps {
  /** What the number is, such as "Attack success rate". */
  label: ReactNode;
  /** The headline value. */
  value: ReactNode;
  /** The line under the value: range, n and counts. */
  detail?: ReactNode;
  /** `display` (32 px) for numbers, `headline` (24 px) for words such as "All clean". */
  valueSize?: "display" | "headline";
  /** Colour class for the value, such as `text-telemetry-blue`; the text must carry the meaning. */
  valueClassName?: string;
  /** `dashed` border for placeholders such as "Not enough data". */
  border?: "solid" | "dashed";
  /** Extra content under the detail, such as a change chip. */
  footer?: ReactNode;
}

/** A KPI tile of the designs: label, big tabular value and a detail line (design brief 5.4.1). */
export function KpiTile({
  label,
  value,
  detail,
  valueSize = "display",
  valueClassName = "text-on-surface",
  border = "solid",
  footer,
}: KpiTileProps) {
  return (
    <article
      className={joinClassNames(
        "flex flex-col gap-xs rounded-lg border border-outline bg-surface-container p-lg",
        border === "dashed" && "border-dashed",
      )}
    >
      <span className="text-label-sm text-on-surface-variant">{label}</span>
      <span
        className={joinClassNames(
          "font-headline tabular-nums",
          valueSize === "display" ? "text-display-lg" : "text-headline-lg",
          valueClassName,
        )}
      >
        {value}
      </span>
      {detail !== undefined && (
        <span className="text-label-sm tabular-nums text-on-surface-variant">{detail}</span>
      )}
      {footer}
    </article>
  );
}
