import { useId, type ReactNode } from "react";

import { joinClassNames } from "../class-names/class-names";

/** Props of {@link Panel}. */
export interface PanelProps {
  /** Section title (an `h2`); also names the region for screen readers. */
  title?: string;
  /** One line saying what the panel shows or how to read it. */
  description?: ReactNode;
  /** Secondary actions on the right of the title, such as "Show as table". */
  actions?: ReactNode;
  /** `dashed` marks placeholders such as "Not enough data". */
  border?: "solid" | "dashed";
  className?: string;
  children?: ReactNode;
}

/** The card surface of the designs: `surface-container`, 1 px outline, 16 px radius. */
export function Panel({
  title,
  description,
  actions,
  border = "solid",
  className,
  children,
}: PanelProps) {
  const titleId = useId();
  const hasHeader = title !== undefined || description !== undefined || actions !== undefined;
  return (
    <section
      aria-labelledby={title === undefined ? undefined : titleId}
      className={joinClassNames(
        "flex flex-col gap-md rounded-lg border border-outline bg-surface-container p-xl",
        border === "dashed" && "border-dashed",
        className,
      )}
    >
      {hasHeader && (
        <div className="flex flex-wrap items-start justify-between gap-sm">
          <div>
            {title !== undefined && (
              <h2 id={titleId} className="font-title text-title-md text-on-surface">
                {title}
              </h2>
            )}
            {description !== undefined && (
              <p className="text-label-sm text-on-surface-variant">{description}</p>
            )}
          </div>
          {actions !== undefined && <div className="flex items-center gap-sm">{actions}</div>}
        </div>
      )}
      {children}
    </section>
  );
}
