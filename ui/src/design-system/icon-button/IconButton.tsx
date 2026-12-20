"use client";

import type { ButtonHTMLAttributes } from "react";

import { joinClassNames } from "../class-names/class-names";
import { Icon } from "../icon/Icon";
import { Tooltip } from "../tooltip/Tooltip";

/** Props of {@link IconButton}. */
export interface IconButtonProps extends Omit<
  ButtonHTMLAttributes<HTMLButtonElement>,
  "type" | "aria-label" | "children"
> {
  /** Material Symbols icon name. */
  icon: string;
  /** Accessible name, also shown as the tooltip (design brief 6.1). */
  label: string;
  /** `round` is the top bar style; `square` the drawer close button. */
  shape?: "round" | "square";
}

/** An icon-only button with an accessible name and a visible tooltip, 36 px square. */
export function IconButton({
  icon,
  label,
  shape = "round",
  className,
  ...buttonProps
}: IconButtonProps) {
  return (
    <Tooltip content={label}>
      <button
        type="button"
        aria-label={label}
        className={joinClassNames(
          "inline-flex h-9 w-9 items-center justify-center border border-outline bg-surface-container text-on-surface-variant transition-colors duration-state-change hover:text-on-surface",
          shape === "round" ? "rounded-full" : "rounded",
          className,
        )}
        {...buttonProps}
      >
        <Icon name={icon} className="text-title-md" />
      </button>
    </Tooltip>
  );
}
