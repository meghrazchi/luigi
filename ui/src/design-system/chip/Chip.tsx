import type { ReactNode } from "react";

import { joinClassNames } from "../class-names/class-names";
import { Icon } from "../icon/Icon";

/** The colour family of a {@link Chip}. Meaning always comes from the text too, never colour alone. */
export type ChipTone = "neutral" | "info" | "success" | "attention" | "warning" | "danger";

/** Props of {@link Chip}. */
export interface ChipProps {
  tone?: ChipTone;
  /** Material Symbols icon shown before the text. */
  icon?: string;
  /** `pill` (fully round) for status, `tag` (4 px radius) for counts and severities. */
  shape?: "pill" | "tag";
  /** Exact technical name, such as `ControlHeld`; read by screen readers and shown as a title. */
  title?: string;
  children: ReactNode;
}

const toneClassNames: Record<ChipTone, string> = {
  neutral: "bg-surface-container border-outline text-on-surface-variant",
  info: "bg-telemetry-blue/15 border-telemetry-blue/40 text-crisp-off-white",
  success: "bg-luigi-emerald/15 border-luigi-emerald/40 text-crisp-off-white",
  attention: "bg-rust-terracotta/20 border-rust-terracotta/50 text-crisp-off-white",
  warning: "bg-amber-caution/20 border-amber-caution/50 text-crisp-off-white",
  danger: "bg-crimson-alert/25 border-crimson-alert text-crisp-off-white",
};

/** A small status or label chip with text and an optional icon (design brief 6.1 "Badge / chip"). */
export function Chip({ tone = "neutral", icon, shape = "pill", title, children }: ChipProps) {
  return (
    <span
      title={title}
      className={joinClassNames(
        "inline-flex items-center gap-xs whitespace-nowrap border px-sm py-0.5 text-label-sm",
        shape === "pill" ? "rounded-full" : "rounded-sm",
        toneClassNames[tone],
      )}
    >
      {icon !== undefined && <Icon name={icon} className="text-body-md" />}
      {children}
    </span>
  );
}
