import { useId, type ButtonHTMLAttributes, type ReactNode } from "react";

import { joinClassNames } from "../class-names/class-names";
import { Icon } from "../icon/Icon";

/** The visual weight of a {@link Button}. Use one `primary` per screen (ADR-0015). */
export type ButtonVariant = "primary" | "accent" | "secondary" | "ghost" | "danger";

/** The height of a {@link Button}: `md` is 36 px, `lg` 40 px. */
export type ButtonSize = "md" | "lg";

/** Props of {@link Button}. */
export interface ButtonProps extends Omit<ButtonHTMLAttributes<HTMLButtonElement>, "type"> {
  variant?: ButtonVariant;
  size?: ButtonSize;
  /** Material Symbols icon shown before the label. */
  icon?: string;
  /** Shows a spinner, sets `aria-busy` and blocks clicks while an action runs. */
  loading?: boolean;
  /** Why the button is disabled; read by screen readers and shown under the button. */
  disabledReason?: string;
  type?: "button" | "submit" | "reset";
  children: ReactNode;
}

const variantClassNames: Record<ButtonVariant, string> = {
  primary: "bg-crisp-off-white text-deep-slate font-medium hover:bg-crisp-off-white/90",
  accent: "bg-primary text-on-primary font-medium hover:bg-primary/90",
  secondary:
    "bg-surface-container border border-outline text-on-surface hover:bg-surface-container-high",
  ghost: "text-telemetry-blue hover:underline",
  danger:
    "bg-crimson-alert/25 border border-crimson-alert/60 text-crisp-off-white hover:bg-crimson-alert/40",
};

const sizeClassNames: Record<ButtonSize, string> = {
  md: "h-9 px-lg text-label-lg",
  lg: "h-10 px-xl text-label-lg",
};

/**
 * The button of the designs: a pill with a primary (off-white), accent (emerald), secondary,
 * ghost (text link style) or danger look (design brief 6.1).
 */
export function Button({
  variant = "secondary",
  size = "md",
  icon,
  loading = false,
  disabled = false,
  disabledReason,
  type = "button",
  className,
  children,
  ...buttonProps
}: ButtonProps) {
  const reasonId = useId();
  const isDisabled = disabled || loading;
  const showReason = disabled && disabledReason !== undefined;
  return (
    <span className="inline-flex flex-col gap-xs">
      <button
        type={type}
        disabled={isDisabled}
        aria-busy={loading || undefined}
        aria-describedby={showReason ? reasonId : undefined}
        className={joinClassNames(
          "inline-flex items-center justify-center gap-sm rounded-full transition-colors duration-state-change ease-state-change disabled:cursor-not-allowed disabled:opacity-50",
          variantClassNames[variant],
          sizeClassNames[size],
          className,
        )}
        {...buttonProps}
      >
        {loading ? (
          <Icon name="progress_activity" className="text-title-md motion-safe:animate-spin" />
        ) : (
          icon !== undefined && <Icon name={icon} className="text-title-md" />
        )}
        {children}
      </button>
      {showReason && (
        <span id={reasonId} className="text-label-sm text-on-surface-variant">
          {disabledReason}
        </span>
      )}
    </span>
  );
}
