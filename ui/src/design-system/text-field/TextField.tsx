import { useId, type InputHTMLAttributes } from "react";

import { joinClassNames } from "../class-names/class-names";

/** Props of {@link TextField}. */
export interface TextFieldProps extends Omit<InputHTMLAttributes<HTMLInputElement>, "id"> {
  label: string;
  /** Help under the field, such as an example value. */
  hint?: string;
  /** What is wrong and how to fix it (design brief 6.7); marks the field invalid. */
  error?: string;
  /** Monospace text for IDs, hashes and JSONPath. */
  monospace?: boolean;
}

/** A labelled text input with hint and error text wired for screen readers (design brief 6.1). */
export function TextField({
  label,
  hint,
  error,
  monospace = false,
  className,
  ...inputProps
}: TextFieldProps) {
  const inputId = useId();
  const hintId = `${inputId}-hint`;
  const errorId = `${inputId}-error`;
  const describedBy = [
    hint === undefined ? undefined : hintId,
    error === undefined ? undefined : errorId,
  ]
    .filter((partId) => partId !== undefined)
    .join(" ");
  return (
    <div className="flex flex-col gap-xs">
      <label htmlFor={inputId} className="text-label-lg text-on-surface">
        {label}
      </label>
      <input
        id={inputId}
        aria-invalid={error === undefined ? undefined : true}
        aria-describedby={describedBy === "" ? undefined : describedBy}
        className={joinClassNames(
          "h-9 rounded border bg-surface px-md text-on-surface placeholder:text-on-surface-variant disabled:opacity-50 read-only:bg-surface-container",
          monospace ? "font-mono text-mono-md" : "text-body-md",
          error === undefined ? "border-outline" : "border-crimson-alert",
          className,
        )}
        {...inputProps}
      />
      {hint !== undefined && (
        <span id={hintId} className="text-label-sm text-on-surface-variant">
          {hint}
        </span>
      )}
      {error !== undefined && (
        <span id={errorId} className="text-label-sm text-crimson-alert">
          {error}
        </span>
      )}
    </div>
  );
}
