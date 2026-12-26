import { joinClassNames } from "@/design-system/class-names/class-names";

/** One choice of {@link SegmentedControl}. */
export interface SegmentOption<Value extends string> {
  value: Value;
  label: string;
}

/** Props of {@link SegmentedControl}. */
export interface SegmentedControlProps<Value extends string> {
  /** The group's name for screen readers, such as "Mode". */
  label: string;
  options: SegmentOption<Value>[];
  value: Value;
  onValueChange: (value: Value) => void;
  /** The ID of the help text under the group, read after the group's name. */
  describedBy?: string;
}

/**
 * The pill-shaped toggle group of the designs (`role="group"`, `aria-pressed` buttons), used for
 * the execution mode, the model of New run, the mode filter and the probe kind.
 */
export function SegmentedControl<Value extends string>({
  label,
  options,
  value,
  onValueChange,
  describedBy,
}: SegmentedControlProps<Value>) {
  return (
    <div
      role="group"
      aria-label={label}
      aria-describedby={describedBy}
      className="inline-flex items-center gap-xs self-start rounded-full border border-outline bg-surface-container p-xs"
    >
      {options.map((option) => {
        const pressed = option.value === value;
        return (
          <button
            key={option.value}
            type="button"
            aria-pressed={pressed}
            onClick={() => {
              onValueChange(option.value);
            }}
            className={joinClassNames(
              "rounded-full px-md py-xs text-label-sm",
              pressed
                ? "bg-surface-container-high font-medium text-on-surface"
                : "text-on-surface-variant hover:text-on-surface",
            )}
          >
            {option.label}
          </button>
        );
      })}
    </div>
  );
}
