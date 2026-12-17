import { joinClassNames } from "@/design-system/class-names/class-names";

/** One choice of a {@link FilterSegments} control. */
export interface FilterSegment<Value extends string> {
  value: Value;
  label: string;
}

/** Props of {@link FilterSegments}. */
export interface FilterSegmentsProps<Value extends string> {
  /** The filter's name, such as "Mode"; names the group for screen readers. */
  label: string;
  segments: FilterSegment<Value>[];
  value: Value;
  onValueChange: (value: Value) => void;
}

/**
 * A segmented filter of the filter bars (design brief 4.3, 4.13): a labelled group of toggle
 * buttons where the pressed one is the current choice.
 */
export function FilterSegments<Value extends string>({
  label,
  segments,
  value,
  onValueChange,
}: FilterSegmentsProps<Value>) {
  return (
    <div className="flex flex-wrap items-center gap-sm">
      <span className="text-label-sm text-on-surface-variant" aria-hidden="true">
        {label}
      </span>
      <div
        role="group"
        aria-label={label}
        className="inline-flex rounded-full border border-outline bg-surface-container p-xs"
      >
        {segments.map((segment) => {
          const pressed = segment.value === value;
          return (
            <button
              key={segment.value}
              type="button"
              aria-pressed={pressed}
              onClick={() => {
                onValueChange(segment.value);
              }}
              className={joinClassNames(
                "rounded-full px-md py-xs text-label-sm focus-visible:outline focus-visible:outline-2 focus-visible:outline-telemetry-blue",
                pressed
                  ? "bg-surface-container-high text-on-surface"
                  : "text-on-surface-variant hover:text-on-surface",
              )}
            >
              {segment.label}
            </button>
          );
        })}
      </div>
    </div>
  );
}
