import { useId } from "react";

/** Props of {@link FilterSelect}. */
export interface FilterSelectProps<Value extends string> {
  /** The visible label, such as "Status". */
  label: string;
  options: { value: Value; label: string }[];
  value: Value;
  onValueChange: (value: Value) => void;
}

/**
 * A compact labelled native select for filters and pickers. Native, so it works with every
 * keyboard, screen reader and phone picker and adds nothing to the page's first load.
 */
export function FilterSelect<Value extends string>({
  label,
  options,
  value,
  onValueChange,
}: FilterSelectProps<Value>) {
  const selectId = useId();
  return (
    <div className="flex flex-col gap-xs">
      <label htmlFor={selectId} className="text-label-sm text-on-surface-variant">
        {label}
      </label>
      <select
        id={selectId}
        value={value}
        onChange={(event) => {
          onValueChange(event.target.value as Value);
        }}
        className="h-9 rounded-full border border-outline bg-surface-container px-md text-label-lg text-on-surface"
      >
        {options.map((option) => (
          <option key={option.value} value={option.value}>
            {option.label}
          </option>
        ))}
      </select>
    </div>
  );
}
