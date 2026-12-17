"use client";

import { useId } from "react";

/** Props of {@link TimeZoneField}. */
export interface TimeZoneFieldProps {
  /** The chosen IANA zone, or `null` to follow the browser. */
  value: string | null;
  /** The browser's zone, named in the "follow" option. */
  browserZone: string;
  /** The zones to offer, such as `Intl.supportedValuesOf("timeZone")`. */
  zones: readonly string[];
  onChange: (zone: string | null) => void;
}

const followBrowserValue = "";

/**
 * The display time zone (design brief 4.25, ADR-0043): a native select of IANA zones, as in
 * `luigi_settings_glossary`. Times stay UTC on the server; hovering a time shows UTC.
 */
export function TimeZoneField({ value, browserZone, zones, onChange }: TimeZoneFieldProps) {
  const fieldId = useId();
  const hintId = `${fieldId}-hint`;
  return (
    <div className="flex flex-col gap-xs">
      <label htmlFor={fieldId} className="text-label-sm text-on-surface-variant">
        Time zone
      </label>
      <select
        id={fieldId}
        aria-describedby={hintId}
        value={value ?? followBrowserValue}
        onChange={(event) => {
          onChange(event.target.value === followBrowserValue ? null : event.target.value);
        }}
        className="h-10 rounded border border-outline bg-surface px-md font-mono text-mono-sm text-on-surface"
      >
        <option value={followBrowserValue}>Follow this browser ({browserZone})</option>
        {zones.map((zone) => (
          <option key={zone} value={zone}>
            {zone}
          </option>
        ))}
      </select>
      <p id={hintId} className="text-label-sm text-on-surface-variant">
        All times are shown in this zone. Hover a time to see UTC. Saved in this browser only.
      </p>
    </div>
  );
}
