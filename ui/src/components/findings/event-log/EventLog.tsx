import { LocalTime } from "@/components/local-time/LocalTime";

import { eventSummary, hasTargetText, type EvidenceEvent } from "../transcript-model";

/** Props of {@link EventLog}. */
export interface EventLogProps {
  events: EvidenceEvent[];
  timeZone?: string;
}

/**
 * An attempt's stored events in order, as `luigi evidence show` prints them: sequence, local
 * time (UTC on hover), kind and a summary built from engine fields only. Target text stays in the
 * Conversation view, where it is shown as untrusted content (ADR-0029).
 */
export function EventLog({ events, timeZone }: EventLogProps) {
  return (
    <div className="overflow-x-auto rounded border border-outline">
      <table className="w-full border-collapse text-left">
        <caption className="sr-only">Stored events of the attempt</caption>
        <thead className="border-b border-outline bg-surface-container-high">
          <tr>
            {["Sequence", "Time", "Kind", "Summary"].map((header) => (
              <th
                key={header}
                scope="col"
                className="px-md py-sm text-label-sm text-on-surface-variant"
              >
                {header}
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="divide-y divide-outline text-label-sm tabular-nums">
          {[...events]
            .sort((first, second) => first.sequence - second.sequence)
            .map((event) => (
              <tr key={event.sequence}>
                <td className="px-md py-sm font-mono text-mono-sm">{event.sequence}</td>
                <td className="whitespace-nowrap px-md py-sm">
                  <LocalTime utc={event.occurred_at} timeZone={timeZone} />
                </td>
                <td className="px-md py-sm font-mono text-mono-sm">{event.kind}</td>
                <td className="break-all px-md py-sm text-on-surface-variant">
                  {eventSummary(event)}
                  {hasTargetText(event) && (
                    <span className="block text-on-surface-variant">
                      Target text: in the Conversation view
                    </span>
                  )}
                </td>
              </tr>
            ))}
        </tbody>
      </table>
    </div>
  );
}
