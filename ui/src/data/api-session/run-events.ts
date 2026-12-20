import { isProblem, type ApiSchema, type Problem } from "../api-client/api-client";

type FeedItem = ApiSchema<"FeedItem">;
type FeedVariant<Name extends string> = Extract<FeedItem, { event: Name }>;

/**
 * One event of `GET /runs/{run_id}/events`, by its SSE event name (docs/reference/api.md). No
 * event holds text from a target; `stream-error` carries the problem that ended the stream.
 */
export type RunEvent =
  | { name: "snapshot"; data: ApiSchema<"RunSnapshot"> }
  | { name: "attempt-finished"; data: FeedVariant<"attempt-finished"> }
  | { name: "halted"; data: FeedVariant<"halted"> }
  | { name: "completed"; data: FeedVariant<"completed"> }
  | { name: "stream-error"; data: Problem };

/** The event names of a run's stream. */
export const runEventNames = [
  "snapshot",
  "attempt-finished",
  "halted",
  "completed",
  "stream-error",
] as const satisfies readonly RunEvent["name"][];

/** After these the server ends the stream and reconnecting would only repeat it. */
export const terminalRunEventNames = ["completed", "stream-error"] as const;

function isRunEventName(name: string): name is RunEvent["name"] {
  return (runEventNames as readonly string[]).includes(name);
}

/** Parses one event of a run's stream; `undefined` drops an event that is not one. */
export function parseRunEvent(data: string, eventName: string): RunEvent | undefined {
  const parsed = JSON.parse(data) as unknown;
  if (!isRunEventName(eventName) || typeof parsed !== "object" || parsed === null) {
    return undefined;
  }
  if (eventName === "stream-error") {
    return isProblem(parsed) ? { name: eventName, data: parsed } : undefined;
  }
  return { name: eventName, data: parsed } as RunEvent;
}
