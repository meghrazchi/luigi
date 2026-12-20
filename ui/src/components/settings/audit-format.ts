import type { ApiSchema } from "@/data/api-client/api-client";

/** One audit record as `GET /audit` returns it. */
export type AuditRecord = ApiSchema<"AuditRecordView">;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function textField(value: Record<string, unknown>, key: string): string | undefined {
  const field = value[key];
  return typeof field === "string" ? field : undefined;
}

/** Who acted, in words: `sam (CLI)`, `claude-desktop (MCP)`, `sam (web UI)`, `Luigi (reconciler)`. */
export function describeActor(actor: unknown): string {
  if (isRecord(actor)) {
    const kind = textField(actor, "kind");
    const user = textField(actor, "user");
    const client = textField(actor, "client");
    const component = textField(actor, "component");
    if (kind === "cli-user" && user !== undefined) {
      return `${user} (CLI)`;
    }
    if (kind === "mcp-client" && client !== undefined) {
      return `${client} (MCP)`;
    }
    if (kind === "ui-session" && user !== undefined) {
      return `${user} (web UI)`;
    }
    if (kind === "system" && component !== undefined) {
      return `Luigi (${component})`;
    }
  }
  return "Unknown actor";
}

/** The interface an actor used, for the filter: `cli`, `mcp`, `ui`, `system` or `unknown`. */
export function actorInterface(actor: unknown): string {
  const kind = isRecord(actor) ? textField(actor, "kind") : undefined;
  const interfaces: Record<string, string> = {
    "cli-user": "cli",
    "mcp-client": "mcp",
    "ui-session": "ui",
    system: "system",
  };
  return (kind === undefined ? undefined : interfaces[kind]) ?? "unknown";
}

/** What the safety policy decided, in words, with the violations of a block. */
export interface SafetyDecisionSummary {
  result: "allowed" | "blocked" | "not-evaluated" | "unknown";
  label: string;
  violations: string[];
}

/** Reads `safety_decision`: `{"decision": "allowed" | "blocked" | "not-evaluated"}`. */
export function describeSafetyDecision(decision: unknown): SafetyDecisionSummary {
  const kind = isRecord(decision) ? textField(decision, "decision") : undefined;
  if (kind === "allowed") {
    return { result: "allowed", label: "Allowed", violations: [] };
  }
  if (kind === "not-evaluated") {
    return { result: "not-evaluated", label: "No check needed", violations: [] };
  }
  if (kind === "blocked" && isRecord(decision)) {
    const violations = Array.isArray(decision.violations)
      ? decision.violations.filter(
          (violation): violation is string => typeof violation === "string",
        )
      : [];
    return { result: "blocked", label: "Blocked", violations };
  }
  return { result: "unknown", label: "Unknown", violations: [] };
}

/** A hash shortened for tables: its first 12 characters after the algorithm, with an ellipsis. */
export function shortHash(hash: string): string {
  const separator = hash.indexOf(":");
  const prefixLength = separator === -1 ? 0 : separator + 1;
  return hash.length > prefixLength + 12 ? `${hash.slice(0, prefixLength + 12)}…` : hash;
}

/** The result of checking the hash links between the loaded records. */
export type ChainLinkCheck =
  | { linked: true; oldestSequence: number; newestSequence: number }
  | { linked: false; brokenAtSequence: number }
  | { linked: "empty" };

/**
 * Checks that each loaded record (newest first) names the record before it as its
 * `previous_hash`, where both are loaded with consecutive sequence numbers. It does not recompute
 * the hashes themselves; that needs the stored entries.
 */
export function checkChainLinks(records: readonly AuditRecord[]): ChainLinkCheck {
  const [newest, ...older] = records;
  if (newest === undefined) {
    return { linked: "empty" };
  }
  let later = newest;
  for (const earlier of older) {
    if (later.sequence !== earlier.sequence + 1 || later.previous_hash !== earlier.entry_hash) {
      return { linked: false, brokenAtSequence: later.sequence };
    }
    later = earlier;
  }
  return { linked: true, oldestSequence: later.sequence, newestSequence: newest.sequence };
}

/** The audit page filters (design brief 4.24); empty strings mean "all". */
export interface AuditFilter {
  action: string;
  actorInterface: string;
  result: string;
  /** Matches actor, object or audit ID, ignoring case. */
  text: string;
}

/** No filter. */
export const emptyAuditFilter: AuditFilter = {
  action: "",
  actorInterface: "",
  result: "",
  text: "",
};

/** Whether any filter is set. */
export function isAuditFilterActive(filter: AuditFilter): boolean {
  return [filter.action, filter.actorInterface, filter.result, filter.text].some(
    (value) => value.trim() !== "",
  );
}

/** The loaded records that match `filter`, in their order. */
export function filterAuditRecords(
  records: readonly AuditRecord[],
  filter: AuditFilter,
): AuditRecord[] {
  const needle = filter.text.trim().toLowerCase();
  return records.filter(
    (record) =>
      (filter.action === "" || record.action === filter.action) &&
      (filter.actorInterface === "" || actorInterface(record.actor) === filter.actorInterface) &&
      (filter.result === "" ||
        describeSafetyDecision(record.safety_decision).result === filter.result) &&
      (needle === "" ||
        [describeActor(record.actor), record.target, record.audit_id].some((text) =>
          text.toLowerCase().includes(needle),
        )),
  );
}

/** The distinct actions of the loaded records, sorted, for the action filter. */
export function distinctActions(records: readonly AuditRecord[]): string[] {
  return [...new Set(records.map((record) => record.action))].sort();
}
