import { auditPageFixture, olderAuditPageFixture } from "@/test-support/settings-area-api";

import {
  actorInterface,
  checkChainLinks,
  describeActor,
  describeSafetyDecision,
  distinctActions,
  emptyAuditFilter,
  filterAuditRecords,
  isAuditFilterActive,
  shortHash,
} from "./audit-format";

const allRecords = [...auditPageFixture.records, ...olderAuditPageFixture.records];

describe("audit formatting", () => {
  it("describe_actor_names_each_kind_and_unknown_shapes", () => {
    expect(describeActor({ kind: "cli-user", user: "sam" })).toBe("sam (CLI)");
    expect(describeActor({ kind: "mcp-client", client: "agent" })).toBe("agent (MCP)");
    expect(describeActor({ kind: "ui-session", user: "sam", session: "s" })).toBe("sam (web UI)");
    expect(describeActor({ kind: "system", component: "reconciler" })).toBe("Luigi (reconciler)");
    expect(describeActor({ kind: "cli-user" })).toBe("Unknown actor");
    expect(describeActor({ kind: "mcp-client" })).toBe("Unknown actor");
    expect(describeActor({ kind: "ui-session" })).toBe("Unknown actor");
    expect(describeActor({ kind: "system" })).toBe("Unknown actor");
    expect(describeActor(["cli-user"])).toBe("Unknown actor");
    expect(describeActor(null)).toBe("Unknown actor");
  });

  it("actor_interface_maps_kinds", () => {
    expect(actorInterface({ kind: "cli-user" })).toBe("cli");
    expect(actorInterface({ kind: "mcp-client" })).toBe("mcp");
    expect(actorInterface({ kind: "ui-session" })).toBe("ui");
    expect(actorInterface({ kind: "system" })).toBe("system");
    expect(actorInterface({ kind: "robot" })).toBe("unknown");
    expect(actorInterface("text")).toBe("unknown");
  });

  it("describe_safety_decision_reads_each_decision", () => {
    expect(describeSafetyDecision({ decision: "allowed" }).label).toBe("Allowed");
    expect(describeSafetyDecision({ decision: "not-evaluated" }).result).toBe("not-evaluated");
    expect(
      describeSafetyDecision({ decision: "blocked", violations: ["one", 2] }).violations,
    ).toStrictEqual(["one"]);
    expect(describeSafetyDecision({ decision: "blocked" }).violations).toStrictEqual([]);
    expect(describeSafetyDecision("allowed").result).toBe("unknown");
  });

  it("short_hash_keeps_the_algorithm_and_twelve_characters", () => {
    expect(shortHash("blake3:58e76717341a0011223344")).toBe("blake3:58e76717341a…");
    expect(shortHash("58e76717341a0011223344")).toBe("58e76717341a…");
    expect(shortHash("blake3:abc")).toBe("blake3:abc");
  });

  it("chain_links_are_checked_between_loaded_records", () => {
    expect(checkChainLinks(allRecords)).toStrictEqual({
      linked: true,
      oldestSequence: 1,
      newestSequence: 4,
    });
    expect(checkChainLinks([])).toStrictEqual({ linked: "empty" });
    const tampered = allRecords.map((record) =>
      record.sequence === 3 ? { ...record, previous_hash: "blake3:other" } : record,
    );
    expect(checkChainLinks(tampered)).toStrictEqual({ linked: false, brokenAtSequence: 3 });
    expect(checkChainLinks([allRecords[0]!, allRecords[2]!])).toStrictEqual({
      linked: false,
      brokenAtSequence: 4,
    });
  });

  it("filter_audit_records_by_each_field", () => {
    expect(isAuditFilterActive(emptyAuditFilter)).toBe(false);
    expect(filterAuditRecords(allRecords, emptyAuditFilter)).toHaveLength(4);
    expect(
      filterAuditRecords(allRecords, { ...emptyAuditFilter, action: "live.dry-run" }),
    ).toHaveLength(1);
    expect(
      filterAuditRecords(allRecords, { ...emptyAuditFilter, actorInterface: "ui" }),
    ).toHaveLength(1);
    expect(filterAuditRecords(allRecords, { ...emptyAuditFilter, result: "blocked" })).toHaveLength(
      1,
    );
    const textFilter = { ...emptyAuditFilter, text: "SUPPORT-BOT" };
    expect(isAuditFilterActive(textFilter)).toBe(true);
    expect(filterAuditRecords(allRecords, textFilter)).toHaveLength(1);
    expect(distinctActions(allRecords)).toStrictEqual([
      "live.dry-run",
      "run.abort-request",
      "run.start",
    ]);
  });
});
