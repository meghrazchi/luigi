import type { Meta, StoryObj } from "@storybook/nextjs-vite";
import { fn } from "storybook/test";

import { AuditFilters } from "./AuditFilters";
import { AuditLog, AuditRecordDetails } from "./AuditLog";
import { emptyAuditFilter, type AuditRecord } from "./audit-format";

// Rows of docs/design/luigi_audit_log in the API's shape: fixtures only.
const records: AuditRecord[] = [
  {
    sequence: 1204,
    audit_id: "01M9WK12AB9C0000000000000A",
    occurred_at: "2026-12-16T09:06:12Z",
    actor: { kind: "cli-user", user: "sam" },
    action: "run.start",
    target: "01M9WK12AB9C00000000000000",
    safety_decision: { decision: "allowed" },
    details: { profile: "loopback-fixtures" },
    previous_hash: "blake3:4e119b02aa00",
    entry_hash: "blake3:7a8f2c10bb11",
  },
  {
    sequence: 1203,
    audit_id: "01M9WJBPV27G0000000000000H",
    occurred_at: "2026-12-16T08:42:05Z",
    actor: { kind: "ui-session", user: "sam", session: "s-1" },
    action: "evidence.view",
    target: "01M9WJBPV27G0000000000000H",
    safety_decision: { decision: "not-evaluated" },
    details: null,
    previous_hash: "blake3:9d03a441cc22",
    entry_hash: "blake3:4e119b02aa00",
  },
  {
    sequence: 1202,
    audit_id: "01M9WJBPV27G0000000000000I",
    occurred_at: "2026-12-16T07:15:30Z",
    actor: { kind: "mcp-client", client: "claude-desktop" },
    action: "live.dry-run",
    target: "support-bot-staging",
    safety_decision: { decision: "blocked", violations: ["live mode is off for MCP"] },
    details: null,
    previous_hash: "blake3:0000",
    entry_hash: "blake3:9d03a441cc22",
  },
];

const meta = {
  title: "Luigi/Settings/AuditLog",
  component: AuditLog,
  args: { records, onShowDetails: fn() },
} satisfies Meta<typeof AuditLog>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Records: Story = {};
export const Mobile: Story = { globals: { viewport: { value: "mobile1" } } };
export const Details: Story = {
  render: () => <AuditRecordDetails record={records[2]} onClose={fn()} />,
};
export const Filters: Story = {
  render: () => (
    <AuditFilters
      filter={emptyAuditFilter}
      actions={["evidence.view", "live.dry-run", "run.start"]}
      onChange={fn()}
    />
  ),
};
