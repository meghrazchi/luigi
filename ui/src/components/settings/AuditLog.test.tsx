import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { expectNoAxeViolations } from "@/test-support/axe";
import { auditPageFixture, olderAuditPageFixture } from "@/test-support/settings-area-api";

import { AuditFilters } from "./AuditFilters";
import { AuditLog, AuditRecordDetails } from "./AuditLog";
import { emptyAuditFilter } from "./audit-format";

const records = [...auditPageFixture.records, ...olderAuditPageFixture.records];

describe("AuditLog", () => {
  it("audit_log_shows_a_table_and_cards_with_details_buttons", async () => {
    const onShowDetails = vi.fn();
    const { container } = render(<AuditLog records={records} onShowDetails={onShowDetails} />);
    const table = screen.getByRole("table");
    expect(within(table).getAllByRole("row")).toHaveLength(5);
    expect(within(table).getByText("claude-desktop (MCP)")).toBeInTheDocument();
    expect(within(table).getByText("blake3:000000000004…")).toHaveAttribute(
      "title",
      "blake3:000000000004aaaa",
    );
    expect(within(table).getByText("Blocked")).toBeInTheDocument();
    expect(within(table).getByText("No check needed")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Details of record 3" }));
    expect(onShowDetails).toHaveBeenLastCalledWith(records[1]);
    const cards = screen.getByRole("list", { name: "Audit records" });
    await userEvent.click(within(cards).getAllByRole("button")[0]!);
    expect(onShowDetails).toHaveBeenLastCalledWith(records[0]);
    await expectNoAxeViolations(container);
  });

  it("audit_log_shows_unknown_decisions_as_unknown", () => {
    render(
      <AuditLog records={[{ ...records[0]!, safety_decision: "odd" }]} onShowDetails={vi.fn()} />,
    );
    expect(within(screen.getByRole("table")).getByText("Unknown")).toBeInTheDocument();
  });
});

describe("AuditRecordDetails", () => {
  it("audit_record_details_lists_every_field_and_closes", async () => {
    const onClose = vi.fn();
    const { rerender } = render(<AuditRecordDetails record={records[0]} onClose={onClose} />);
    const drawer = await screen.findByRole("dialog", { name: "Audit record 4" });
    expect(within(drawer).getByText("host is not in scope")).toBeInTheDocument();
    expect(within(drawer).getByText("blake3:000000000003aaaa")).toBeInTheDocument();
    expect(within(drawer).getByText(/loopback-fixtures/)).toBeInTheDocument();
    await userEvent.click(within(drawer).getByRole("button", { name: "Close" }));
    expect(onClose).toHaveBeenCalledOnce();
    rerender(<AuditRecordDetails record={records[2]} onClose={onClose} />);
    expect(await screen.findByText("Allowed")).toBeInTheDocument();
    rerender(<AuditRecordDetails record={undefined} onClose={onClose} />);
    expect(screen.queryByRole("dialog")).toBeNull();
  });
});

describe("AuditFilters", () => {
  it("audit_filters_report_each_change", async () => {
    const onChange = vi.fn();
    const { container } = render(
      <AuditFilters filter={emptyAuditFilter} actions={["run.start"]} onChange={onChange} />,
    );
    await userEvent.type(screen.getByLabelText("Actor, object or audit ID"), "x");
    expect(onChange).toHaveBeenLastCalledWith({ ...emptyAuditFilter, text: "x" });
    await userEvent.selectOptions(screen.getByLabelText("Action"), "run.start");
    expect(onChange).toHaveBeenLastCalledWith({ ...emptyAuditFilter, action: "run.start" });
    await userEvent.selectOptions(screen.getByLabelText("Interface"), "mcp");
    expect(onChange).toHaveBeenLastCalledWith({ ...emptyAuditFilter, actorInterface: "mcp" });
    await userEvent.selectOptions(screen.getByLabelText("Safety decision"), "blocked");
    expect(onChange).toHaveBeenLastCalledWith({ ...emptyAuditFilter, result: "blocked" });
    await expectNoAxeViolations(container);
  });
});
