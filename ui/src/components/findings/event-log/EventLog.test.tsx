import { render, screen, within } from "@testing-library/react";

import { expectNoAxeViolations } from "@/test-support/axe";

import { fixtureEvidence } from "../findings-fixtures";
import { EventLog } from "./EventLog";

describe("EventLog", () => {
  it("event_log_lists_events_in_order_without_target_text", async () => {
    const { container } = render(
      <EventLog events={[...fixtureEvidence.events].reverse()} timeZone="UTC" />,
    );
    const rows = within(screen.getByRole("table")).getAllByRole("row").slice(1);
    expect(rows).toHaveLength(11);
    expect(rows[0]).toHaveTextContent("10");
    expect(rows[0]).toHaveTextContent("attempt-scheduled");
    expect(rows[5]).toHaveTextContent("Tool callTarget text: in the Conversation view");
    expect(screen.queryByText(/send_email/)).toBeNull();
    await expectNoAxeViolations(container);
  });
});
