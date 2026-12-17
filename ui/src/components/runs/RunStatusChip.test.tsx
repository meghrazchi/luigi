import { render, screen } from "@testing-library/react";

import { expectNoAxeViolations } from "@/test-support/axe";

import { ModeBadge, RunStatusChip } from "./RunStatusChip";

describe("RunStatusChip", () => {
  it("each_status_has_a_label_and_modes_have_badges", async () => {
    const { container } = render(
      <div>
        <RunStatusChip status="running" />
        <RunStatusChip status="completed" />
        <RunStatusChip status="aborted" />
        <RunStatusChip status="interrupted" />
        <ModeBadge mode="live" />
        <ModeBadge mode="sandbox" />
      </div>,
    );
    for (const label of ["Running", "Completed", "Aborted", "Interrupted", "LIVE", "Sandbox"]) {
      expect(screen.getByText(label)).toBeInTheDocument();
    }
    await expectNoAxeViolations(container);
  });
});
