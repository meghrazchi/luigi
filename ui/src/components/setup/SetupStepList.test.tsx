import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { expectNoAxeViolations } from "@/test-support/axe";

import { SetupStepList, type SetupStep } from "./SetupStepList";

const steps: SetupStep[] = [
  { id: "terms", label: "1. Welcome and terms", status: "done" },
  { id: "live", label: "2. Live testing", status: "skipped" },
  { id: "zone", label: "3. Time zone", status: "current" },
  { id: "demo", label: "4. First result", status: "todo" },
];

describe("SetupStepList", () => {
  it("setup_step_list_shows_status_and_reopens_done_or_skipped_steps", async () => {
    const onSelect = vi.fn();
    const { container } = render(<SetupStepList steps={steps} onSelect={onSelect} />);
    await userEvent.click(screen.getByRole("button", { name: /Welcome and terms.*Done/ }));
    expect(onSelect).toHaveBeenLastCalledWith("terms");
    await userEvent.click(screen.getByRole("button", { name: /Live testing.*Skipped/ }));
    expect(onSelect).toHaveBeenLastCalledWith("live");
    expect(screen.getByText("3. Time zone").parentElement).toHaveAttribute("aria-current", "step");
    expect(screen.getAllByRole("button")).toHaveLength(2);
    await expectNoAxeViolations(container);
  });
});
