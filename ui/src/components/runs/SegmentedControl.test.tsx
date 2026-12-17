import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { expectNoAxeViolations } from "@/test-support/axe";

import { FilterSelect } from "./FilterSelect";
import { SegmentedControl } from "./SegmentedControl";

describe("SegmentedControl and FilterSelect", () => {
  it("pressing_a_segment_or_choosing_an_option_reports_the_value", async () => {
    const onMode = vi.fn();
    const onStatus = vi.fn();
    const { container } = render(
      <div>
        <SegmentedControl
          label="Mode"
          value="sandbox"
          onValueChange={onMode}
          options={[
            { value: "sandbox", label: "Sandbox" },
            { value: "live", label: "Live" },
          ]}
        />
        <FilterSelect
          label="Status"
          value="all"
          onValueChange={onStatus}
          options={[
            { value: "all", label: "All" },
            { value: "running", label: "Running" },
          ]}
        />
      </div>,
    );
    expect(screen.getByRole("button", { name: "Sandbox" })).toHaveAttribute("aria-pressed", "true");
    await userEvent.click(screen.getByRole("button", { name: "Live" }));
    expect(onMode).toHaveBeenCalledWith("live");
    await userEvent.selectOptions(screen.getByLabelText("Status"), "running");
    expect(onStatus).toHaveBeenCalledWith("running");
    await expectNoAxeViolations(container);
  });
});
