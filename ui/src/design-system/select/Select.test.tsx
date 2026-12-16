import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { expectNoAxeViolations } from "@/test-support/axe";

import { Select } from "./Select";

const options = [
  { value: "7d", label: "Last 7 days" },
  { value: "30d", label: "Last 30 days" },
  { value: "90d", label: "Last 90 days", disabled: true },
];

describe("Select", () => {
  it("select_chosen_option_reports_its_value", async () => {
    const onValueChange = vi.fn();
    const { container } = render(
      <Select label="Time window" options={options} onValueChange={onValueChange} />,
    );
    const trigger = screen.getByRole("combobox", { name: "Time window" });
    expect(trigger).toHaveTextContent("Choose…");
    await expectNoAxeViolations(container);
    await userEvent.click(trigger);
    await userEvent.click(await screen.findByRole("option", { name: "Last 30 days" }));
    expect(onValueChange).toHaveBeenCalledWith("30d");
  });

  it("select_with_default_value_shows_it", () => {
    render(<Select label="Time window" options={options} defaultValue="7d" placeholder="Pick" />);
    expect(screen.getByRole("combobox", { name: "Time window" })).toHaveTextContent("Last 7 days");
  });

  it("select_disabled_cannot_open", () => {
    render(<Select label="Time window" options={options} value="7d" disabled />);
    expect(screen.getByRole("combobox", { name: "Time window" })).toBeDisabled();
  });
});
