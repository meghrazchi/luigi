import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { expectNoAxeViolations } from "@/test-support/axe";

import { TimeZoneField } from "./TimeZoneField";

describe("TimeZoneField", () => {
  it("time_zone_field_chooses_a_zone_or_follows_the_browser", async () => {
    const onChange = vi.fn();
    const { container, rerender } = render(
      <TimeZoneField
        value={null}
        browserZone="Europe/Berlin"
        zones={["Asia/Tokyo", "Europe/Berlin"]}
        onChange={onChange}
      />,
    );
    const select = screen.getByRole("combobox", { name: "Time zone" });
    expect(select).toHaveDisplayValue("Follow this browser (Europe/Berlin)");
    await userEvent.selectOptions(select, "Asia/Tokyo");
    expect(onChange).toHaveBeenLastCalledWith("Asia/Tokyo");
    rerender(
      <TimeZoneField
        value="Asia/Tokyo"
        browserZone="Europe/Berlin"
        zones={["Asia/Tokyo", "Europe/Berlin"]}
        onChange={onChange}
      />,
    );
    await userEvent.selectOptions(select, "Follow this browser (Europe/Berlin)");
    expect(onChange).toHaveBeenLastCalledWith(null);
    await expectNoAxeViolations(container);
  });
});
