import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { expectNoAxeViolations } from "@/test-support/axe";

import { Tabs } from "./Tabs";

const items = [
  { value: "chart", label: "Chart", content: <p>chart body</p> },
  { value: "table", label: "Table", content: <p>table body</p> },
];

describe("Tabs", () => {
  it("tabs_default_to_the_first_item_and_switch_with_arrow_keys", async () => {
    const { container } = render(<Tabs label="View" items={items} />);
    expect(screen.getByRole("tablist", { name: "View" })).toBeInTheDocument();
    expect(screen.getByRole("tabpanel")).toHaveTextContent("chart body");
    await userEvent.click(screen.getByRole("tab", { name: "Chart" }));
    await userEvent.keyboard("{ArrowRight}");
    expect(screen.getByRole("tab", { name: "Table" })).toHaveAttribute("aria-selected", "true");
    expect(screen.getByRole("tabpanel")).toHaveTextContent("table body");
    await expectNoAxeViolations(container);
  });

  it("tabs_controlled_report_changes", async () => {
    const onValueChange = vi.fn();
    render(<Tabs label="View" items={items} value="table" onValueChange={onValueChange} />);
    expect(screen.getByRole("tabpanel")).toHaveTextContent("table body");
    await userEvent.click(screen.getByRole("tab", { name: "Chart" }));
    expect(onValueChange).toHaveBeenCalledWith("chart");
  });

  it("tabs_with_default_value_open_it", () => {
    render(<Tabs label="View" items={items} defaultValue="table" />);
    expect(screen.getByRole("tabpanel")).toHaveTextContent("table body");
  });

  it("tabs_without_items_render_an_empty_list", () => {
    render(<Tabs label="Empty" items={[]} />);
    expect(screen.queryAllByRole("tab")).toHaveLength(0);
  });
});
