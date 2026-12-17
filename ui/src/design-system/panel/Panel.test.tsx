import { render, screen } from "@testing-library/react";

import { Panel } from "./Panel";

describe("Panel", () => {
  it("panel_with_title_is_a_named_region_with_actions", () => {
    render(
      <Panel
        title="Outcome distribution"
        description="How to read"
        actions={<button type="button">Table</button>}
      >
        body
      </Panel>,
    );
    expect(screen.getByRole("region", { name: "Outcome distribution" })).toHaveTextContent("body");
    expect(screen.getByText("How to read")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Table" })).toBeInTheDocument();
  });

  it("panel_without_header_and_dashed_has_only_its_body", () => {
    const { container } = render(<Panel border="dashed">only body</Panel>);
    const section = container.querySelector("section");
    expect(section).toHaveClass("border-dashed");
    expect(section).not.toHaveAttribute("aria-labelledby");
    expect(container.querySelector("h2")).toBeNull();
  });

  it("panel_with_only_description_renders_no_heading", () => {
    const { container } = render(<Panel description="Just a note" />);
    expect(container.querySelector("h2")).toBeNull();
    expect(screen.getByText("Just a note")).toBeInTheDocument();
  });
});
