import { render, screen } from "@testing-library/react";

import { KpiTile } from "./KpiTile";

describe("KpiTile", () => {
  it("kpi_tile_shows_label_value_and_detail", () => {
    render(
      <KpiTile label="Attack success rate" value="52.2%" detail="95% range 42.0–62.2% · n = 90" />,
    );
    expect(screen.getByText("52.2%")).toHaveClass("text-display-lg", "text-on-surface");
    expect(screen.getByText("95% range 42.0–62.2% · n = 90")).toBeInTheDocument();
  });

  it("kpi_tile_headline_dashed_with_footer_and_no_detail", () => {
    const { container } = render(
      <KpiTile
        label="Engine health"
        value="All clean"
        valueSize="headline"
        valueClassName="text-telemetry-blue"
        border="dashed"
        footer={<span>footer</span>}
      />,
    );
    expect(screen.getByText("All clean")).toHaveClass("text-headline-lg", "text-telemetry-blue");
    expect(container.querySelector("article")).toHaveClass("border-dashed");
    expect(screen.getByText("footer")).toBeInTheDocument();
    expect(container.querySelectorAll("article > span")).toHaveLength(3);
  });
});
