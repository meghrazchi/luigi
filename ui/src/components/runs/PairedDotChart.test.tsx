import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { PairedDotChart, pairedDotOption, type PairedDotRow } from "./PairedDotChart";

// The lazily loaded modules are imported up front, so a test waits on its data, never on module
// loading, whose time depends on the machine's load.
import "@/design-system/chart/ChartCanvas";

vi.mock("@/design-system/chart/echarts-setup", () => ({
  initChart: () => ({ setOption: vi.fn(), resize: vi.fn(), dispose: vi.fn() }),
}));

const rows: PairedDotRow[] = [
  {
    label: "direct-override",
    first: 0.881,
    second: 0.643,
    firstText: "88.1%",
    secondText: "64.3%",
  },
  {
    label: "tool-arg",
    first: undefined,
    second: 0.467,
    firstText: "Not enough data",
    secondText: "46.7%",
  },
];

describe("PairedDotChart", () => {
  it("places_dots_in_percent_and_leaves_out_missing_rates", () => {
    const option = pairedDotOption({ firstName: "Off", secondName: "On", rows });
    const series = option.series as { data: (number | null)[] }[];
    expect(series[0]?.data).toEqual([88.1, null]);
    expect(series[1]?.data).toEqual([64.3, 46.7]);
    const tooltip = option.tooltip as { valueFormatter: (value: unknown) => string };
    expect(tooltip.valueFormatter(12)).toBe("12%");
  });

  it("offers_the_same_numbers_as_a_table", async () => {
    const manyRows = Array.from({ length: 7 }, (_unused, index) => ({
      ...rows[0]!,
      label: `technique-${String(index)}`,
    }));
    const { rerender } = render(
      <PairedDotChart
        title="Defense effect"
        summary="sum"
        firstName="Off"
        secondName="On"
        rows={rows}
      />,
    );
    await userEvent.click(screen.getByRole("button", { name: "Show as table" }));
    expect(screen.getByRole("table", { name: "Defense effect" })).toHaveTextContent(
      "Not enough data",
    );
    rerender(
      <PairedDotChart
        title="Defense effect"
        summary="sum"
        firstName="Off"
        secondName="On"
        rows={manyRows}
      />,
    );
    expect(screen.getByText("technique-6")).toBeInTheDocument();
  });
});
