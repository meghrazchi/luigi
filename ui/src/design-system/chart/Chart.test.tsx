import { act, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { expectNoAxeViolations } from "@/test-support/axe";

import { Chart } from "./Chart";
import { chartUpdateIntervalMs } from "./chart-accessibility";
import { techniqueOption, techniqueTable } from "./chart-test-fixtures";

const fakeChart = vi.hoisted(() => ({
  setOption: vi.fn(),
  resize: vi.fn(),
  dispose: vi.fn(),
}));
const initChart = vi.hoisted(() => vi.fn(() => fakeChart));
const resizeCallbacks = vi.hoisted(() => [] as (() => void)[]);

vi.mock("./echarts-setup", () => ({ initChart }));

class RecordingResizeObserver {
  constructor(callback: () => void) {
    resizeCallbacks.push(callback);
  }
  observe(): void {}
  disconnect(): void {}
}

describe("Chart", () => {
  beforeEach(() => {
    fakeChart.setOption.mockClear();
    fakeChart.resize.mockClear();
    fakeChart.dispose.mockClear();
    initChart.mockClear();
    resizeCallbacks.length = 0;
    vi.stubGlobal("ResizeObserver", RecordingResizeObserver);
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
  });

  it("chart_loads_lazily_and_sets_the_option_with_aria_on", async () => {
    const { container } = render(
      <Chart
        title="Which techniques got through most often?"
        summary="direct-override 64.3% in sandbox."
        option={techniqueOption}
        table={techniqueTable}
      />,
    );
    const drawing = await screen.findByRole("img", {
      name: "Which techniques got through most often?",
    });
    expect(drawing).toHaveClass("h-64");
    expect(initChart).toHaveBeenCalledWith(drawing, "luigi", { renderer: "canvas" });
    expect(fakeChart.setOption).toHaveBeenCalledOnce();
    const [appliedOption] = fakeChart.setOption.mock.calls[0] as [{ aria: { enabled: boolean } }];
    expect(appliedOption.aria.enabled).toBe(true);
    expect(
      screen.getByRole("figure", { name: "Which techniques got through most often?" }),
    ).toHaveAccessibleDescription("direct-override 64.3% in sandbox.");
    await expectNoAxeViolations(container);
  });

  it("chart_table_toggle_shows_the_same_numbers_and_back", async () => {
    render(
      <Chart
        title="By technique"
        summary="Summary"
        option={techniqueOption}
        table={techniqueTable}
        defaultView="table"
      />,
    );
    expect(screen.getByRole("table", { name: "By technique" })).toHaveTextContent("64.3%");
    const toggle = screen.getByRole("button", { name: "Show as chart" });
    expect(toggle).toHaveAttribute("aria-pressed", "true");
    await userEvent.click(toggle);
    expect(await screen.findByRole("img", { name: "By technique" })).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Show as table" }));
    expect(screen.getByRole("table")).toBeInTheDocument();
  });

  it("chart_option_changes_are_applied_on_the_same_instance_at_most_four_times_a_second", async () => {
    const { rerender } = render(
      <Chart
        title="Trend"
        summary="Summary"
        option={techniqueOption}
        table={techniqueTable}
        renderer="svg"
      />,
    );
    await screen.findByRole("img", { name: "Trend" });
    expect(initChart).toHaveBeenCalledWith(expect.anything(), "luigi", { renderer: "svg" });
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    rerender(
      <Chart
        title="Trend"
        summary="Summary"
        option={{ ...techniqueOption }}
        table={techniqueTable}
        renderer="svg"
      />,
    );
    rerender(
      <Chart
        title="Trend"
        summary="Summary"
        option={{ ...techniqueOption }}
        table={techniqueTable}
        renderer="svg"
      />,
    );
    expect(fakeChart.setOption).toHaveBeenCalledOnce();
    act(() => {
      vi.advanceTimersByTime(chartUpdateIntervalMs);
    });
    expect(fakeChart.setOption).toHaveBeenCalledTimes(2);
    expect(initChart).toHaveBeenCalledOnce();
  });

  it("chart_resizes_with_its_container_and_disposes_on_unmount", async () => {
    const { unmount } = render(
      <Chart title="Sized" summary="Summary" option={techniqueOption} table={techniqueTable} />,
    );
    await screen.findByRole("img", { name: "Sized" });
    resizeCallbacks.forEach((callback) => {
      callback();
    });
    expect(fakeChart.resize).toHaveBeenCalled();
    unmount();
    expect(fakeChart.dispose).toHaveBeenCalledOnce();
  });
});
