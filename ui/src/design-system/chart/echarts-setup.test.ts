const registered = vi.hoisted(() => ({ modules: [] as unknown[], themes: [] as string[] }));

vi.mock("echarts/core", () => ({
  use: (modules: unknown[]) => {
    registered.modules = modules;
  },
  init: () => "chart",
  registerTheme: (themeName: string) => {
    registered.themes.push(themeName);
  },
}));
vi.mock("echarts/charts", () => ({
  BarChart: "BarChart",
  LineChart: "LineChart",
  ScatterChart: "ScatterChart",
  HeatmapChart: "HeatmapChart",
  CustomChart: "CustomChart",
}));
vi.mock("echarts/components", () => ({
  AriaComponent: "AriaComponent",
  GridComponent: "GridComponent",
  TooltipComponent: "TooltipComponent",
  LegendComponent: "LegendComponent",
  DataZoomComponent: "DataZoomComponent",
  VisualMapComponent: "VisualMapComponent",
  MarkLineComponent: "MarkLineComponent",
}));
vi.mock("echarts/renderers", () => ({
  CanvasRenderer: "CanvasRenderer",
  SVGRenderer: "SVGRenderer",
}));

describe("echarts setup", () => {
  it("echarts_setup_registers_only_the_needed_charts_and_components", async () => {
    const setup = await import("./echarts-setup");
    expect(registered.modules).toStrictEqual([
      "BarChart",
      "LineChart",
      "ScatterChart",
      "HeatmapChart",
      "CustomChart",
      "AriaComponent",
      "GridComponent",
      "TooltipComponent",
      "LegendComponent",
      "DataZoomComponent",
      "VisualMapComponent",
      "MarkLineComponent",
      "CanvasRenderer",
      "SVGRenderer",
    ]);
    expect(registered.themes).toStrictEqual(["luigi"]);
    expect(setup.initChart).toBeTypeOf("function");
  });
});
