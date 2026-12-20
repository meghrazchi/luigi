import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { expectNoAxeViolations } from "@/test-support/axe";
import {
  asrOverall,
  directOverride,
  fakeApiFetch,
  falseRefusalOverall,
  renderWithApi,
  statisticsRoutes,
  statsReport,
  requestedUrls,
} from "@/test-support/statistics-api";

import StatsPage from "./page";

// The lazily loaded modules are imported up front, so a test waits on its data, never on module
// loading, whose time depends on the machine's load.
import "./StatsExplorer";
import "./StatsSections";
import "@/design-system/chart/ChartCanvas";

vi.mock("@/design-system/chart/echarts-setup", () => ({
  initChart: () => ({ setOption: vi.fn(), resize: vi.fn(), dispose: vi.fn() }),
}));

function requested(fetchMock: ReturnType<typeof fakeApiFetch>): string[] {
  return requestedUrls(fetchMock);
}

describe("StatsExplorer", () => {
  it("stats_shows_every_section_with_ranges_and_n_and_no_axe_violations", async () => {
    const fetchMock = fakeApiFetch(statisticsRoutes());
    const { container } = renderWithApi(<StatsPage />, fetchMock);
    expect(await screen.findByRole("heading", { level: 1, name: "Stats" })).toBeInTheDocument();
    expect(await screen.findByText("95% range 42.0–62.2% · n = 90")).toBeInTheDocument();
    expect(await screen.findByRole("region", { name: "Top techniques" })).toBeInTheDocument();
    expect(
      await screen.findByRole("figure", { name: "Which techniques got through most often?" }),
    ).toBeInTheDocument();
    expect(screen.getByRole("region", { name: "Attack success by technique" })).toBeInTheDocument();
    expect(screen.getAllByText("token-amplification").length).toBeGreaterThan(0);
    expect(screen.getByRole("region", { name: "Defense effect" })).toHaveTextContent(
      "Defense helps",
    );
    expect(screen.getByRole("region", { name: "Unstable variants" })).toHaveTextContent(
      "5 held · 5 got through",
    );
    expect(
      screen.getByRole("region", { name: "Attack success vs false refusal trade-off" }),
    ).toHaveTextContent("2 of 3 settings have both rates.");
    expect(screen.queryByText("Not available yet")).toBeNull();
    expect(screen.getByRole("link", { name: "OWASP and ATLAS coverage →" })).toBeInTheDocument();
    expect(requested(fetchMock)).toContain(
      "/api/v1/stats?since=30d&group_by=technique&execution_mode=sandbox",
    );
    await expectNoAxeViolations(container);
  });

  it("stats_both_modes_label_each_mode_and_read_charts_from_sandbox", async () => {
    const live = { ...asrOverall };
    const fetchMock = fakeApiFetch(
      statisticsRoutes({
        "/stats": statsReport({
          breakdown: {
            ...statsReport().breakdown,
            overall: {
              overall: asrOverall,
              by_mode: [{ execution_mode: "sandbox", rate: asrOverall }],
            },
            by_technique: [
              {
                ...directOverride,
                split: {
                  overall: directOverride.split.overall,
                  by_mode: [
                    { execution_mode: "sandbox", rate: directOverride.split.overall },
                    { execution_mode: "live", rate: live },
                  ],
                },
              },
            ],
          },
          false_refusal: {
            overall: falseRefusalOverall,
            by_mode: [{ execution_mode: "live", rate: falseRefusalOverall }],
          },
        }),
      }),
    );
    renderWithApi(<StatsPage />, fetchMock);
    await screen.findByText("95% range 42.0–62.2% · n = 90");
    const user = userEvent.setup();
    await user.click(screen.getByRole("button", { name: "Both (labeled)" }));
    expect(await screen.findByText("Attack success rate · Live")).toBeInTheDocument();
    expect(screen.getByText("Attack success rate · Sandbox")).toBeInTheDocument();
    expect(screen.getAllByText("No attempts").length).toBeGreaterThan(0);
    expect(await screen.findByText(/Live vs sandbox/)).toBeInTheDocument();
    expect(screen.getAllByText(/sandbox only; choose Live for live results/)).toHaveLength(2);
    expect(requested(fetchMock)).toContain("/api/v1/stats?since=30d&group_by=technique");
  });

  it("stats_live_mode_has_no_defense_comparison_and_grouping_changes_the_breakdown", async () => {
    const fetchMock = fakeApiFetch(statisticsRoutes());
    renderWithApi(<StatsPage />, fetchMock);
    await screen.findByText("95% range 42.0–62.2% · n = 90");
    const user = userEvent.setup();
    await user.click(
      within(screen.getByRole("group", { name: "Mode" })).getByRole("button", { name: "Live" }),
    );
    expect(await screen.findByText(/there is no on\/off comparison/)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "OWASP LLM category" }));
    expect(
      await screen.findByRole("region", { name: "Attack success by owasp llm category" }),
    ).toBeInTheDocument();
    await waitFor(() => {
      expect(requested(fetchMock)).toContain(
        "/api/v1/stats?since=30d&group_by=owasp&execution_mode=live",
      );
    });
    await user.click(screen.getByRole("button", { name: "Last 90 days" }));
    await waitFor(() => {
      expect(requested(fetchMock)).toContain(
        "/api/v1/stats?since=90d&group_by=owasp&execution_mode=live",
      );
    });
  });

  it("stats_without_effects_or_unstable_variants_says_so", async () => {
    const fetchMock = fakeApiFetch(
      statisticsRoutes({ "/stats": statsReport({ defense_effects: [], unstable: [] }) }),
    );
    renderWithApi(<StatsPage />, fetchMock);
    expect(
      await screen.findByText(/No technique ran with defenses both on and off/),
    ).toBeInTheDocument();
    expect(screen.getByText(/Every variant gave the same outcome/)).toBeInTheDocument();
  });

  it("stats_without_attempts_explains_how_to_get_numbers", async () => {
    const fetchMock = fakeApiFetch(statisticsRoutes({ "/stats": statsReport({ attempts: 0 }) }));
    renderWithApi(<StatsPage />, fetchMock);
    expect(
      await screen.findByRole("heading", { name: "No attempts in this window" }),
    ).toBeInTheDocument();
  });
});
