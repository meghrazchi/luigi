import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { expectNoAxeViolations } from "@/test-support/axe";
import {
  FakeProblem,
  fakeApiFetch,
  renderWithApi,
  statisticsRoutes,
  statsReport,
  requestedUrls,
  topTechniques,
} from "@/test-support/statistics-api";

import OverviewPage from "../page";

// The lazily loaded modules are imported up front, so a test waits on its data, never on module
// loading, whose time depends on the machine's load.
import "./OverviewScreen";
import "./OverviewSections";
import "@/design-system/chart/ChartCanvas";

vi.mock("@/design-system/chart/echarts-setup", () => ({
  initChart: () => ({ setOption: vi.fn(), resize: vi.fn(), dispose: vi.fn() }),
}));

describe("OverviewScreen", () => {
  it("overview_shows_rates_with_range_and_n_findings_runs_and_no_axe_violations", async () => {
    const fetchMock = fakeApiFetch(statisticsRoutes());
    const { container } = renderWithApi(<OverviewPage />, fetchMock);

    expect(await screen.findByRole("heading", { level: 1, name: "Overview" })).toBeInTheDocument();
    expect(await screen.findByText("Attack success rate · lower is better")).toBeInTheDocument();
    expect(screen.getAllByText("52.2%").length).toBeGreaterThan(0);
    expect(screen.getByText("95% range 42.0–62.2% · n = 90")).toBeInTheDocument();
    expect(screen.getByText("95% range 0.0–7.4% · n = 48")).toBeInTheDocument();
    expect(screen.getByText("All clean")).toBeInTheDocument();
    expect(await screen.findByText("1 Critical")).toBeInTheDocument();
    expect(screen.getByText("2 High")).toBeInTheDocument();
    // The fixed medium finding is not open, so the tile counts three.
    expect(screen.getByText("0 Medium")).toBeInTheDocument();
    expect(screen.getByText("Open findings")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Triage →" })).toHaveAttribute(
      "href",
      expect.stringMatching(/^\/findings\/?$/),
    );
    expect(screen.getByRole("link", { name: /New run/ })).toHaveAttribute(
      "href",
      expect.stringMatching(/^\/runs\/new\/?$/),
    );
    expect(await screen.findByText(/Got through 47/)).toBeInTheDocument();
    expect(
      await screen.findByRole("figure", { name: "Which techniques got through most often?" }),
    ).toBeInTheDocument();
    const byTechnique = await screen.findByRole("navigation", { name: "Findings by technique" });
    const techniqueLinks = within(byTechnique).getAllByRole("link");
    expect(techniqueLinks.map((link) => link.textContent)).toStrictEqual([
      "direct-override findings →",
      "memory-write findings →",
      "token-amplification findings →",
    ]);
    expect(techniqueLinks[0]).toHaveAttribute(
      "href",
      expect.stringMatching(/^\/findings\/?\?technique=direct-override$/),
    );
    expect(await screen.findByText("LLM07 · System Prompt Leakage")).toBeInTheDocument();
    expect(screen.getByText("LLM01 · Action needed")).toBeInTheDocument();

    const recent = await screen.findByRole("region", { name: "Recent runs" });
    expect(
      await within(recent).findByRole("link", { name: "fixture-chatbot-and-rag" }),
    ).toHaveAttribute("href", expect.stringMatching(/^\/runs\/run\/?\?id=01J9X7A1RUN$/));
    await waitFor(() => {
      expect(within(recent).getByText(/ASR/)).toBeInTheDocument();
    });
    const running = screen.getByRole("region", { name: "Running now" });
    expect(await within(running).findByText("support-bot-staging")).toBeInTheDocument();

    const statsCalls = requestedUrls(fetchMock);
    expect(statsCalls).toContain("/api/v1/stats?execution_mode=sandbox&since=30d");
    await expectNoAxeViolations(container);
  });

  it("overview_filters_change_the_mode_and_window_of_every_read", async () => {
    const fetchMock = fakeApiFetch(statisticsRoutes());
    renderWithApi(<OverviewPage />, fetchMock);
    await screen.findByText("95% range 42.0–62.2% · n = 90");
    const user = userEvent.setup();
    await user.click(
      within(screen.getByRole("group", { name: "Mode" })).getByRole("button", { name: "Live" }),
    );
    await user.click(
      within(screen.getByRole("group", { name: "Window" })).getByRole("button", {
        name: "Last 7 days",
      }),
    );
    await waitFor(() => {
      expect(requestedUrls(fetchMock)).toContain("/api/v1/stats?execution_mode=live&since=7d");
    });
    expect(screen.getByRole("button", { name: "Live" })).toHaveAttribute("aria-pressed", "true");
    expect(await screen.findByRole("link", { name: /^direct-override/ })).toHaveAttribute(
      "href",
      expect.stringMatching(/^\/findings\/?\?technique=direct-override&mode=live$/),
    );
  });

  it("overview_without_failing_techniques_has_no_technique_links", async () => {
    const fetchMock = fakeApiFetch(
      statisticsRoutes({ "/stats/top-techniques": { ...topTechniques, techniques: [] } }),
    );
    renderWithApi(<OverviewPage />, fetchMock);
    expect(
      await screen.findByText(
        "No technique has enough decided attempts for a rate yet (at least 10 are needed).",
      ),
    ).toBeInTheDocument();
    expect(screen.queryByRole("navigation", { name: "Findings by technique" })).toBeNull();
  });

  it("overview_without_attempts_or_runs_explains_what_to_do", async () => {
    const fetchMock = fakeApiFetch(
      statisticsRoutes({
        "/stats": statsReport({ attempts: 0 }),
        "/runs": { runs: [], next_cursor: null },
      }),
    );
    renderWithApi(<OverviewPage />, fetchMock);
    expect(
      await screen.findByRole("heading", { name: "No sandbox attempts in the last 30 days" }),
    ).toBeInTheDocument();
    expect(await screen.findByText("No sandbox runs yet.")).toBeInTheDocument();
    expect(screen.getByText("Nothing is running.")).toBeInTheDocument();
  });

  it("overview_shows_an_error_with_its_fix_and_retries", async () => {
    const fetchMock = fakeApiFetch(
      statisticsRoutes({
        "/findings": new FakeProblem(400, "the window is invalid", "use an age such as 30d"),
        "/runs": new FakeProblem(403, "forbidden"),
      }),
    );
    renderWithApi(<OverviewPage />, fetchMock);
    expect(await screen.findByText("The findings could not be loaded")).toBeInTheDocument();
    expect(screen.getByText("How to fix: use an age such as 30d")).toBeInTheDocument();
    expect(
      await screen.findAllByText(
        "How to fix: Check that `luigi serve` is running, then try again.",
      ),
    ).not.toHaveLength(0);
    const before = fetchMock.mock.calls.length;
    await userEvent.setup().click(screen.getAllByRole("button", { name: "Try again" })[0]!);
    await waitFor(() => {
      expect(fetchMock.mock.calls.length).toBeGreaterThan(before);
    });
  });
});
