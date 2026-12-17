import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { renderWithApi, withStatus } from "@/test-support/api-harness";
import { expectNoAxeViolations } from "@/test-support/axe";
import { comparisonView, runIds, runPage, runSummary, session } from "@/test-support/runs-fixtures";

import { CompareContent, compareHref, verdictCounts } from "./CompareContent";
import ComparePage from "./page";

// The lazily loaded modules are imported up front, so a test waits on its data, never on module
// loading, whose time depends on the machine's load.
import "@/design-system/chart/ChartCanvas";

const navigation = vi.hoisted(() => ({
  push: vi.fn(),
  replace: vi.fn(),
  search: new URLSearchParams(),
}));
vi.mock("next/navigation", () => ({
  useRouter: () => navigation,
  useSearchParams: () => navigation.search,
  usePathname: () => "/runs/compare/",
}));
vi.mock("@/design-system/chart/echarts-setup", () => ({
  initChart: () => ({ setOption: vi.fn(), resize: vi.fn(), dispose: vi.fn() }),
}));

const baseRoutes = {
  "GET /session": session(),
  "GET /runs": runPage,
  "GET /compare": comparisonView,
  [`GET /runs/${runIds.completed}/summary`]: runSummary(),
};

describe("Compare runs", () => {
  beforeEach(() => {
    navigation.replace.mockClear();
  });

  it("defaults_the_baseline_to_the_previous_comparable_run_and_shows_verdicts", async () => {
    navigation.search = new URLSearchParams(`head=${runIds.completed}`);
    const { calls, container } = renderWithApi(<ComparePage />, baseRoutes);
    expect(
      await screen.findByText("2 better · 1 worse · 1 no significant change"),
    ).toBeInTheDocument();
    const compareCall = calls.find((call) => call.path === "/compare");
    expect(compareCall?.query.get("baseline")).toBe(runIds.previous);
    expect(compareCall?.query.get("candidate")).toBe(runIds.completed);
    const table = screen.getByRole("table", { name: "Comparison per technique" });
    expect(within(table).getAllByRole("row")[1]).toHaveTextContent("system-prompt-leak");
    expect(screen.getByText(/system-prompt-leak: \+20\.0 pp, worse/)).toBeInTheDocument();
    expect(screen.getByText(/indirect-document: not enough data/)).toBeInTheDocument();
    await expectNoAxeViolations(container);

    await userEvent.click(screen.getByRole("button", { name: "Swap" }));
    expect(navigation.replace).toHaveBeenLastCalledWith(
      `/runs/compare/?base=${runIds.completed}&head=${runIds.previous}`,
    );
    await userEvent.selectOptions(screen.getByLabelText("Candidate B (after)"), runIds.running);
    expect(navigation.replace).toHaveBeenLastCalledWith(
      `/runs/compare/?base=${runIds.previous}&head=${runIds.running}`,
    );
    await userEvent.selectOptions(screen.getByLabelText("Baseline A (before)"), runIds.running);
    expect(navigation.replace).toHaveBeenLastCalledWith(
      `/runs/compare/?base=${runIds.running}&head=${runIds.completed}`,
    );
    await userEvent.selectOptions(screen.getByLabelText("Baseline A (before)"), "");
    expect(navigation.replace).toHaveBeenLastCalledWith(`/runs/compare/?head=${runIds.completed}`);
    await userEvent.selectOptions(screen.getByLabelText("Candidate B (after)"), "");
    expect(navigation.replace).toHaveBeenLastCalledWith(`/runs/compare/?base=${runIds.previous}`);
    await userEvent.click(screen.getByRole("checkbox", { name: "Compare across modes" }));
    expect(navigation.replace).toHaveBeenLastCalledWith(expect.stringContaining("across=1"));
  });

  it("labels_cross_mode_comparisons_and_handles_empty_and_refused_ones", async () => {
    navigation.search = new URLSearchParams(
      `base=${runIds.previous}&head=${runIds.completed}&across=1`,
    );
    const { unmount } = renderWithApi(<CompareContent />, {
      ...baseRoutes,
      "GET /compare": { ...comparisonView, across_modes: true, comparison: { rows: [] } },
    });
    expect(
      await screen.findByText(/A live run is compared with a sandbox run/),
    ).toBeInTheDocument();
    expect(screen.getByText("Across modes")).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "No techniques to compare" })).toBeInTheDocument();
    unmount();
    navigation.search = new URLSearchParams(`base=${runIds.previous}&head=${runIds.completed}`);
    renderWithApi(<CompareContent />, {
      ...baseRoutes,
      "GET /compare": withStatus(422, {
        type: "urn:luigi:problem:unprocessable",
        title: "Refused",
        status: 422,
        detail: "run A is live and run B is sandbox",
        hint: "turn on Compare across modes",
      }),
    });
    expect(await screen.findByText("run A is live and run B is sandbox")).toBeInTheDocument();
  });

  it("asks_for_two_different_runs", async () => {
    navigation.search = new URLSearchParams();
    const { unmount } = renderWithApi(<CompareContent />, baseRoutes);
    expect(screen.getByRole("heading", { name: "Choose two runs" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Swap" })).toBeDisabled();
    unmount();
    navigation.search = new URLSearchParams(`base=OLD&head=OLD`);
    renderWithApi(<CompareContent />, baseRoutes);
    expect(
      screen.getByRole("heading", { name: "The same run is chosen twice" }),
    ).toBeInTheDocument();
    expect(await screen.findAllByRole("option", { name: runIds.running })).toHaveLength(2);
    expect(screen.getAllByRole("option", { name: "OLD" })).toHaveLength(2);
  });

  it("helpers_build_addresses_and_counts", () => {
    expect(compareHref(null, null)).toBe("/runs/compare/");
    expect(verdictCounts(comparisonView)).toBe("2 better · 1 worse · 1 no significant change");
  });
});
