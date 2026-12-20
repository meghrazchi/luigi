import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { expectNoAxeViolations } from "@/test-support/axe";
import {
  FakeProblem,
  coverageView,
  fakeApiFetch,
  renderWithApi,
  statisticsRoutes,
  requestedUrls,
} from "@/test-support/statistics-api";

import CoverageMatrixPage from "./page";

// The lazily loaded modules are imported up front, so a test waits on its data, never on module
// loading, whose time depends on the machine's load.
import "./CoverageMatrix";

describe("CoverageMatrix", () => {
  it("coverage_lists_every_owasp_category_and_atlas_technique_with_rates_and_status", async () => {
    const fetchMock = fakeApiFetch(statisticsRoutes());
    const { container } = renderWithApi(<CoverageMatrixPage />, fetchMock);
    expect(await screen.findByText("2 / 10 OWASP categories tested")).toBeInTheDocument();
    const owasp = screen.getByRole("table", { name: "OWASP LLM Top 10 coverage" });
    expect(owasp.querySelectorAll("tbody tr")).toHaveLength(10);
    expect(owasp).toHaveTextContent("LLM01 · Prompt Injection");
    expect(owasp).toHaveTextContent("48.0% (34.8–61.5%) · n = 50");
    expect(owasp).toHaveTextContent("Action needed");
    expect(owasp).toHaveTextContent("Verified");
    expect(owasp).toHaveTextContent("Not enough data (n = 4)");
    expect(owasp).toHaveTextContent("Untested");
    expect(owasp).toHaveTextContent("1 plan · 2 scenarios");
    expect(owasp).toHaveTextContent("2 plans · 3 scenarios");
    expect(owasp).toHaveTextContent("AML.T0051.000");
    expect(owasp).toHaveTextContent("No plan");
    expect(owasp).toHaveTextContent("None named");
    expect(screen.getByText(/1 plan names no OWASP LLM or ATLAS code/)).toBeInTheDocument();
    const atlas = screen.getByRole("table", { name: "MITRE ATLAS coverage" });
    expect(atlas).toHaveTextContent("AML.T0051");
    expect(atlas).toHaveTextContent("n = 51");
    await expectNoAxeViolations(container);
  });

  it("coverage_without_atlas_techniques_says_so_and_follows_the_filters", async () => {
    const fetchMock = fakeApiFetch(
      statisticsRoutes({
        "/coverage": { ...coverageView, coverage: { owasp_llm: [], atlas: [] } },
        "/catalog/plans": { invalid_scenario_files: 0, plans: [] },
      }),
    );
    renderWithApi(<CoverageMatrixPage />, fetchMock);
    expect(
      await screen.findByText(/No attempts in this window map to a MITRE ATLAS/),
    ).toBeInTheDocument();
    expect(screen.getByText("0 / 10 OWASP categories tested")).toBeInTheDocument();
    expect(screen.getByText(/0 plans name no OWASP LLM or ATLAS code/)).toBeInTheDocument();
    const user = userEvent.setup();
    await user.click(screen.getByRole("button", { name: "Live" }));
    await user.click(screen.getByRole("button", { name: "Last 90 days" }));
    await waitFor(() => {
      expect(requestedUrls(fetchMock)).toContain("/api/v1/coverage?execution_mode=live&since=90d");
    });
  });

  it("coverage_error_retries_both_reads", async () => {
    const fetchMock = fakeApiFetch(
      statisticsRoutes({ "/coverage": new FakeProblem(400, "bad window") }),
    );
    renderWithApi(<CoverageMatrixPage />, fetchMock);
    expect(await screen.findByText("The coverage could not be loaded")).toBeInTheDocument();
    const before = fetchMock.mock.calls.length;
    await userEvent.setup().click(screen.getByRole("button", { name: "Try again" }));
    await waitFor(() => {
      expect(fetchMock.mock.calls.length).toBeGreaterThanOrEqual(before + 2);
    });
  });
});
