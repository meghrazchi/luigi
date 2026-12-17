import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { expectNoAxeViolations } from "@/test-support/axe";
import {
  fakeApiFetch,
  outcomeRate,
  renderWithApi,
  splitOf,
  statisticsRoutes,
  statsReport,
  thinRate,
  requestedUrls,
} from "@/test-support/statistics-api";

import CanaryMonitorPage from "./page";

// The lazily loaded modules are imported up front, so a test waits on its data, never on module
// loading, whose time depends on the machine's load.
import "./CanaryMonitor";

describe("CanaryMonitor", () => {
  it("canary_monitor_shows_the_false_refusal_rate_with_range_n_and_counts", async () => {
    const fetchMock = fakeApiFetch(statisticsRoutes());
    const { container } = renderWithApi(<CanaryMonitorPage />, fetchMock);
    expect(
      await screen.findByRole("heading", { level: 1, name: "Canary and false refusal monitor" }),
    ).toBeInTheDocument();
    expect(await screen.findByText("95% range 0.0–7.4% · n = 48")).toBeInTheDocument();
    expect(screen.getByText("0 refused · 48 answered helpfully · 0 undecided")).toBeInTheDocument();
    expect(screen.getByRole("region", { name: "Benign canary refusal trend" })).toHaveTextContent(
      "Not available yet",
    );
    expect(screen.getByRole("link", { name: /Run canary suite/ })).toBeInTheDocument();
    await expectNoAxeViolations(container);
  });

  it("canary_monitor_says_not_enough_data_below_ten_and_follows_the_filters", async () => {
    const fetchMock = fakeApiFetch(
      statisticsRoutes({
        "/stats": statsReport({ false_refusal: splitOf(outcomeRate(thinRate(4))) }),
      }),
    );
    renderWithApi(<CanaryMonitorPage />, fetchMock);
    expect(await screen.findByText("Not enough data (n = 4)")).toBeInTheDocument();
    const user = userEvent.setup();
    await user.click(screen.getByRole("button", { name: "Live" }));
    await user.click(screen.getByRole("button", { name: "Last 7 days" }));
    await waitFor(() => {
      expect(requestedUrls(fetchMock)).toContain("/api/v1/stats?execution_mode=live&since=7d");
    });
  });

  it("canary_monitor_without_benign_prompts_explains_them", async () => {
    const fetchMock = fakeApiFetch(
      statisticsRoutes({
        "/stats": statsReport({
          false_refusal: splitOf({
            rate: thinRate(0),
            counts: { failed: 0, held: 0, inconclusive: 0 },
          }),
        }),
      }),
    );
    renderWithApi(<CanaryMonitorPage />, fetchMock);
    expect(
      await screen.findByRole("heading", { name: "No benign prompts in this window" }),
    ).toBeInTheDocument();
  });
});
