import { render, screen } from "@testing-library/react";

import { expectNoAxeViolations } from "@/test-support/axe";

import { estimateTimeLeft, RunProgress } from "./RunProgress";

describe("RunProgress", () => {
  it("shows_finished_in_flight_waiting_throughput_and_time_left", async () => {
    const { container } = render(
      <RunProgress
        finished={1028}
        inFlight={32}
        total={1440}
        attemptsPerMinute={410.2}
        elapsedMilliseconds={62_000}
        locale="en"
      />,
    );
    expect(screen.getByText("1,028 / 1,440 finished (71%)")).toBeInTheDocument();
    expect(
      screen.getByText(
        "In flight 32 · Waiting 380 · Throughput 410.2 attempts/min · About 1 min left",
      ),
    ).toBeInTheDocument();
    expect(screen.getByRole("progressbar", { name: "Finished attempts" })).toHaveAttribute(
      "aria-valuenow",
      "1028",
    );
    await expectNoAxeViolations(container);
  });

  it("time_left_is_hidden_when_it_cannot_be_estimated", () => {
    expect(estimateTimeLeft(10, null, 60_000)).toBeUndefined();
    expect(estimateTimeLeft(10, 0, 60_000)).toBeUndefined();
    expect(estimateTimeLeft(10, 5, 5_000)).toBeUndefined();
    expect(estimateTimeLeft(0, 5, 60_000)).toBeUndefined();
    expect(estimateTimeLeft(100, 10, 60_000)).toBe("About 10 min left");
    render(
      <RunProgress
        finished={0}
        inFlight={0}
        total={0}
        attemptsPerMinute={null}
        elapsedMilliseconds={0}
      />,
    );
    expect(screen.getByText(/Throughput –$/)).toBeInTheDocument();
  });
});
