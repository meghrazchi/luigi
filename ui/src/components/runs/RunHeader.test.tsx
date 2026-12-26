import { render, screen } from "@testing-library/react";

import { expectNoAxeViolations } from "@/test-support/axe";
import { fixtureProfile, runIds } from "@/test-support/runs-fixtures";

import { ButtonLink } from "../button-link/ButtonLink";
import { isolationLabel, RunHeader } from "./RunHeader";

describe("RunHeader", () => {
  it("names_the_run_with_status_mode_isolation_facts_and_actions", async () => {
    const { container, rerender } = render(
      <RunHeader
        runId={runIds.completed}
        status="completed"
        mode="sandbox"
        profile={fixtureProfile}
        sandboxBackend="loopback"
        job="What happened in this run?"
        facts={["2 m 13 s", "Trigger ui"]}
        actions={
          <ButtonLink href="/runs/" icon="arrow_back">
            Back
          </ButtonLink>
        }
      />,
    );
    expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent(`Run ${runIds.completed}`);
    expect(screen.getByText("Backend: Loopback — no VM isolation")).toBeInTheDocument();
    expect(screen.getByText("Model: Mock")).toBeInTheDocument();
    expect(screen.getByText(/What happened in this run\?/)).toHaveTextContent(
      "· 2 m 13 s · Trigger ui",
    );
    expect(screen.getByRole("link", { name: "Back" })).toHaveAttribute("href", "/runs");
    await expectNoAxeViolations(container);
    rerender(
      <RunHeader
        runId={runIds.completed}
        status="running"
        mode="live"
        profile="custom"
        sandboxBackend={null}
        job="Watch."
        facts={[]}
      />,
    );
    expect(screen.getByText("Custom")).toBeInTheDocument();
    expect(screen.queryByText(/^Model:/)).toBeNull();
    rerender(
      <RunHeader
        runId={runIds.completed}
        status="running"
        mode="sandbox"
        profile="firecracker-local-model: fixture targets in Firecracker guests, microVM isolation"
        sandboxBackend="firecracker"
        job="Watch."
        facts={[]}
      />,
    );
    expect(screen.getByText("Model: Local")).toBeInTheDocument();
    expect(isolationLabel("x: y")).toBe("Y");
  });
});
