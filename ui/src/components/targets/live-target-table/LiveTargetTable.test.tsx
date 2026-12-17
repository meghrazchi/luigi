import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { expectNoAxeViolations } from "@/test-support/axe";
import { productionTarget, stagingTarget } from "@/test-support/catalog-targets/fixtures";

import { LiveTargetTable } from "./LiveTargetTable";

describe("LiveTargetTable", () => {
  it("live_targets_show_scope_canaries_budget_and_links", async () => {
    const { container } = render(
      <LiveTargetTable targets={[stagingTarget, productionTarget]} emptyState={<p>none</p>} />,
    );
    expect(screen.getByRole("link", { name: "support-bot-staging" })).toHaveAttribute(
      "href",
      expect.stringMatching(/^\/targets\/target\/?\?id=support-bot-staging$/),
    );
    expect(screen.getByText("2 of 4 planted")).toBeInTheDocument();
    expect(screen.getByText("200,000 tokens")).toBeInTheDocument();
    expect(screen.getByText("Configuration problem")).toBeInTheDocument();
    expect(screen.getByText("not configured · anthropic")).toBeInTheDocument();
    expect(screen.getByText(/Outside its window/)).toBeInTheDocument();
    expect(
      screen.getByRole("link", { name: "Plan a live run on support-gateway-prod" }),
    ).toHaveAttribute(
      "href",
      expect.stringMatching(/^\/targets\/live\/?\?target=support-gateway-prod$/),
    );
    expect(screen.getByRole("link", { name: "Check support-bot-staging" })).toBeInTheDocument();
    await expectNoAxeViolations(container);
    await userEvent.click(screen.getByRole("button", { name: "Target" }));
    expect(screen.getAllByRole("row")[1]).toHaveTextContent("support-bot-staging");
  });

  it("live_targets_empty_shows_the_empty_state", () => {
    render(<LiveTargetTable targets={[]} emptyState={<p>No apps yet</p>} />);
    expect(screen.queryByRole("table")).toBeNull();
    expect(screen.getByText("No apps yet")).toBeInTheDocument();
  });
});
