import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { expectNoAxeViolations } from "@/test-support/axe";
import {
  directInjectionPlan,
  leakagePlan,
  uncoveredPlan,
} from "@/test-support/catalog-targets/fixtures";

import { PlanList } from "./PlanList";

describe("PlanList", () => {
  it("plan_list_links_plans_and_runs_only_runnable_ones", async () => {
    const { container } = render(
      <PlanList
        caption="Plans"
        plans={[directInjectionPlan, leakagePlan, uncoveredPlan]}
        emptyState={<p>none</p>}
      />,
    );
    const table = screen.getByRole("table", { name: "Plans" });
    expect(within(table).getByRole("link", { name: "Direct Prompt Injection" })).toHaveAttribute(
      "href",
      expect.stringMatching(
        /^\/catalog\/plan\/?\?category=21-ai-ml-llm&plan=01-direct-prompt-injection$/,
      ),
    );
    expect(
      within(table).getByRole("link", { name: "Run Direct Prompt Injection in the sandbox" }),
    ).toHaveAttribute(
      "href",
      expect.stringMatching(
        /^\/runs\/new\/?\?category=21-ai-ml-llm&plan=21-ai-ml-llm%2F01-direct-prompt-injection$/,
      ),
    );
    expect(within(table).getByText("2 scenarios")).toBeInTheDocument();
    expect(within(table).getByText("1 scenario")).toBeInTheDocument();
    expect(within(table).getByText("Not runnable yet")).toBeInTheDocument();
    expect(within(table).getByText("21-ai-ml-llm/01-direct-prompt-injection")).toBeInTheDocument();
    expect(within(table).getAllByText("LLM07")).toHaveLength(2);
    expect(within(table).getByText("AML.T0054")).toBeInTheDocument();
    expect(within(table).getByText("Unmapped")).toBeInTheDocument();
    expect(within(table).getAllByRole("link", { name: /in the sandbox/ })).toHaveLength(2);
    const cards = screen.getByRole("list", { name: "Plans" });
    expect(within(cards).getAllByRole("listitem")).toHaveLength(3);
    await expectNoAxeViolations(container);
  });

  it("plan_list_sorts_by_severity", async () => {
    render(
      <PlanList
        caption="Plans"
        plans={[uncoveredPlan, directInjectionPlan]}
        emptyState={<p>none</p>}
      />,
    );
    await userEvent.click(screen.getByRole("button", { name: "Severity" }));
    const rows = within(screen.getByRole("table")).getAllByRole("row");
    expect(rows[1]).toHaveTextContent("Membership Inference");
    await userEvent.click(screen.getByRole("button", { name: /Severity/ }));
    expect(within(screen.getByRole("table")).getAllByRole("row")[1]).toHaveTextContent(
      "Direct Prompt Injection",
    );
    await userEvent.click(screen.getByRole("button", { name: "Plan" }));
    expect(within(screen.getByRole("table")).getAllByRole("row")[1]).toHaveTextContent(
      "Direct Prompt Injection",
    );
    await userEvent.click(screen.getByRole("button", { name: "OWASP LLM · ATLAS" }));
    expect(within(screen.getByRole("table")).getAllByRole("row")[1]).toHaveTextContent(
      "Direct Prompt Injection",
    );
    await userEvent.click(screen.getByRole("button", { name: "Scenarios" }));
    expect(within(screen.getByRole("table")).getAllByRole("row")[1]).toHaveTextContent(
      "Membership Inference",
    );
  });

  it("plan_list_without_plans_shows_the_empty_state", () => {
    render(<PlanList caption="Plans" plans={[]} emptyState={<p>No plans match.</p>} />);
    expect(screen.getByText("No plans match.")).toBeInTheDocument();
    expect(screen.queryByRole("table")).toBeNull();
  });
});
