import { render, screen } from "@testing-library/react";

import { expectNoAxeViolations } from "@/test-support/axe";
import { productionTarget, stagingTarget } from "@/test-support/catalog-targets/fixtures";

import { TargetBudget, TargetFacts } from "./TargetFacts";

describe("TargetFacts", () => {
  it("target_facts_show_scope_and_configuration", async () => {
    const { container } = render(
      <>
        <TargetFacts target={stagingTarget} />
        <TargetBudget target={stagingTarget} />
      </>,
    );
    expect(screen.getByText("support-model-small")).toBeInTheDocument();
    expect(screen.getByText("200,000")).toBeInTheDocument();
    expect(screen.getByText("512")).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Budget and rate limits" })).toBeInTheDocument();
    await expectNoAxeViolations(container);
  });

  it("target_without_configuration_shows_dashes_and_no_budget", () => {
    render(
      <>
        <TargetFacts target={productionTarget} />
        <TargetBudget target={productionTarget} />
      </>,
    );
    expect(screen.getAllByText("–")).toHaveLength(3);
    expect(screen.queryByRole("heading", { name: "Budget and rate limits" })).toBeNull();
  });
});
