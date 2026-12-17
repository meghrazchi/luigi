import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { expectNoAxeViolations } from "@/test-support/axe";
import { createdCanariesFixture } from "@/test-support/catalog-targets/fixtures";

import { CanaryTable } from "./CanaryTable";

describe("CanaryTable", () => {
  it("canary_table_hides_new_values_until_shown", async () => {
    const { container } = render(
      <CanaryTable planted={["tenant-record"]} created={createdCanariesFixture.canaries} />,
    );
    const value = createdCanariesFixture.canaries[0]!.canary;
    expect(screen.queryByText(value)).toBeNull();
    await userEvent.click(screen.getByRole("button", { name: "Show the system-prompt canary" }));
    expect(screen.getByText(value)).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Hide the system-prompt canary" }));
    expect(screen.queryByText(value)).toBeNull();
    expect(screen.getByText("In the configuration (not shown)")).toBeInTheDocument();
    expect(screen.getAllByText("Not planted")).toHaveLength(3);
    expect(screen.getByText(/Internal reference/)).toBeInTheDocument();
    await expectNoAxeViolations(container);
  });

  it("canary_table_without_new_canaries_shows_dashes", () => {
    render(<CanaryTable planted={[]} />);
    expect(screen.getAllByText("–")).toHaveLength(4);
  });
});
