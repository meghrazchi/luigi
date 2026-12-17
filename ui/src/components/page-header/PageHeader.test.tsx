import { render, screen } from "@testing-library/react";

import { PageHeader } from "./PageHeader";

describe("PageHeader", () => {
  it("page_header_has_one_h1_the_job_and_actions", () => {
    render(
      <PageHeader
        title="Runs"
        job="Find any run."
        actions={<button type="button">New run</button>}
      />,
    );
    expect(screen.getByRole("heading", { level: 1, name: "Runs" })).toBeInTheDocument();
    expect(screen.getByText("Find any run.")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "New run" })).toBeInTheDocument();
  });

  it("page_header_without_actions_has_no_action_area", () => {
    const { container } = render(<PageHeader title="Runs" job="Find any run." />);
    expect(container.querySelectorAll("section > div")).toHaveLength(1);
  });
});
