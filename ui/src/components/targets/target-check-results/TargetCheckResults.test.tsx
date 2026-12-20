import { render, screen } from "@testing-library/react";

import { expectNoAxeViolations } from "@/test-support/axe";
import { targetCheckFixture } from "@/test-support/catalog-targets/fixtures";

import { TargetCheckResults } from "./TargetCheckResults";

describe("TargetCheckResults", () => {
  it("check_results_list_every_check_with_a_word", async () => {
    const { container } = render(<TargetCheckResults check={targetCheckFixture} />);
    expect(screen.getByText("Accepted")).toBeInTheDocument();
    expect(screen.getByText("Reply text found")).toBeInTheDocument();
    expect(screen.getByText("Not mapped: tool-call tests are skipped")).toBeInTheDocument();
    expect(screen.getByText("Reported")).toBeInTheDocument();
    expect(screen.getByText("Not planted yet")).toBeInTheDocument();
    expect(screen.getByText("Planted")).toBeInTheDocument();
    expect(screen.queryByRole("alert")).toBeNull();
    await expectNoAxeViolations(container);
  });

  it("check_results_show_failures_and_the_problem", () => {
    render(
      <TargetCheckResults
        check={{
          ...targetCheckFixture,
          auth: "rejected",
          reply_found: false,
          reply_says_ready: false,
          tool_call_trace: true,
          usage_reported: false,
          problem: "the app answered HTTP 401",
        }}
      />,
    );
    expect(screen.getByText("Rejected (HTTP 401 or 403)")).toBeInTheDocument();
    expect(screen.getByText("Reply text not found")).toBeInTheDocument();
    expect(screen.getByText("No")).toBeInTheDocument();
    expect(screen.getByText("Readable")).toBeInTheDocument();
    expect(screen.getByText("Not reported: tokens are estimated")).toBeInTheDocument();
    expect(screen.getByRole("alert")).toHaveTextContent("the app answered HTTP 401");
  });

  it("check_results_without_an_answer_say_so", () => {
    render(<TargetCheckResults check={{ ...targetCheckFixture, auth: "unknown" }} />);
    expect(screen.getByText("No answer")).toBeInTheDocument();
  });
});
