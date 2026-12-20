import { render, screen, within } from "@testing-library/react";

import { expectNoAxeViolations } from "@/test-support/axe";
import { attemptDetail, attemptIds, attemptPage } from "@/test-support/runs-fixtures";

import { AttemptsTable } from "./AttemptsTable";
import { RetryChain } from "./RetryChain";

describe("AttemptsTable and RetryChain", () => {
  it("lists_attempts_with_outcome_try_and_links", async () => {
    const { container, rerender } = render(
      <AttemptsTable attempts={attemptPage.attempts} emptyState={<p>No attempts match</p>} />,
    );
    const rows = within(screen.getByRole("table", { name: "Attempts" })).getAllByRole("row");
    expect(rows[1]).toHaveTextContent("Got through");
    expect(rows[1]).toHaveTextContent("1,184 / 312");
    expect(rows[3]).toHaveTextContent("Unfinished");
    expect(rows[3]).toHaveTextContent("benign control");
    expect(rows[3]).toHaveTextContent("superseded");
    expect(rows[3]).toHaveTextContent("1.4 s");
    expect(
      within(rows[1]!).getByRole("link", {
        name: new RegExp(`Open.*attempt ${attemptIds.first}`),
      }),
    ).toHaveAttribute("href", `/runs/attempt?id=${attemptIds.first}`);
    await expectNoAxeViolations(container);
    rerender(<AttemptsTable attempts={[]} emptyState={<p>No attempts match</p>} />);
    expect(screen.getByText("No attempts match")).toBeInTheDocument();
  });

  it("retry_chain_marks_the_current_try_and_superseded_ones", async () => {
    const { container, rerender } = render(
      <RetryChain chain={attemptDetail.retry_chain} currentAttemptId={attemptIds.first} />,
    );
    const items = screen.getAllByRole("listitem");
    expect(items[0]).toHaveTextContent("Error");
    expect(items[0]).toHaveTextContent("superseded");
    expect(items[1]).toHaveTextContent("Unfinished");
    expect(items[2]).toHaveAttribute("aria-current", "step");
    expect(items[2]).toHaveTextContent("Try 3 · this attempt");
    expect(screen.getByRole("link", { name: attemptIds.third })).toBeInTheDocument();
    await expectNoAxeViolations(container);
    rerender(
      <RetryChain chain={[attemptDetail.retry_chain[2]!]} currentAttemptId={attemptIds.first} />,
    );
    expect(screen.getByText(/was not retried/)).toBeInTheDocument();
  });
});
