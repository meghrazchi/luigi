import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { expectNoAxeViolations } from "@/test-support/axe";

import { EmptyState, ErrorState, NoPermissionState } from "./StateBlock";

describe("EmptyState", () => {
  it("empty_state_on_a_page_has_an_h1_and_one_action", async () => {
    const onAction = vi.fn();
    const { container } = render(
      <EmptyState
        placement="page"
        title="No runs yet"
        description="A run tests your defenses."
        action={{ label: "Run the demo", onAction }}
      />,
    );
    expect(screen.getByRole("heading", { level: 1, name: "No runs yet" })).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Run the demo" }));
    expect(onAction).toHaveBeenCalledOnce();
    await expectNoAxeViolations(container);
  });

  it("empty_state_in_a_card_without_action_has_an_h2", () => {
    render(
      <EmptyState title="No findings" description="Nothing got through." icon="check_circle" />,
    );
    expect(screen.getByRole("heading", { level: 2, name: "No findings" })).toBeInTheDocument();
    expect(screen.queryByRole("button")).toBeNull();
  });
});

describe("ErrorState", () => {
  it("error_state_with_retry_is_an_alert_and_retries", async () => {
    const onRetry = vi.fn();
    render(
      <ErrorState
        title="Luigi can't use its database"
        reason="The schema is at an older version."
        fix="Apply migrations in System health."
        onRetry={onRetry}
      />,
    );
    expect(screen.getByRole("alert")).toHaveTextContent("How to fix: Apply migrations");
    await userEvent.click(screen.getByRole("button", { name: /Try again/ }));
    expect(onRetry).toHaveBeenCalledOnce();
  });

  it("error_state_on_a_page_without_retry_has_no_button", () => {
    render(
      <ErrorState
        placement="page"
        title="Unknown run"
        reason="No run with this ID is stored."
        fix="See all runs."
      />,
    );
    expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent("Unknown run");
    expect(screen.queryByRole("button")).toBeNull();
  });
});

describe("NoPermissionState", () => {
  it("no_permission_state_names_the_role", async () => {
    const { container } = render(
      <NoPermissionState
        requiredRole="analyst"
        capability="see full transcripts"
        placement="page"
      />,
    );
    expect(screen.getByText(/role to see full transcripts\. Ask an admin\./)).toBeInTheDocument();
    expect(screen.getByText("analyst")).toBeInTheDocument();
    await expectNoAxeViolations(container);
  });

  it("no_permission_state_defaults_to_a_card", () => {
    render(<NoPermissionState requiredRole="runner" capability="start runs" />);
    expect(screen.getByRole("heading", { level: 2 })).toHaveTextContent("You don't have access");
  });
});
