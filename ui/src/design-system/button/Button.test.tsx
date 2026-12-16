import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { expectNoAxeViolations } from "@/test-support/axe";

import { Button } from "./Button";

describe("Button", () => {
  it("button_clicked_calls_the_handler", async () => {
    const onClick = vi.fn();
    render(
      <Button variant="primary" onClick={onClick}>
        New run
      </Button>,
    );
    await userEvent.click(screen.getByRole("button", { name: "New run" }));
    expect(onClick).toHaveBeenCalledOnce();
  });

  it("button_with_icon_shows_the_icon_and_defaults_to_type_button", () => {
    render(
      <Button icon="download" size="lg" variant="accent">
        Export
      </Button>,
    );
    const button = screen.getByRole("button", { name: /Export/ });
    expect(button).toHaveAttribute("type", "button");
    expect(button).toHaveClass("h-10");
    expect(button.querySelector(".material-symbols-outlined")).toHaveTextContent("download");
  });

  it("button_loading_is_busy_and_disabled", async () => {
    const onClick = vi.fn();
    render(
      <Button loading onClick={onClick} icon="download">
        Saving
      </Button>,
    );
    const button = screen.getByRole("button", { name: /Saving/ });
    expect(button).toHaveAttribute("aria-busy", "true");
    expect(button).toBeDisabled();
    expect(button.querySelector(".material-symbols-outlined")).toHaveTextContent(
      "progress_activity",
    );
    await userEvent.click(button);
    expect(onClick).not.toHaveBeenCalled();
  });

  it("button_disabled_with_reason_describes_the_reason", async () => {
    const { container } = render(
      <Button variant="danger" disabled disabledReason="You need the runner role.">
        Abort
      </Button>,
    );
    expect(screen.getByRole("button", { name: "Abort" })).toHaveAccessibleDescription(
      "You need the runner role.",
    );
    await expectNoAxeViolations(container);
  });

  it("button_enabled_with_reason_hides_the_reason", () => {
    render(
      <Button variant="ghost" disabledReason="Not shown">
        Open
      </Button>,
    );
    expect(screen.queryByText("Not shown")).not.toBeInTheDocument();
  });
});
