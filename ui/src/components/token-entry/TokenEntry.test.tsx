import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { expectNoAxeViolations } from "@/test-support/axe";

import { defaultTokenFilePath, TokenEntry } from "./TokenEntry";

describe("TokenEntry", () => {
  it("token_entry_explains_where_the_token_is_and_sends_it", async () => {
    const onConnect = vi.fn();
    const { container } = render(<TokenEntry onConnect={onConnect} />);
    expect(screen.getByRole("heading", { level: 1, name: "Connect to Luigi" })).toBeInTheDocument();
    expect(screen.getByText(defaultTokenFilePath)).toBeInTheDocument();
    const field = screen.getByLabelText("API token");
    expect(field).toHaveAttribute("type", "password");
    expect(field).toHaveAttribute("autocomplete", "off");
    expect(field).toHaveAccessibleDescription(
      "Kept in this tab's session storage only: closing the tab forgets it.",
    );
    expect(screen.queryByRole("status")).not.toBeInTheDocument();
    await userEvent.type(field, "  secret-token ");
    await userEvent.click(screen.getByRole("button", { name: "Connect" }));
    expect(onConnect).toHaveBeenCalledExactlyOnceWith("  secret-token ");
    await expectNoAxeViolations(container);
  });

  it("token_entry_empty_submit_asks_for_the_token_without_sending", async () => {
    const onConnect = vi.fn();
    render(<TokenEntry onConnect={onConnect} />);
    await userEvent.click(screen.getByRole("button", { name: "Connect" }));
    expect(onConnect).not.toHaveBeenCalled();
    const field = screen.getByLabelText("API token");
    expect(field).toHaveAttribute("aria-invalid", "true");
    expect(screen.getByText("Paste the token from the token file.")).toBeInTheDocument();
    await userEvent.type(field, "token{Enter}");
    expect(onConnect).toHaveBeenCalledExactlyOnceWith("token");
    expect(screen.queryByText("Paste the token from the token file.")).not.toBeInTheDocument();
  });

  it("token_entry_rejected_shows_why_and_the_error", async () => {
    const { container } = render(
      <TokenEntry
        onConnect={vi.fn()}
        wasRejected
        error="Luigi did not accept this token."
        checking
      />,
    );
    expect(screen.getByRole("status")).toHaveTextContent("Luigi no longer accepts the token");
    expect(screen.getByLabelText("API token")).toHaveAccessibleDescription(
      /Luigi did not accept this token\./,
    );
    expect(screen.getByRole("button", { name: "Connect" })).toHaveAttribute("aria-busy", "true");
    await expectNoAxeViolations(container);
  });
});
