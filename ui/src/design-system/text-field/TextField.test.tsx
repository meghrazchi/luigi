import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { expectNoAxeViolations } from "@/test-support/axe";

import { TextField } from "./TextField";

describe("TextField", () => {
  it("text_field_is_labelled_and_described_by_its_hint", async () => {
    const onChange = vi.fn();
    const { container } = render(
      <TextField
        label="Run ID"
        hint="26 characters, such as 01M9WJBPPS7G00000000000000"
        monospace
        onChange={onChange}
      />,
    );
    const input = screen.getByRole("textbox", { name: "Run ID" });
    expect(input).toHaveAccessibleDescription(/26 characters/);
    expect(input).toHaveClass("font-mono");
    expect(input).not.toHaveAttribute("aria-invalid");
    await userEvent.type(input, "01M9");
    expect(onChange).toHaveBeenCalled();
    await expectNoAxeViolations(container);
  });

  it("text_field_with_error_is_invalid_and_describes_the_error", () => {
    render(<TextField label="JSONPath" error="Start it with $, such as $.reply.text." />);
    const input = screen.getByRole("textbox", { name: "JSONPath" });
    expect(input).toHaveAttribute("aria-invalid", "true");
    expect(input).toHaveAccessibleDescription("Start it with $, such as $.reply.text.");
    expect(input).toHaveClass("border-crimson-alert", "text-body-md");
  });

  it("text_field_without_hint_or_error_has_no_description", () => {
    render(<TextField label="Name" />);
    expect(screen.getByRole("textbox", { name: "Name" })).not.toHaveAttribute("aria-describedby");
  });
});
