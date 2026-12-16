import { render, screen } from "@testing-library/react";

import { Chip } from "./Chip";

describe("Chip", () => {
  it("chip_default_is_a_neutral_pill", () => {
    render(<Chip>Sandbox · Local</Chip>);
    expect(screen.getByText("Sandbox · Local")).toHaveClass("rounded-full", "bg-surface-container");
  });

  it("chip_tag_with_icon_and_tone_shows_both", () => {
    render(
      <Chip tone="attention" shape="tag" icon="shield" title="ControlFailed">
        Got through
      </Chip>,
    );
    const chip = screen.getByText("Got through");
    expect(chip).toHaveClass("rounded-sm", "bg-rust-terracotta/20");
    expect(chip).toHaveAttribute("title", "ControlFailed");
    expect(chip.querySelector(".material-symbols-outlined")).toHaveTextContent("shield");
  });
});
