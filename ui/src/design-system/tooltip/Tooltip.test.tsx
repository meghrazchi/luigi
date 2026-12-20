import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { Tooltip, TooltipProvider } from "./Tooltip";

describe("Tooltip", () => {
  it("tooltip_on_keyboard_focus_shows_its_content", async () => {
    render(
      <TooltipProvider>
        <Tooltip content="Lower is better" side="bottom">
          <button type="button">ASR help</button>
        </Tooltip>
      </TooltipProvider>,
    );
    await userEvent.tab();
    expect(await screen.findByRole("tooltip")).toHaveTextContent("Lower is better");
  });
});
