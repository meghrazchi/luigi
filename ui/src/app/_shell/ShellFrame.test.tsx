import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { storeSessionToken } from "@/data/api-session/session-token";
import { renderWithProviders } from "@/test-support/render";

import { Providers } from "./Providers";
import { ShellFrame } from "./ShellFrame";

const push = vi.hoisted(() => vi.fn());
vi.mock("next/navigation", () => ({
  usePathname: () => "/findings/",
  useRouter: () => ({ push }),
}));

describe("ShellFrame", () => {
  it("shell_frame_marks_the_section_of_the_path_and_navigates_with_the_router", async () => {
    storeSessionToken("token");
    renderWithProviders(
      <Providers>
        <ShellFrame>
          <h1>Findings</h1>
        </ShellFrame>
      </Providers>,
    );
    const navigation = screen.getByRole("navigation", { name: "Primary navigation" });
    expect(within(navigation).getByRole("link", { name: "Findings" })).toHaveAttribute(
      "aria-current",
      "page",
    );
    expect(screen.getByText("Sandbox · Local")).toBeInTheDocument();
    expect(screen.getByRole("heading", { level: 1, name: "Findings" })).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Search (Ctrl+K)" }));
    await userEvent.click(await screen.findByRole("option", { name: /Go to Catalog/ }));
    expect(push).toHaveBeenCalledWith("/catalog/");
  });

  it("shell_frame_without_a_token_asks_for_it_inside_the_shell", () => {
    renderWithProviders(
      <Providers>
        <ShellFrame>
          <h1>Findings</h1>
        </ShellFrame>
      </Providers>,
    );
    expect(screen.getByRole("navigation", { name: "Primary navigation" })).toBeInTheDocument();
    expect(screen.getByRole("heading", { level: 1, name: "Connect to Luigi" })).toBeInTheDocument();
    expect(screen.queryByRole("heading", { level: 1, name: "Findings" })).toBeNull();
  });
});
