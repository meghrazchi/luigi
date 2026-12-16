import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { renderWithProviders } from "@/test-support/render";

import { UserMenu } from "./UserMenu";

describe("UserMenu", () => {
  it("user_menu_opens_with_roles_time_zone_and_settings", async () => {
    renderWithProviders(
      <UserMenu displayName="Local user" roles={["all roles"]} timeZone="Europe/Berlin" />,
    );
    const trigger = screen.getByRole("button", { name: "User menu: Local user" });
    expect(trigger).toHaveTextContent("L");
    await userEvent.click(trigger);
    expect(await screen.findByText("Time zone: Europe/Berlin")).toBeInTheDocument();
    expect(screen.getByText("all roles")).toBeInTheDocument();
    expect(screen.getByRole("menuitem", { name: "Settings" })).toHaveAttribute(
      "href",
      expect.stringMatching(/^\/settings\/?$/),
    );
  });

  it("user_menu_with_blank_name_shows_a_question_mark", () => {
    renderWithProviders(<UserMenu displayName="  " roles={[]} timeZone="UTC" />);
    expect(screen.getByRole("button", { name: /User menu/ })).toHaveTextContent("?");
  });
});
