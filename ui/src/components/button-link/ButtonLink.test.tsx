import { render, screen } from "@testing-library/react";

import { expectNoAxeViolations } from "@/test-support/axe";

import { ButtonLink } from "./ButtonLink";

describe("ButtonLink", () => {
  it("button_link_is_a_link_with_the_button_look", async () => {
    const { container } = render(
      <>
        <ButtonLink href="/targets/new/" variant="primary" icon="add">
          Add app
        </ButtonLink>
        <ButtonLink href="/targets/">Targets</ButtonLink>
        <ButtonLink href="/runs/" variant="ghost">
          Runs
        </ButtonLink>
      </>,
    );
    expect(screen.getByRole("link", { name: "Add app" }).className).toContain("bg-crisp-off-white");
    expect(screen.getByRole("link", { name: "Targets" }).className).toContain("border-outline");
    expect(screen.getByRole("link", { name: "Runs" }).className).toContain("text-telemetry-blue");
    await expectNoAxeViolations(container);
  });
});
