import { render, screen } from "@testing-library/react";

import { expectNoAxeViolations } from "@/test-support/axe";

import { CatalogSectionSwitch } from "./CatalogSectionSwitch";

describe("CatalogSectionSwitch", () => {
  it("section_switch_marks_the_current_section", async () => {
    const { container } = render(<CatalogSectionSwitch current="targets" />);
    expect(screen.getByRole("link", { name: "Targets" })).toHaveAttribute("aria-current", "page");
    expect(screen.getByRole("link", { name: "Catalog" })).toHaveAttribute(
      "href",
      expect.stringMatching(/^\/catalog\/?$/),
    );
    expect(screen.getByRole("link", { name: "Catalog" })).not.toHaveAttribute("aria-current");
    await expectNoAxeViolations(container);
  });
});
