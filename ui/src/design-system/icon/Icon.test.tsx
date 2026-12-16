import { render } from "@testing-library/react";

import { Icon } from "./Icon";

describe("Icon", () => {
  it("icon_rendered_is_hidden_from_assistive_technology", () => {
    const { container } = render(<Icon name="search" className="text-title-md" />);
    const icon = container.querySelector("span");
    expect(icon).toHaveAttribute("aria-hidden", "true");
    expect(icon).toHaveClass("material-symbols-outlined", "text-title-md");
    expect(icon).toHaveTextContent("search");
  });
});
