import { isValidElement, type ReactElement } from "react";

import RootLayout, { metadata, viewport } from "./layout";

describe("RootLayout", () => {
  it("root_layout_is_english_dark_and_wraps_children_in_the_shell", () => {
    const tree = RootLayout({ children: <p>page</p> }) as ReactElement<{
      lang: string;
      className: string;
      children: ReactElement<{ className: string }>;
    }>;
    expect(tree.props.lang).toBe("en");
    expect(tree.props.className).toBe("dark");
    expect(isValidElement(tree.props.children)).toBe(true);
    expect(tree.props.children.props.className).toContain("bg-surface");
  });

  it("root_layout_metadata_names_the_app", () => {
    expect(metadata.title).toBe("Luigi");
    expect(viewport.colorScheme).toBe("dark");
  });
});
