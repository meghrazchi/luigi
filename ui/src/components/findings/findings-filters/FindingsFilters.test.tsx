import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { expectNoAxeViolations } from "@/test-support/axe";

import { FindingsFilters, type FindingsFiltersProps } from "./FindingsFilters";

function renderFilters(overrides: Partial<FindingsFiltersProps> = {}) {
  const props: FindingsFiltersProps = {
    severityCounts: { critical: 2, high: 9, medium: 14, low: 6 },
    severities: new Set(["high"]),
    onToggleSeverity: vi.fn(),
    onClearSeverities: vi.fn(),
    categories: ["21-ai-ml-llm", "22-other"],
    category: null,
    onCategoryChange: vi.fn(),
    mode: "sandbox",
    onModeChange: vi.fn(),
    triage: "open",
    onTriageChange: vi.fn(),
    locale: "en-GB",
    ...overrides,
  };
  return { props, ...render(<FindingsFilters {...props} />) };
}

describe("FindingsFilters", () => {
  it("filters_show_counts_and_report_every_change", async () => {
    const user = userEvent.setup();
    const { props, container } = renderFilters();
    expect(screen.getByRole("button", { name: "All (31)" })).toHaveAttribute(
      "aria-pressed",
      "false",
    );
    expect(screen.getByRole("button", { name: "High (9)" })).toHaveAttribute(
      "aria-pressed",
      "true",
    );
    await user.click(screen.getByRole("button", { name: "Critical (2)" }));
    expect(props.onToggleSeverity).toHaveBeenCalledWith("critical");
    await user.click(screen.getByRole("button", { name: "All (31)" }));
    expect(props.onClearSeverities).toHaveBeenCalled();
    await user.selectOptions(screen.getByRole("combobox", { name: "Category" }), "22-other");
    expect(props.onCategoryChange).toHaveBeenLastCalledWith("22-other");
    await user.click(screen.getByRole("button", { name: "Live" }));
    expect(props.onModeChange).toHaveBeenCalledWith("live");
    expect(screen.getByRole("combobox", { name: "State" })).toHaveValue("open");
    await user.selectOptions(screen.getByRole("combobox", { name: "State" }), "fixed");
    expect(props.onTriageChange).toHaveBeenLastCalledWith("fixed");
    await expectNoAxeViolations(container);
  });

  it("filters_clear_the_category_and_mark_all_when_nothing_is_selected", async () => {
    const user = userEvent.setup();
    const { props } = renderFilters({ severities: new Set(), category: "22-other", mode: "live" });
    expect(screen.getByRole("button", { name: "All (31)" })).toHaveAttribute(
      "aria-pressed",
      "true",
    );
    expect(screen.getByRole("button", { name: "Live" })).toHaveAttribute("aria-pressed", "true");
    await user.selectOptions(screen.getByRole("combobox", { name: "Category" }), "");
    expect(props.onCategoryChange).toHaveBeenLastCalledWith(null);
  });
});
