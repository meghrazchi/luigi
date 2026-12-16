import { navigationSections, sectionForPath } from "./navigation";

describe("navigation", () => {
  it("navigation_sections_follow_the_design_order", () => {
    expect(navigationSections.map((section) => section.label)).toStrictEqual([
      "Overview",
      "Runs",
      "Results",
      "Findings",
      "Catalog",
      "Targets",
      "Reports",
    ]);
  });

  it.each([
    ["/", "overview"],
    ["", "overview"],
    ["/overview/", "overview"],
    ["/runs/", "runs"],
    ["/runs/01M9WJBPPS7G00000000000000/summary/", "runs"],
    ["/attempts/01M9/", "runs"],
    ["/stats/", "results"],
    ["/compare/", "results"],
    ["/coverage", "results"],
    ["/findings/", "findings"],
    ["/catalog/21-ai-ml-llm/", "catalog"],
    ["/targets/new/", "targets"],
    ["/reports/", "reports"],
  ])("section_for_path_%s_is_%s", (pathname, sectionId) => {
    expect(sectionForPath(pathname)).toBe(sectionId);
  });

  it("section_for_path_outside_the_sections_is_undefined", () => {
    expect(sectionForPath("/help/")).toBeUndefined();
    expect(sectionForPath("/runsabc")).toBeUndefined();
  });
});
