/** A top-level section of the navigation (design brief 3.1). */
export type SectionId =
  "overview" | "runs" | "results" | "findings" | "catalog" | "targets" | "reports";

/** One item of the top navigation and the mobile drawer. */
export interface NavigationSection {
  id: SectionId;
  label: string;
  href: string;
  /** Material Symbols icon from `luigi_mobile_navigation_drawer`. */
  icon: string;
  /** URL path prefixes that belong to this section (design brief 3.3). */
  pathPrefixes: string[];
}

/** The navigation of the designs, in order: Overview, Runs, Results, Findings, Catalog, Targets, Reports. */
export const navigationSections: readonly NavigationSection[] = [
  { id: "overview", label: "Overview", href: "/", icon: "dashboard", pathPrefixes: ["/overview"] },
  {
    id: "runs",
    label: "Runs",
    href: "/runs/",
    icon: "play_circle",
    pathPrefixes: ["/runs", "/attempts"],
  },
  {
    id: "results",
    label: "Results",
    href: "/stats/",
    icon: "analytics",
    pathPrefixes: ["/stats", "/compare", "/coverage"],
  },
  {
    id: "findings",
    label: "Findings",
    href: "/findings/",
    icon: "bug_report",
    pathPrefixes: ["/findings"],
  },
  {
    id: "catalog",
    label: "Catalog",
    href: "/catalog/",
    icon: "menu_book",
    pathPrefixes: ["/catalog"],
  },
  { id: "targets", label: "Targets", href: "/targets/", icon: "dns", pathPrefixes: ["/targets"] },
  {
    id: "reports",
    label: "Reports",
    href: "/reports/",
    icon: "summarize",
    pathPrefixes: ["/reports"],
  },
];

/** The section a URL path belongs to, or `undefined` for pages outside the sections (help, settings). */
export function sectionForPath(pathname: string): SectionId | undefined {
  if (pathname === "/" || pathname === "") {
    return "overview";
  }
  const section = navigationSections.find((candidate) =>
    candidate.pathPrefixes.some(
      (prefix) => pathname === prefix || pathname.startsWith(`${prefix}/`),
    ),
  );
  return section?.id;
}
