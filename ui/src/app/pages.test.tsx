import { render, screen } from "@testing-library/react";
import type { ComponentType } from "react";

import CatalogPage from "./catalog/page";
import FindingsPage from "./findings/page";
import HelpPage from "./help/page";
import NotFoundPage from "./not-found";
import OverviewPage from "./page";
import ReportsPage from "./reports/page";
import RunsPage from "./runs/page";
import SettingsPage from "./settings/page";
import StatsPage from "./stats/page";
import TargetsPage from "./targets/page";

describe("shell pages", () => {
  it.each<[string, ComponentType]>([
    ["Overview", OverviewPage],
    ["Runs", RunsPage],
    ["Results", StatsPage],
    ["Findings", FindingsPage],
    ["Catalog", CatalogPage],
    ["Targets", TargetsPage],
    ["Reports", ReportsPage],
    ["Help and glossary", HelpPage],
    ["Settings", SettingsPage],
  ])("page_%s_is_a_titled_placeholder_without_data", (title, Page) => {
    render(<Page />);
    expect(screen.getByRole("heading", { level: 1, name: title })).toBeInTheDocument();
    expect(
      screen.getByRole("heading", { level: 2, name: "This page is not built yet" }),
    ).toBeInTheDocument();
    expect(screen.queryByRole("table")).toBeNull();
  });

  it("not_found_page_explains_and_links_to_overview", () => {
    render(<NotFoundPage />);
    expect(screen.getByRole("alert")).toHaveTextContent("Page not found");
    expect(screen.getByRole("link", { name: "Go to Overview" })).toHaveAttribute("href", "/");
  });
});
