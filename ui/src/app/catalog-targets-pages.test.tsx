import { screen } from "@testing-library/react";
import type { ComponentType } from "react";

import { renderPageWithApi } from "@/test-support/catalog-targets/render-page";

import CatalogPage from "./catalog/page";
import PlanDetailPage from "./catalog/plan/page";
import ScenarioDetailPage from "./catalog/scenario/page";
import TargetsPage from "./targets/page";
import LivePlanPage from "./targets/live/page";
import AddTargetPage from "./targets/new/page";
import TargetDetailPage from "./targets/target/page";

// The lazily loaded modules are imported up front, so a test waits on its data, never on module
// loading, whose time depends on the machine's load.
import "./catalog/CatalogView";
import "./catalog/plan/PlanDetailView";
import "./catalog/scenario/ScenarioDetailView";
import "./targets/TargetsView";
import "./targets/live/LivePlanView";
import "./targets/new/AddTargetView";
import "./targets/target/TargetDetailView";

vi.mock("next/navigation", () => ({
  useSearchParams: () => new URLSearchParams(""),
  useRouter: () => ({ push: vi.fn() }),
}));

describe("catalog and target pages", () => {
  it.each<[string, ComponentType]>([
    ["Catalog", CatalogPage],
    ["No plan chosen", PlanDetailPage],
    ["No scenario chosen", ScenarioDetailPage],
    ["Targets", TargetsPage],
    ["Add app target", AddTargetPage],
    ["No target chosen", TargetDetailPage],
    ["No target chosen", LivePlanPage],
  ])("page_%s_loads_its_view_on_demand", async (heading, Page) => {
    renderPageWithApi(<Page />, {});
    expect(await screen.findByRole("heading", { level: 1, name: heading })).toBeInTheDocument();
  });
});
