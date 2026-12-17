import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { expectNoAxeViolations } from "@/test-support/axe";
import { enterText } from "@/test-support/enter-text";
import { categoriesFixture, lowPlan, plansFixture } from "@/test-support/catalog-targets/fixtures";
import { renderPageWithApi } from "@/test-support/catalog-targets/render-page";

import { CatalogView } from "./CatalogView";

const navigation = vi.hoisted(() => ({ search: "", push: vi.fn() }));
vi.mock("next/navigation", () => ({
  useSearchParams: () => new URLSearchParams(navigation.search),
  useRouter: () => ({ push: navigation.push }),
}));

const unavailable = {
  status: 503,
  body: {
    type: "urn:luigi:problem:unavailable",
    title: "Unavailable",
    status: 503,
    detail: "the catalog is not loaded",
    hint: "run luigi doctor",
  },
};

describe("Catalog page", () => {
  beforeEach(() => {
    navigation.search = "";
  });

  it("catalog_lists_the_mvp_category_plans_and_filters_them", async () => {
    const { container } = renderPageWithApi(<CatalogView />, {
      "GET /catalog/categories": { body: categoriesFixture },
      "GET /catalog/plans?category=21-ai-ml-llm": {
        body: { ...plansFixture, invalid_scenario_files: 2 },
      },
      "GET /catalog/plans?category=01-memory-corruption": {
        body: { invalid_scenario_files: 0, plans: [lowPlan] },
      },
    });
    expect(screen.getByRole("heading", { level: 1, name: "Catalog" })).toBeInTheDocument();
    const table = await screen.findByRole("table", { name: "Plans of AI, ML and LLM systems" });
    expect(within(table).getAllByRole("row")).toHaveLength(4);
    expect(
      screen.getByRole("heading", {
        name: "AI, ML and LLM systems (21-ai-ml-llm · 31 plans · 24 scenarios)",
      }),
    ).toBeInTheDocument();
    expect(screen.getByText("45 total plans across 2 categories")).toBeInTheDocument();
    expect(screen.getByText(/2 scenario files could not be loaded/)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Run category" })).toBeInTheDocument();
    await expectNoAxeViolations(container);

    await enterText(screen.getByLabelText("Search"), "leakage");
    expect(within(table).getAllByRole("row")).toHaveLength(2);
    await userEvent.clear(screen.getByLabelText("Search"));
    await enterText(screen.getByLabelText("Search"), "nothing-like-this");
    expect(screen.getByRole("heading", { name: "No plans match" })).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Clear search" }));
    expect(screen.getByLabelText("Search")).toHaveValue("");

    await userEvent.click(screen.getByRole("combobox", { name: "Category" }));
    await userEvent.click(
      await screen.findByRole("option", { name: "Memory corruption (01-memory-corruption)" }),
    );
    expect(
      await screen.findByRole("table", { name: "Plans of Memory corruption" }),
    ).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "Run category" })).toBeNull();
  });

  it("catalog_reads_the_category_from_the_address_and_shows_errors", async () => {
    navigation.search = "category=99-unknown";
    renderPageWithApi(<CatalogView />, {
      "GET /catalog/categories": { body: categoriesFixture },
      "GET /catalog/plans?category=99-unknown": unavailable,
    });
    expect(
      await screen.findByRole("heading", { name: "The plans could not be read" }),
    ).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Plans" })).toBeInTheDocument();
  });

  it("catalog_without_categories_offers_a_retry", async () => {
    const { calls } = renderPageWithApi(<CatalogView />, {
      "GET /catalog/categories": unavailable,
    });
    expect(
      await screen.findByRole("heading", { name: "The catalog could not be read" }),
    ).toBeInTheDocument();
    expect(screen.getByText("How to fix: run luigi doctor")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Try again" }));
    await waitFor(() => {
      expect(calls.filter((call) => call.key === "GET /catalog/categories")).toHaveLength(2);
    });
  });

  it("catalog_retries_the_plans", async () => {
    const { calls } = renderPageWithApi(<CatalogView />, {
      "GET /catalog/categories": { body: { categories: [], invalid_scenario_files: 0 } },
      "GET /catalog/plans?category=21-ai-ml-llm": [unavailable, { body: plansFixture }],
    });
    await userEvent.click(await screen.findByRole("button", { name: "Try again" }));
    expect(await screen.findByRole("table", { name: "Plans of 21-ai-ml-llm" })).toBeInTheDocument();
    expect(calls.map((call) => call.key)).toContain("GET /catalog/plans?category=21-ai-ml-llm");
    expect(screen.queryByRole("combobox", { name: "Category" })).toBeNull();
  });
});
