import {
  fullPlanId,
  livePlanHref,
  newRunHref,
  planHref,
  planSlug,
  scenarioHref,
  targetHref,
} from "./catalog-routes";

describe("catalog routes", () => {
  it("catalog_routes_put_ids_in_the_query_string", () => {
    expect(planHref("21-ai-ml-llm", "01-direct")).toBe(
      "/catalog/plan/?category=21-ai-ml-llm&plan=01-direct",
    );
    expect(planHref("21-ai-ml-llm", "21-ai-ml-llm/01-direct")).toBe(
      "/catalog/plan/?category=21-ai-ml-llm&plan=01-direct",
    );
    expect(scenarioHref("a b")).toBe("/catalog/scenario/?id=a+b");
    expect(newRunHref("21-ai-ml-llm")).toBe("/runs/new/?category=21-ai-ml-llm");
    expect(newRunHref("21-ai-ml-llm", "01")).toBe("/runs/new/?category=21-ai-ml-llm&plan=01");
    expect(targetHref("bot")).toBe("/targets/target/?id=bot");
    expect(livePlanHref("bot")).toBe("/targets/live/?target=bot");
  });

  it("plan_ids_when_full_or_slug_give_the_slug_and_the_full_id", () => {
    expect(planSlug("21-ai-ml-llm", "21-ai-ml-llm/01-direct")).toBe("01-direct");
    expect(planSlug("21-ai-ml-llm", "01-direct")).toBe("01-direct");
    expect(fullPlanId("21-ai-ml-llm", "01-direct")).toBe("21-ai-ml-llm/01-direct");
    expect(fullPlanId("21-ai-ml-llm", "21-ai-ml-llm/01-direct")).toBe("21-ai-ml-llm/01-direct");
  });
});
