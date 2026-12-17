/**
 * The addresses of the catalog, target and run pages. Detail pages read their IDs from the query
 * string (static export), so every link goes through these builders.
 */

function withQuery(path: string, values: Record<string, string>): string {
  return `${path}?${new URLSearchParams(values).toString()}`;
}

/**
 * The plan's own slug: the API's plan ID is `category/plan`, so the category prefix is dropped
 * when present.
 */
export function planSlug(category: string, plan: string): string {
  const prefix = `${category}/`;
  return plan.startsWith(prefix) ? plan.slice(prefix.length) : plan;
}

/** The full `category/plan` ID of a plan, as the knowledge base path and runs name it. */
export function fullPlanId(category: string, plan: string): string {
  return `${category}/${planSlug(category, plan)}`;
}

/** The plan detail page. `plan` may be the slug or the API's full plan ID. */
export function planHref(category: string, plan: string): string {
  return withQuery("/catalog/plan/", { category, plan: planSlug(category, plan) });
}

/** The scenario detail page. */
export function scenarioHref(scenario: string): string {
  return withQuery("/catalog/scenario/", { id: scenario });
}

/** The sandbox New run page, prefilled with a category and, when given, one plan. */
export function newRunHref(category: string, plan?: string): string {
  return withQuery("/runs/new/", plan === undefined ? { category } : { category, plan });
}

/** A live target's detail page: check, canaries, budget and limits. */
export function targetHref(target: string): string {
  return withQuery("/targets/target/", { id: target });
}

/** The live run plan and confirmation page of a target. */
export function livePlanHref(target: string): string {
  return withQuery("/targets/live/", { target });
}

/** The category the MVP is about (ADR-0044). */
export const mvpCategory = "21-ai-ml-llm";
