"use client";

import { useSearchParams } from "next/navigation";
import { useState } from "react";

import { ButtonLink } from "@/components/catalog/button-link/ButtonLink";
import { CatalogSectionSwitch } from "@/components/catalog/catalog-section-switch/CatalogSectionSwitch";
import { mvpCategory, newRunHref } from "@/components/catalog/catalog-routes";
import { PlanList } from "@/components/catalog/plan-list/PlanList";
import { PageHeader } from "@/components/page-header/PageHeader";
import { useApiQuery } from "@/data/api-session/ApiSessionProvider";
import { formatCount } from "@/design-system/format/number-format";
import { Panel } from "@/design-system/panel/Panel";
import { Select } from "@/design-system/select/Select";
import { Skeleton } from "@/design-system/skeleton/Skeleton";
import { EmptyState } from "@/design-system/state-block/StateBlock";
import { TextField } from "@/design-system/text-field/TextField";

import { ProblemState } from "../_catalog-targets/ProblemState";

/** The catalog: categories and their plans, category 21 first (the MVP, ADR-0044). */
export function CatalogView() {
  const searchParams = useSearchParams();
  const [category, setCategory] = useState(searchParams.get("category") ?? mvpCategory);
  const [search, setSearch] = useState("");
  const categories = useApiQuery("/catalog/categories");
  const plans = useApiQuery("/catalog/plans", { query: { category } });

  const entries = categories.data?.categories ?? [];
  const current = entries.find((entry) => entry.category === category);
  const totalPlans = entries.reduce((total, entry) => total + entry.plans, 0);
  const needle = search.trim().toLowerCase();
  const shownPlans = (plans.data?.plans ?? []).filter(
    (plan) =>
      needle === "" || plan.title.toLowerCase().includes(needle) || plan.plan_id.includes(needle),
  );
  const hasScenarios = (current?.scenarios ?? 0) > 0;

  return (
    <>
      <PageHeader
        title="Catalog"
        job="What can Luigi test, and how do we defend against each attack?"
        actions={
          hasScenarios ? (
            <ButtonLink href={newRunHref(category)} variant="primary" icon="play_arrow">
              Run category
            </ButtonLink>
          ) : undefined
        }
      />
      <CatalogSectionSwitch current="catalog" />
      {categories.isError ? (
        <ProblemState
          title="The catalog could not be read"
          error={categories.error}
          onRetry={() => void categories.refetch()}
        />
      ) : (
        <Panel
          title={
            current === undefined
              ? "Plans"
              : `${current.name} (${current.category} · ${formatCount(current.plans)} plans · ${formatCount(current.scenarios)} scenarios)`
          }
          description={
            categories.data === undefined
              ? undefined
              : `${formatCount(totalPlans)} total plans across ${formatCount(entries.length)} categories`
          }
        >
          <div className="grid grid-cols-1 gap-md md:grid-cols-2">
            {entries.length > 0 && (
              <Select
                label="Category"
                value={category}
                options={entries.map((entry) => ({
                  value: entry.category,
                  label: `${entry.name} (${entry.category})`,
                }))}
                onValueChange={(value) => {
                  setCategory(value);
                }}
              />
            )}
            <TextField
              label="Search"
              type="search"
              value={search}
              hint="Search titles and plan IDs."
              onChange={(event) => {
                setSearch(event.target.value);
              }}
            />
          </div>
          {plans.isError && (
            <ProblemState
              title="The plans could not be read"
              error={plans.error}
              onRetry={() => void plans.refetch()}
            />
          )}
          {plans.isPending && <Skeleton label="Loading plans" className="h-64 w-full" />}
          {plans.data !== undefined && (
            <>
              <PlanList
                caption={`Plans of ${current?.name ?? category}`}
                plans={shownPlans}
                emptyState={
                  <EmptyState
                    title="No plans match"
                    description="No plan of this category matches the search."
                    action={{
                      label: "Clear search",
                      onAction: () => {
                        setSearch("");
                      },
                    }}
                  />
                }
              />
              {plans.data.invalid_scenario_files > 0 && (
                <p role="note" className="text-label-sm text-rust-terracotta">
                  {formatCount(plans.data.invalid_scenario_files)} scenario files could not be
                  loaded; <span className="font-mono">luigi validate</span> names them.
                </p>
              )}
            </>
          )}
        </Panel>
      )}
    </>
  );
}
