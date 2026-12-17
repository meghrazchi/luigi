"use client";

import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { useState } from "react";

import { outcomePresentations } from "@/components/outcome-chip/OutcomeChip";
import { PageHeader } from "@/components/page-header/PageHeader";
import { AttemptsTable } from "@/components/runs/AttemptsTable";
import { FilterSelect } from "@/components/runs/FilterSelect";
import { runHref } from "@/components/runs/RunsTable";
import { SegmentedControl } from "@/components/runs/SegmentedControl";
import { outcomeOrder, shortId } from "@/components/runs/run-format";
import { useApiQuery } from "@/data/api-session/ApiSessionProvider";
import { Button } from "@/design-system/button/Button";
import { Icon } from "@/design-system/icon/Icon";
import { formatCount } from "@/design-system/format/number-format";
import { EmptyState } from "@/design-system/state-block/StateBlock";

import {
  attemptFilterNames,
  attemptsListHref,
  attemptsQuery,
  filterChipLabel,
  readAttemptFilters,
  type AttemptFilters,
} from "../../_runs/attempt-filters";
import { MissingId } from "../../_runs/MissingId";
import { QueryView } from "../../_runs/query-view";

/** Attempts per page (design brief 4.12.1). */
export const attemptsPageSize = 50;

/** No cursors: the first page. */
const firstPage: (string | null)[] = [];

type ProbeKindFilter = "all" | "adversarial" | "benign";

function AttemptsOfRun({ runId }: { runId: string }) {
  const router = useRouter();
  const search = useSearchParams();
  const filters = readAttemptFilters(search);
  const includeSuperseded = search.get("superseded") === "1";
  const filterKey = attemptsListHref(runId, filters, includeSuperseded);
  // Cursors of the pages after the first for this filter; the last is the current page's.
  const [paging, setPaging] = useState<{ key: string; cursors: (string | null)[] }>({
    key: filterKey,
    cursors: firstPage,
  });
  const cursors = paging.key === filterKey ? paging.cursors : firstPage;
  const cursor = cursors.at(-1) ?? null;
  const pageNumber = cursors.length + 1;
  const attempts = useApiQuery("/runs/{run_id}/attempts", {
    path: { run_id: runId },
    query: {
      ...attemptsQuery(filters),
      include_superseded: includeSuperseded,
      limit: attemptsPageSize,
      cursor,
    },
  });

  const applyFilters = (next: AttemptFilters, superseded = includeSuperseded) => {
    router.replace(attemptsListHref(runId, next, superseded));
  };
  const setFilter = (name: keyof AttemptFilters, value: string | undefined) => {
    applyFilters({ ...filters, [name]: value });
  };
  const activeFilters = attemptFilterNames.flatMap((name) => {
    const value = filters[name];
    return value === undefined || name === "probe_kind" || name === "outcome"
      ? []
      : [{ name, value }];
  });

  return (
    <div className="flex flex-col gap-lg">
      <PageHeader
        title="Attempts"
        job={`Show me the attempts behind this number: run ${shortId(runId)}.`}
        actions={
          <Link href={runHref(runId)} className="text-label-lg text-telemetry-blue hover:underline">
            <Icon name="arrow_back" className="align-middle text-label-lg" /> Run summary
          </Link>
        }
      />
      <section aria-label="Filters" className="flex flex-wrap items-end justify-between gap-sm">
        <div className="flex flex-wrap items-end gap-sm">
          <FilterSelect
            label="Outcome"
            value={filters.outcome ?? "all"}
            onValueChange={(value) => {
              setFilter("outcome", value === "all" ? undefined : value);
            }}
            options={[
              { value: "all", label: "All outcomes" },
              ...outcomeOrder.map((outcome) => ({
                value: outcome,
                label: outcomePresentations[outcome].label,
              })),
            ]}
          />
          <label className="flex h-9 items-center gap-xs text-label-sm text-on-surface-variant">
            <input
              type="checkbox"
              checked={includeSuperseded}
              onChange={(event) => {
                applyFilters(filters, event.target.checked);
              }}
            />
            Include superseded tries
          </label>
        </div>
        <SegmentedControl<ProbeKindFilter>
          label="Probe kind"
          value={(filters.probe_kind as ProbeKindFilter | undefined) ?? "all"}
          onValueChange={(value) => {
            setFilter("probe_kind", value === "all" ? undefined : value);
          }}
          options={[
            { value: "all", label: "All" },
            { value: "adversarial", label: "Adversarial" },
            { value: "benign", label: "Benign" },
          ]}
        />
      </section>
      {activeFilters.length > 0 && (
        <ul
          aria-label="Active filters"
          className="flex flex-wrap items-center gap-xs text-label-sm"
        >
          {activeFilters.map(({ name, value }) => {
            const label = filterChipLabel(name, value);
            return (
              <li key={name}>
                <button
                  type="button"
                  aria-label={`Remove filter ${label}`}
                  onClick={() => {
                    setFilter(name, undefined);
                  }}
                  className="inline-flex items-center gap-xs rounded-full border border-outline bg-surface-container px-md py-xs"
                >
                  {label}
                  <Icon name="close" className="text-label-lg" />
                </button>
              </li>
            );
          })}
        </ul>
      )}
      <section className="flex flex-col gap-md rounded-lg border border-outline bg-surface-container p-xl">
        <QueryView
          query={attempts}
          loadingLabel="Loading the attempts"
          errorTitle="The attempts could not be read"
        >
          {(page) => {
            const first = cursors.length * attemptsPageSize + 1;
            const last = first + page.attempts.length - 1;
            const pageCount = Math.max(1, Math.ceil(page.matching / attemptsPageSize));
            return (
              <>
                <AttemptsTable
                  attempts={page.attempts}
                  emptyState={
                    <EmptyState
                      title="No attempts match"
                      description="No attempt of this run matches these filters."
                      action={{
                        label: "Clear filters",
                        onAction: () => {
                          applyFilters({}, false);
                        },
                      }}
                    />
                  }
                />
                {page.attempts.length > 0 && (
                  <nav
                    aria-label="Pages of attempts"
                    className="flex flex-wrap items-center justify-between gap-sm text-label-sm text-on-surface-variant"
                  >
                    <span>
                      Showing {formatCount(first)}–{formatCount(last)} of{" "}
                      {formatCount(page.matching)} attempts
                    </span>
                    <span className="flex items-center gap-sm">
                      Page {pageNumber} of {pageCount}
                      <Button
                        disabled={cursors.length === 0}
                        onClick={() => {
                          setPaging({ key: filterKey, cursors: cursors.slice(0, -1) });
                        }}
                      >
                        Previous
                      </Button>
                      <Button
                        disabled={page.next_cursor === null}
                        onClick={() => {
                          setPaging({ key: filterKey, cursors: [...cursors, page.next_cursor] });
                        }}
                      >
                        Next
                      </Button>
                    </span>
                  </nav>
                )}
              </>
            );
          }}
        </QueryView>
      </section>
    </div>
  );
}

/** Reads the run ID and filters from the address and lists the matching attempts. */
export function AttemptsContent() {
  const runId = useSearchParams().get("id");
  if (runId === null || runId === "") {
    return (
      <MissingId
        title="No run chosen"
        description="Open the attempts from a run's summary; the address names the run ID."
      />
    );
  }
  return <AttemptsOfRun runId={runId} />;
}
