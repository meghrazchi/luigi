"use client";

import { useRouter, useSearchParams } from "next/navigation";
import { useMemo, useState } from "react";

import { downloadText } from "@/components/findings/download-file";
import {
  categoriesOf,
  countBySeverity,
  filterFindingRows,
  findingRowsToCsv,
  sortFindingRows,
  toFindingRows,
  type ExecutionMode,
  type Severity,
  type TriageFilter,
} from "@/components/findings/finding-model";
import { FindingsFilters } from "@/components/findings/findings-filters/FindingsFilters";
import { FindingsList } from "@/components/findings/findings-list/FindingsList";
import { LocalTime } from "@/components/local-time/LocalTime";
import { PageHeader } from "@/components/page-header/PageHeader";
import type { ApiSchema } from "@/data/api-client/api-client";
import { useApiQuery } from "@/data/api-session/use-api-query";
import { Button } from "@/design-system/button/Button";
import { formatCount } from "@/design-system/format/number-format";
import { EmptyState } from "@/design-system/state-block/StateBlock";
import { Skeleton } from "@/design-system/skeleton/Skeleton";

import { ApiReadState } from "./_shared/ApiReadState";
import { findingsQueryOf, readFindingContext } from "./_shared/finding-context";

const pageTitle = "Findings";
const pageJob = "What got through, ordered by what to fix first.";

function ScopeText({ scope }: { scope: ApiSchema<"ReadScope"> }) {
  if ("run" in scope) {
    return (
      <>
        Run <span className="font-mono text-mono-sm text-on-surface">{scope.run}</span>
      </>
    );
  }
  return (
    <>
      Attempts since <LocalTime utc={scope.window.since} />
      {scope.window.until === null ? (
        " until now"
      ) : (
        <>
          {" "}
          until <LocalTime utc={scope.window.until} />
        </>
      )}
    </>
  );
}

/** What was read, and how many findings are open (open or acknowledged). */
function ScopeLine({ view }: { view: ApiSchema<"FindingsView"> }) {
  return (
    <p className="text-label-sm text-on-surface-variant">
      <ScopeText scope={view.scope} /> ·{" "}
      <span className="font-medium text-on-surface">{formatCount(view.open_findings)} open</span>{" "}
      (open or acknowledged)
    </p>
  );
}

/** The technique filter the Overview's top techniques open the list with, and how to drop it. */
function TechniqueFilter({ technique, onClear }: { technique: string; onClear: () => void }) {
  return (
    <p className="flex flex-wrap items-center gap-sm text-label-sm text-on-surface-variant">
      <span>
        Technique <span className="font-mono text-mono-sm text-on-surface">{technique}</span> only
      </span>
      <Button variant="ghost" icon="close" onClick={onClear}>
        Show every technique
      </Button>
    </p>
  );
}

/**
 * The findings list (brief 4.15; designs `findings_list` and `findings_mobile`): one finding per
 * plan and technique where an attack got through, in the CLI's order, with severity, category,
 * mode and State filters (open and acknowledged by default) and each finding's triage state.
 * Reads `GET /findings` and the catalog's plan titles.
 */
export function FindingsListView() {
  const context = readFindingContext(useSearchParams());
  const router = useRouter();
  const [mode, setMode] = useState<ExecutionMode>(context.mode);
  const [severities, setSeverities] = useState<ReadonlySet<Severity>>(new Set());
  const [category, setCategory] = useState<string | null>(null);
  const [technique, setTechnique] = useState<string | null>(context.technique);
  const [triage, setTriage] = useState<TriageFilter>("open");
  const findings = useApiQuery("/findings", {
    query: findingsQueryOf({ mode, run: context.run }),
  });
  const plans = useApiQuery("/catalog/plans");

  const rows = useMemo(() => {
    const titles = new Map((plans.data?.plans ?? []).map((plan) => [plan.plan_id, plan.title]));
    return sortFindingRows(toFindingRows(findings.data?.findings ?? [], titles));
  }, [findings.data, plans.data]);
  const categoryRows = filterFindingRows(rows, {
    severities: new Set(),
    category,
    technique,
    triage,
  });
  const shownRows = filterFindingRows(rows, { severities, category, technique, triage });

  const toggleSeverity = (severity: Severity) => {
    const next = new Set(severities);
    if (!next.delete(severity)) {
      next.add(severity);
    }
    setSeverities(next);
  };
  const clearFilters = () => {
    setSeverities(new Set());
    setCategory(null);
    setTechnique(null);
    setTriage("all");
  };

  const exportActions = (
    <>
      <Button
        icon="download"
        disabled={shownRows.length === 0}
        onClick={() => {
          downloadText(`luigi-findings-${mode}.csv`, "text/csv", findingRowsToCsv(shownRows));
        }}
      >
        Export CSV
      </Button>
      <Button
        icon="data_object"
        disabled={findings.data === undefined}
        onClick={() => {
          downloadText(
            `luigi-findings-${mode}.json`,
            "application/json",
            JSON.stringify(findings.data, null, 2),
          );
        }}
      >
        Export JSON
      </Button>
    </>
  );

  let body;
  if (findings.isPending) {
    body = <Skeleton label="Loading findings" className="h-64 w-full" />;
  } else if (findings.isError) {
    body = (
      <ApiReadState
        error={findings.error}
        what="the findings"
        notFound={{
          title: "Run not found",
          description: "No run with this ID is stored. Pick a run from the Runs list.",
        }}
        requiredRole="viewer"
        capability="see findings"
        onRetry={() => void findings.refetch()}
      />
    );
  } else if (rows.length === 0) {
    body = (
      <EmptyState
        icon="verified_user"
        title="Nothing got through"
        description={`No ${mode} attack got through in this period. That only means these tests held; coverage shows what is not tested yet.`}
        action={{
          label: "Open coverage",
          onAction: () => {
            router.push("/stats/coverage/");
          },
        }}
      />
    );
  } else if (shownRows.length === 0) {
    body = (
      <EmptyState
        icon="filter_alt_off"
        title="No findings match these filters"
        description="Other severities, categories, techniques or triage states have findings."
        action={{ label: "Clear filters", onAction: clearFilters }}
      />
    );
  } else {
    body = (
      <section
        aria-label="Findings"
        className="rounded-lg border border-outline bg-surface-container p-md md:p-xl"
      >
        <FindingsList rows={shownRows} mode={mode} run={context.run} />
      </section>
    );
  }

  return (
    <div className="flex flex-col gap-lg">
      <PageHeader title={pageTitle} job={pageJob} actions={exportActions} />
      {findings.data !== undefined && <ScopeLine view={findings.data} />}
      <FindingsFilters
        severityCounts={countBySeverity(categoryRows)}
        severities={severities}
        onToggleSeverity={toggleSeverity}
        onClearSeverities={() => {
          setSeverities(new Set());
        }}
        categories={categoriesOf(rows)}
        category={category}
        onCategoryChange={setCategory}
        mode={mode}
        onModeChange={setMode}
        triage={triage}
        onTriageChange={setTriage}
      />
      {technique !== null && (
        <TechniqueFilter
          technique={technique}
          onClear={() => {
            setTechnique(null);
          }}
        />
      )}
      {body}
    </div>
  );
}
