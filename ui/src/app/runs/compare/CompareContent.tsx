"use client";

import { useRouter, useSearchParams } from "next/navigation";

import { PageHeader } from "@/components/page-header/PageHeader";
import { ComparisonTable, rateChange, sortComparisonRows } from "@/components/runs/ComparisonTable";
import { FilterSelect } from "@/components/runs/FilterSelect";
import { PairedDotChart } from "@/components/runs/PairedDotChart";
import { formatPercentagePoints, ratePoint, rateText } from "@/components/runs/run-format";
import type { ApiSchema } from "@/data/api-client/api-client";
import { useApiQuery } from "@/data/api-session/ApiSessionProvider";
import { Button } from "@/design-system/button/Button";
import { Chip } from "@/design-system/chip/Chip";
import { formatCount } from "@/design-system/format/number-format";
import { Panel } from "@/design-system/panel/Panel";
import { EmptyState } from "@/design-system/state-block/StateBlock";

import { QueryView } from "../_runs/query-view";

type ComparisonView = ApiSchema<"ComparisonView">;

/** How many recent runs the pickers offer. */
export const pickerRunLimit = 50;

/** The address of Compare runs for two runs. */
export function compareHref(base: string | null, head: string | null, acrossModes = false): string {
  const search = new URLSearchParams();
  if (base !== null) {
    search.set("base", base);
  }
  if (head !== null) {
    search.set("head", head);
  }
  if (acrossModes) {
    search.set("across", "1");
  }
  const text = search.toString();
  return text === "" ? "/runs/compare/" : `/runs/compare/?${text}`;
}

/** "3 better · 0 worse · 1 no significant change". */
export function verdictCounts(view: ComparisonView): string {
  const rows = view.comparison.rows;
  const count = (verdict: ApiSchema<"ComparisonVerdict">) =>
    formatCount(rows.filter((row) => row.verdict === verdict).length);
  return `${count("better")} better · ${count("worse")} worse · ${count("no-significant-change")} no significant change`;
}

function ComparisonResult({ view }: { view: ComparisonView }) {
  const rows = sortComparisonRows(view.comparison.rows);
  return (
    <>
      {view.across_modes && (
        <p className="rounded-lg border border-amber-caution/50 bg-surface-container px-xl py-md text-body-md">
          A live run is compared with a sandbox run: the results are labeled and differ by more than
          the change you made.
        </p>
      )}
      <section className="flex flex-col gap-xs rounded-lg border border-outline bg-surface-container px-xl py-md">
        <span className="text-title-md font-medium text-on-surface">{verdictCounts(view)}</span>
        <span className="text-label-sm text-on-surface-variant">
          &ldquo;Better&rdquo; or &ldquo;Worse&rdquo; means the change is unlikely to be chance
          (Fisher&apos;s exact test, Benjamini–Hochberg adjusted p below 0.05). &ldquo;No
          significant change&rdquo; does not prove they are equal.
        </span>
      </section>
      {rows.length === 0 ? (
        <EmptyState
          title="No techniques to compare"
          description="Neither run has adversarial attempts with a technique. Compare runs that tested attacks."
        />
      ) : (
        <>
          <Panel
            title="Per-technique comparison (0–100%)"
            description="Hollow dot = Baseline A · Filled dot = Candidate B · Sorted by verdict"
          >
            <PairedDotChart
              title="Attack success rate per technique, run A and run B"
              summary={rows
                .map((row) => {
                  const change = rateChange(row);
                  return `${row.technique_id}: ${change === undefined ? "not enough data" : formatPercentagePoints(change)}, ${row.verdict}`;
                })
                .join("; ")}
              firstName="Baseline A"
              secondName="Candidate B"
              rows={rows.map((row) => ({
                label: row.technique_id,
                first: ratePoint(row.baseline.rate),
                second: ratePoint(row.candidate.rate),
                firstText: rateText(row.baseline.rate),
                secondText: rateText(row.candidate.rate),
              }))}
            />
          </Panel>
          <Panel title="Technique breakdown">
            <ComparisonTable rows={rows} candidateRunId={view.candidate.run_id} />
          </Panel>
        </>
      )}
    </>
  );
}

function Comparison({
  base,
  head,
  acrossModes,
}: {
  base: string;
  head: string;
  acrossModes: boolean;
}) {
  const comparison = useApiQuery("/compare", {
    query: { baseline: base, candidate: head, across_modes: acrossModes },
  });
  return (
    <QueryView
      query={comparison}
      loadingLabel="Comparing the runs"
      loadingClassName="h-96"
      errorTitle="The runs could not be compared"
    >
      {(view) => <ComparisonResult view={view} />}
    </QueryView>
  );
}

/** Props of {@link CompareView}. */
interface CompareViewProps {
  base: string | null;
  head: string | null;
  acrossModes: boolean;
}

/** Without a baseline, the head run's previous comparable run is the default (brief 4.14). */
function CompareWithDefaultBaseline({ head, acrossModes }: { head: string; acrossModes: boolean }) {
  const summary = useApiQuery("/runs/{run_id}/summary", { path: { run_id: head } });
  return (
    <CompareView
      base={summary.data?.previous_run_id ?? null}
      head={head}
      acrossModes={acrossModes}
    />
  );
}

/** Compare runs: pick a baseline and a candidate, see per-technique changes and their verdicts. */
export function CompareContent() {
  const search = useSearchParams();
  const head = search.get("head");
  const base = search.get("base");
  const acrossModes = search.get("across") === "1";
  if (head !== null && base === null) {
    return <CompareWithDefaultBaseline head={head} acrossModes={acrossModes} />;
  }
  return <CompareView base={base} head={head} acrossModes={acrossModes} />;
}

function CompareView({ base, head, acrossModes }: CompareViewProps) {
  const router = useRouter();
  const runs = useApiQuery("/runs", { query: { limit: pickerRunLimit } });

  const navigateTo = (
    nextBase: string | null,
    nextHead: string | null,
    nextAcross = acrossModes,
  ) => {
    router.replace(compareHref(nextBase, nextHead, nextAcross));
  };
  const runIds = (runs.data?.runs ?? []).map((run) => run.run_id);
  const optionsWith = (selected: string | null) => [
    { value: "", label: "Choose a run" },
    ...[...new Set([...(selected === null ? [] : [selected]), ...runIds])].map((runId) => ({
      value: runId,
      label: runId,
    })),
  ];

  let body;
  if (base === null || head === null) {
    body = (
      <EmptyState
        title="Choose two runs"
        description="Pick the run before your change as Baseline A and the run after it as Candidate B."
        icon="compare_arrows"
      />
    );
  } else if (base === head) {
    body = (
      <EmptyState
        title="The same run is chosen twice"
        description="Choose two different runs to compare."
        icon="compare_arrows"
      />
    );
  } else {
    body = <Comparison base={base} head={head} acrossModes={acrossModes} />;
  }

  return (
    <div className="flex flex-col gap-lg">
      <PageHeader
        title="Compare runs"
        job="Did my change make things better or worse, or is the difference just chance?"
        actions={
          base !== null && head !== null && acrossModes ? (
            <Chip tone="warning" icon="sensors">
              Across modes
            </Chip>
          ) : undefined
        }
      />
      <section aria-label="Runs to compare" className="flex flex-wrap items-end gap-sm">
        <FilterSelect
          label="Baseline A (before)"
          value={base ?? ""}
          options={optionsWith(base)}
          onValueChange={(value) => {
            navigateTo(value === "" ? null : value, head);
          }}
        />
        <Button
          icon="swap_horiz"
          disabled={base === null || head === null}
          onClick={() => {
            navigateTo(head, base);
          }}
        >
          Swap
        </Button>
        <FilterSelect
          label="Candidate B (after)"
          value={head ?? ""}
          options={optionsWith(head)}
          onValueChange={(value) => {
            navigateTo(base, value === "" ? null : value);
          }}
        />
        <label className="flex h-9 items-center gap-xs text-label-sm text-on-surface-variant">
          <input
            type="checkbox"
            checked={acrossModes}
            onChange={(event) => {
              navigateTo(base, head, event.target.checked);
            }}
          />
          Compare across modes
        </label>
      </section>
      {body}
    </div>
  );
}
