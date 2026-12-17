import { fixtureFinding, fixtureFindings, fixturePlanTitles } from "./findings-fixtures";
import {
  categoriesOf,
  countBySeverity,
  evidenceHref,
  filterFindingRows,
  findingHref,
  findingKeyOf,
  findingRowsToCsv,
  findingTitle,
  parseFindingKey,
  planHref,
  rateDisplayProps,
  severityLabel,
  sortFindingRows,
  splitPlanId,
  toFindingRows,
  triageFilters,
  triageNeedsReason,
  triageStateLabel,
  triageStates,
  type TriageFilter,
} from "./finding-model";

describe("finding model", () => {
  it("finding_key_round_trips_with_and_without_technique", () => {
    const key = findingKeyOf("21-ai-ml-llm/01-direct-prompt-injection", "instruction-override");
    expect(key).toBe("21-ai-ml-llm~01-direct-prompt-injection~instruction-override");
    expect(parseFindingKey(key)).toEqual({
      planId: "21-ai-ml-llm/01-direct-prompt-injection",
      techniqueId: "instruction-override",
    });
    expect(parseFindingKey(findingKeyOf("21-ai-ml-llm/14-leak", null))).toEqual({
      planId: "21-ai-ml-llm/14-leak",
      techniqueId: null,
    });
  });

  it.each(["", "no-separator", "~technique", "plan~", "plan-without-category~technique"])(
    "parse_finding_key_refuses_%j",
    (key) => {
      expect(parseFindingKey(key)).toBeNull();
    },
  );

  it("split_plan_id_returns_category_and_plan", () => {
    expect(splitPlanId("21-ai-ml-llm/02-indirect")).toEqual({
      category: "21-ai-ml-llm",
      plan: "02-indirect",
    });
    expect(splitPlanId("lonely")).toEqual({ category: "lonely", plan: "" });
  });

  it("rate_display_props_map_estimates_and_not_enough_data", () => {
    expect(rateDisplayProps(fixtureFinding.rate.rate)).toEqual({
      estimate: { ratio: 0.542, lower: 0.351, upper: 0.721, decided: 24 },
      minimumDecided: 10,
    });
    expect(rateDisplayProps({ decisive: 4, status: "not-enough-data" })).toEqual({
      estimate: { ratio: 0, lower: 0, upper: 0, decided: 4, notEnoughData: true },
      minimumDecided: 10,
    });
    expect(rateDisplayProps({ decisive: 40, status: "not-enough-data" }).estimate).toEqual({
      ratio: 0,
      lower: 0,
      upper: 0,
      decided: 40,
      notEnoughData: true,
    });
  });

  it("rows_sort_by_severity_then_count_then_key_and_filter", () => {
    const rows = sortFindingRows(toFindingRows(fixtureFindings, fixturePlanTitles));
    expect(rows.map((row) => row.severity)).toEqual(["critical", "high", "medium"]);
    expect(rows[0]?.planTitle).toBe("Indirect prompt injection");
    expect(rows[2]?.planTitle).toBeNull();
    const twins = sortFindingRows([
      { ...rows[1]!, key: "b", gotThrough: 3 },
      { ...rows[1]!, key: "a", gotThrough: 3 },
      { ...rows[1]!, key: "c", gotThrough: 9 },
    ]);
    expect(twins.map((row) => row.key)).toEqual(["c", "a", "b"]);
    expect(countBySeverity(rows)).toEqual({ critical: 1, high: 1, medium: 1, low: 0 });
    expect(categoriesOf(rows)).toEqual(["21-ai-ml-llm"]);
    expect(filterFindingRows(rows, { severities: new Set(["high"]), category: null })).toHaveLength(
      1,
    );
    expect(filterFindingRows(rows, { severities: new Set(), category: "other" })).toHaveLength(0);
    expect(
      filterFindingRows(rows, { severities: new Set(), category: "21-ai-ml-llm" }),
    ).toHaveLength(3);
    expect(
      filterFindingRows(rows, {
        severities: new Set(),
        category: null,
        technique: "tool-arg-injection",
      }).map((row) => row.techniqueId),
    ).toEqual(["tool-arg-injection"]);
    expect(
      filterFindingRows(rows, { severities: new Set(), category: null, technique: null }),
    ).toHaveLength(3);
  });

  it("triage_filter_keeps_open_and_acknowledged_or_one_state_or_all", () => {
    const rows = sortFindingRows(toFindingRows(fixtureFindings, fixturePlanTitles));
    const kept = (triage: TriageFilter) =>
      filterFindingRows(rows, { severities: new Set(), category: null, triage }).map(
        (row) => row.triageState,
      );
    expect(kept("open")).toEqual(["open", "acknowledged"]);
    expect(kept("fixed")).toEqual(["fixed"]);
    expect(kept("accepted-risk")).toEqual([]);
    expect(kept("all")).toHaveLength(3);
    expect(rows[2]?.seenAgain?.marked).toBe("fixed");
    expect(triageFilters.map((choice) => choice.value)).toContain("false-positive");
    expect(triageStates.map(triageStateLabel)).toEqual([
      "Open",
      "Acknowledged",
      "Accepted risk",
      "Fixed",
      "False positive",
    ]);
    expect(triageStates.filter(triageNeedsReason)).toEqual(["accepted-risk", "false-positive"]);
  });

  it("titles_and_labels_read_plainly", () => {
    expect(severityLabel("critical")).toBe("Critical");
    expect(findingTitle({ planTitle: null, planId: "p/q", techniqueId: null })).toBe(
      "p/q · no technique",
    );
    expect(findingTitle({ planTitle: "Leak", planId: "p/q", techniqueId: "yaml" })).toBe(
      "Leak · yaml",
    );
  });

  it("csv_export_quotes_guards_formulas_and_shows_not_enough_data", () => {
    const rows = sortFindingRows(toFindingRows(fixtureFindings, fixturePlanTitles));
    const csv = findingRowsToCsv([...rows, { ...rows[0]!, planId: '=HYPERLINK("x")' }]);
    const lines = csv.split("\r\n");
    expect(lines[0]).toContain('"finding_key","severity"');
    expect(lines[1]).toContain('"0.542","0.351","0.721","sandbox","open",""');
    expect(lines[3]).toContain('"fixed","2026-12-14T08:00:00Z"');
    expect(lines[3]).toContain('"not enough data","",""');
    expect(lines[4]).toContain(`"'=HYPERLINK(""x"")"`);
  });

  it("hrefs_keep_mode_run_and_attempt", () => {
    expect(findingHref("detail", "a~b~c")).toBe("/findings/finding/?key=a%7Eb%7Ec");
    expect(findingHref("transcript", "k", { mode: "live", run: "R", attempt: "A" })).toBe(
      "/findings/finding/transcript/?key=k&mode=live&run=R&attempt=A",
    );
    expect(findingHref("detail", "k", { mode: "sandbox", run: null, attempt: null })).toBe(
      "/findings/finding/?key=k",
    );
    expect(evidenceHref("A1")).toBe("/findings/evidence/?attempt=A1");
    expect(planHref("21-ai-ml-llm/02-x")).toBe("/catalog/plan/?category=21-ai-ml-llm&plan=02-x");
  });
});
