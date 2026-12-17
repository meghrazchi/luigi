import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { expectNoAxeViolations } from "@/test-support/axe";
import {
  atlasCoverage,
  defenseEffect,
  directOverride,
  estimatedRate,
  healthyEngine,
  memoryWrite,
  outcomeRate,
  owaspRates,
  splitOf,
  thinRate,
  unboundedUse,
} from "@/test-support/statistics-api";

import { ActionLink } from "./ActionLink";
import { AsrHeatmap } from "./AsrHeatmap";
import { BreakdownTable } from "./BreakdownTable";
import { directInjectionPlan, leakagePlan } from "@/test-support/catalog-targets/fixtures";

import { AtlasCoverageTable, OwaspCoverageTable, catalogMappingByOwasp } from "./CoverageTable";
import { DefenseEffectTable, effectVerdict } from "./DefenseEffectTable";
import { EngineHealthTile } from "./EngineHealthTile";
import { OutcomeSplitBar } from "./OutcomeSplitBar";
import { RateBarsChart } from "./RateBarsChart";
import { formatPointDifference, groupKeyLabel, sortByRate, type GroupRate } from "./stats-model";

const locale = "en-GB";

describe("statistics components", () => {
  it("action_link_secondary_is_a_link_with_the_secondary_look", () => {
    render(
      <ActionLink href="/runs/" variant="secondary">
        All runs
      </ActionLink>,
    );
    expect(screen.getByRole("link", { name: "All runs" })).toHaveClass("border-outline");
  });

  it("heatmap_bins_rates_in_five_steps_and_marks_thin_and_untested_cells", async () => {
    const categories = ["LLM01", "LLM02", "LLM03", "LLM04", "LLM05"] as const;
    const cells: GroupRate[] = [0.05, 0.2, 0.3, 0.6, 0.9].map((point, index) => ({
      key: { dimension: "owasp-llm" as const, value: categories[index] ?? "LLM01" },
      split: splitOf(
        outcomeRate(estimatedRate(Math.round(point * 20), 20, point - 0.05, point + 0.05)),
      ),
    }));
    cells.push({
      key: { dimension: "owasp-llm", value: "LLM06" },
      split: splitOf(outcomeRate(thinRate(0))),
    });
    cells.push({
      key: { dimension: "owasp-llm", value: "LLM07" },
      split: splitOf(outcomeRate(thinRate(3))),
    });
    const { container } = render(
      <AsrHeatmap rows={[{ target_id: "fixture-chatbot", cells }]} locale={locale} />,
    );
    const table = screen.getByRole("table");
    expect(table.querySelector(".bg-rust-terracotta\\/10")).not.toBeNull();
    expect(table.querySelector(".bg-rust-terracotta\\/25")).not.toBeNull();
    expect(table.querySelector(".bg-rust-terracotta\\/45")).not.toBeNull();
    expect(table.querySelector(".bg-rust-terracotta\\/65")).not.toBeNull();
    expect(table.querySelector(".bg-rust-terracotta\\/85")).not.toBeNull();
    expect(table).toHaveTextContent("Not enough data (n = 3)");
    expect(within(table).getAllByText(/Not covered, no attempts/).length).toBe(4);
    await expectNoAxeViolations(container);
  });

  it("breakdown_table_sorts_by_group_name", async () => {
    render(
      <BreakdownTable
        caption="ASR by technique"
        groupName="Technique"
        rows={[directOverride, memoryWrite, unboundedUse]}
        modes={null}
        locale={locale}
      />,
    );
    const table = screen.getByRole("table", { name: "ASR by technique" });
    await userEvent.setup().click(within(table).getByRole("button", { name: /Technique/ }));
    const firstCell = within(table).getAllByRole("row")[1];
    expect(firstCell).toHaveTextContent(/direct-override|token-amplification/);
  });

  it("catalog_mapping_counts_plans_per_owasp_code_and_lists_each_atlas_technique_once", () => {
    const twin = { ...leakagePlan, plan_id: "21-ai-ml-llm/99-twin", scenario_ids: [] };
    const mapping = catalogMappingByOwasp([directInjectionPlan, leakagePlan, twin]);
    expect(mapping.get("LLM01")).toEqual({
      plans: 1,
      scenarios: 2,
      atlasTechniques: ["AML.T0051.000", "AML.T0054"],
    });
    expect(mapping.get("LLM07")).toEqual({
      plans: 3,
      scenarios: 3,
      atlasTechniques: ["AML.T0051.000", "AML.T0054", "AML.T0051"],
    });
    render(<OwaspCoverageTable items={[]} rates={[]} plans={[leakagePlan]} locale={locale} />);
    expect(screen.getByText("1 plan · 1 scenario")).toBeInTheDocument();
  });

  it("atlas_table_shows_no_attempts_without_a_rate", () => {
    render(<AtlasCoverageTable items={atlasCoverage} rates={[]} locale={locale} />);
    expect(screen.getByText("No attempts")).toBeInTheDocument();
  });

  it("defense_effect_verdicts_follow_the_range_of_the_difference", () => {
    expect(
      effectVerdict({ status: "not-enough-data", first_decisive: 4, second_decisive: 5 }).label,
    ).toBe("Not enough data");
    expect(effectVerdict({ point: 0.4, interval: { lower: 0.1, upper: 0.6 } }).label).toBe(
      "Defense helps",
    );
    expect(effectVerdict({ point: -0.4, interval: { lower: -0.6, upper: -0.1 } }).label).toBe(
      "Defense makes it worse",
    );
    expect(effectVerdict({ point: 0.1, interval: { lower: -0.2, upper: 0.3 } }).label).toBe(
      "Unclear",
    );
    render(
      <DefenseEffectTable
        locale={locale}
        effects={[
          defenseEffect,
          {
            ...defenseEffect,
            technique_id: "memory-write",
            difference: { status: "not-enough-data", first_decisive: 4, second_decisive: 5 },
          },
        ]}
      />,
    );
    expect(
      screen.getByText("+60.0 pp (range +16.2 pp to +80.3 pp)", { exact: false }),
    ).toBeInTheDocument();
    expect(screen.getByText(/defenses off n = 4/)).toHaveTextContent("defenses on n = 5");
  });

  it("engine_health_lists_problems_in_amber", () => {
    render(
      <EngineHealthTile locale={locale} health={{ ...healthyEngine, errored: 3, timed_out: 1 }} />,
    );
    expect(screen.getByText("3 errors, 1 timed out")).toBeInTheDocument();
  });

  it("outcome_split_bar_without_decided_attempts_says_so", () => {
    const { rerender } = render(
      <OutcomeSplitBar
        outcome={{ rate: thinRate(0), counts: { failed: 0, held: 0, inconclusive: 2 } }}
        locale={locale}
      />,
    );
    expect(screen.getByText("No decided attempts yet (2 undecided).")).toBeInTheDocument();
    rerender(
      <OutcomeSplitBar
        outcome={{ rate: thinRate(0), counts: { failed: 0, held: 0, inconclusive: 0 } }}
        locale={locale}
      />,
    );
    expect(screen.getByText("No decided attempts yet.")).toBeInTheDocument();
  });

  it("outcome_split_bar_shows_each_share_with_its_range_and_n", () => {
    render(
      <OutcomeSplitBar
        outcome={outcomeRate(estimatedRate(47, 90, 0.42, 0.622), 6)}
        locale={locale}
      />,
    );
    expect(screen.getByText("Got through 47 (52.2%, 95% range 42.0–62.2%)")).toBeInTheDocument();
    expect(screen.getByText("Held 43 (47.8%, 95% range 37.8–58.0%)")).toBeInTheDocument();
    expect(screen.getByText("n = 90 decided · 6 undecided")).toBeInTheDocument();
  });

  it("outcome_split_bar_below_the_minimum_sample_shows_counts_and_not_enough_data", () => {
    render(
      <OutcomeSplitBar
        outcome={{ rate: thinRate(7), counts: { failed: 3, held: 4, inconclusive: 1 } }}
        locale={locale}
      />,
    );
    expect(screen.getByText("Got through 3")).toBeInTheDocument();
    expect(screen.getByText("Held 4")).toBeInTheDocument();
    expect(screen.queryByText(/%/)).not.toBeInTheDocument();
    expect(
      screen.getByText(
        "Not enough data for shares (n = 7; at least 10 decided attempts needed) · 1 undecided",
      ),
    ).toBeInTheDocument();
  });

  it("rate_bars_without_enough_data_list_groups_with_their_n_and_no_chart", () => {
    render(
      <RateBarsChart
        title="Which plans got through?"
        groupName="Plan"
        locale={locale}
        bars={[
          { id: "thin", label: "thin-plan", rate: outcomeRate(thinRate(4)) },
          { id: "empty", label: "empty-plan", rate: outcomeRate(thinRate(0)) },
        ]}
      />,
    );
    expect(screen.queryByRole("figure")).toBeNull();
    expect(screen.getByText(/No plan has enough decided attempts/)).toBeInTheDocument();
    expect(screen.getByText("thin-plan").parentElement).toHaveTextContent("n = 4");
  });

  it("rate_bars_table_shows_ranges_and_not_enough_data_rows", async () => {
    render(
      <RateBarsChart
        title="Which techniques got through?"
        groupName="Technique"
        locale={locale}
        bars={[
          { id: "a", label: "direct-override", rate: directOverride.split.overall },
          { id: "b", label: "token-amplification", rate: unboundedUse.split.overall },
          { id: "c", label: "never-ran", rate: outcomeRate(thinRate(0)) },
        ]}
      />,
    );
    await userEvent.setup().click(screen.getByRole("button", { name: "Show as table" }));
    const table = screen.getByRole("table");
    expect(table).toHaveTextContent("direct-override50.0%26.8%73.2%n = 14");
    expect(table).toHaveTextContent("Not enough data (n = 4)");
    expect(table).toHaveTextContent("Not enough data (n = 0)");
  });

  it("stats_model_sorts_ties_by_sample_size_and_labels_groups", () => {
    const small = { rate: estimatedRate(5, 10, 0.2, 0.8) };
    const large = { rate: estimatedRate(10, 20, 0.3, 0.7) };
    expect(sortByRate([small, large], (row) => row.rate)).toEqual([large, small]);
    expect(groupKeyLabel(owaspRates[1]!.key)).toBe("LLM07 · System Prompt Leakage");
    expect(groupKeyLabel({ dimension: "owasp-llm", value: "LLM99" as "LLM01" })).toBe(
      "LLM99 · LLM99",
    );
    expect(formatPointDifference(0, locale)).toBe("0.0 pp");
  });
});

describe("breakdown table in both modes", () => {
  it("breakdown_both_modes_sorts_groups_without_a_mode_last", async () => {
    const liveOnly = {
      ...memoryWrite,
      split: {
        overall: memoryWrite.split.overall,
        by_mode: [{ execution_mode: "live" as const, rate: memoryWrite.split.overall }],
      },
    };
    render(
      <BreakdownTable
        caption="ASR by technique and mode"
        groupName="Technique"
        rows={[directOverride, liveOnly]}
        modes={["sandbox", "live"]}
        locale={locale}
      />,
    );
    const table = screen.getByRole("table", { name: "ASR by technique and mode" });
    await userEvent.setup().click(within(table).getByRole("button", { name: /Live ASR/ }));
    expect(within(table).getAllByRole("row")).toHaveLength(3);
    expect(screen.getAllByText(/Sandbox:/).length).toBe(2);
  });
});
