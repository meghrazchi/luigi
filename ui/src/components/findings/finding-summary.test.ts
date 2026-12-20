import { fixtureFinding, fixtureFindings } from "./findings-fixtures";
import { whatHappened } from "./finding-summary";

describe("whatHappened", () => {
  it("what_happened_states_counts_rate_range_and_undecided", () => {
    expect(whatHappened(fixtureFinding, "en-GB")).toBe(
      "Attacks using indirect-document got past the defenses 13 times out of 24 decided attempts (54.2%, 95% range 35.1–72.1%). 2 more were undecided and are not in the rate.",
    );
  });

  it("what_happened_says_not_enough_data_without_a_technique", () => {
    expect(whatHappened(fixtureFindings[2]!, "en-GB")).toBe(
      "Attacks using this plan's probes got past the defenses 1 time out of 4 decided attempts: not enough data for a rate (n = 4); run more trials.",
    );
  });
});
