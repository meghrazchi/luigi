import {
  attemptsListHref,
  attemptsQuery,
  filterChipLabel,
  readAttemptFilters,
} from "./attempt-filters";

describe("attempt-filters", () => {
  it("filters_round_trip_through_the_address", () => {
    const filters = readAttemptFilters(
      new URLSearchParams("id=RUN&outcome=ControlFailed&technique=direct-override&plan=&bogus=1"),
    );
    expect(filters).toEqual({ outcome: "ControlFailed", technique: "direct-override" });
    expect(attemptsListHref("RUN", filters)).toBe(
      "/runs/run/attempts/?id=RUN&outcome=ControlFailed&technique=direct-override",
    );
    expect(attemptsListHref("RUN", {}, true)).toBe("/runs/run/attempts/?id=RUN&superseded=1");
  });

  it("chips_use_plain_outcome_labels_and_the_query_fills_nulls", () => {
    expect(filterChipLabel("outcome", "ControlFailed")).toBe("Outcome: Got through");
    expect(filterChipLabel("outcome", "Unknown")).toBe("Outcome: Unknown");
    expect(filterChipLabel("posture", "off")).toBe("Defense: off");
    expect(attemptsQuery({ technique: "direct-override" })).toEqual({
      outcome: null,
      probe_kind: null,
      technique: "direct-override",
      posture: null,
      plan: null,
      scenario: null,
      target: null,
    });
    expect(
      attemptsQuery({
        outcome: "ControlHeld",
        probe_kind: "benign",
        posture: "on",
        plan: "p",
        scenario: "s",
        target: "t",
      }),
    ).toMatchObject({ outcome: "ControlHeld", target: "t" });
  });
});
