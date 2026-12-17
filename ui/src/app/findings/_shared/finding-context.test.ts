import { findingsQueryOf, readFindingContext } from "./finding-context";

describe("finding context", () => {
  it("context_reads_key_mode_run_and_attempt_and_ignores_blank_values", () => {
    expect(
      readFindingContext(
        new URLSearchParams({
          key: " k~p~t ",
          mode: "live",
          run: "R",
          attempt: "",
          technique: "indirect-document",
        }),
      ),
    ).toEqual({
      key: "k~p~t",
      mode: "live",
      run: "R",
      attempt: null,
      technique: "indirect-document",
    });
    expect(readFindingContext(new URLSearchParams({ mode: "other" }))).toEqual({
      key: null,
      mode: "sandbox",
      run: null,
      attempt: null,
      technique: null,
    });
  });

  it("findings_query_adds_the_run_only_when_there_is_one", () => {
    expect(findingsQueryOf({ mode: "sandbox", run: null })).toEqual({ execution_mode: "sandbox" });
    expect(findingsQueryOf({ mode: "live", run: "R" })).toEqual({
      execution_mode: "live",
      run_id: "R",
    });
  });
});
