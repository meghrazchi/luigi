import { parseRunEvent, runEventNames, terminalRunEventNames } from "./run-events";

const problem = {
  type: "urn:luigi:problem:unavailable",
  title: "Unavailable",
  status: 503,
  detail: "the database is not ready",
  hint: "try again",
};

describe("run events", () => {
  it("parse_run_event_keeps_the_event_name_and_data", () => {
    expect(parseRunEvent('{"event":"halted","reason":"budget","attempts":2}', "halted")).toEqual({
      name: "halted",
      data: { event: "halted", reason: "budget", attempts: 2 },
    });
    expect(parseRunEvent(JSON.stringify(problem), "stream-error")).toEqual({
      name: "stream-error",
      data: problem,
    });
  });

  it("parse_run_event_drops_what_is_not_a_run_event", () => {
    expect(parseRunEvent("{}", "message")).toBeUndefined();
    expect(parseRunEvent("3", "snapshot")).toBeUndefined();
    expect(parseRunEvent("null", "snapshot")).toBeUndefined();
    expect(parseRunEvent('{"detail":"x"}', "stream-error")).toBeUndefined();
    expect(() => parseRunEvent("not json", "snapshot")).toThrow(SyntaxError);
  });

  it("run_event_names_end_with_the_terminal_events", () => {
    expect(runEventNames).toEqual(expect.arrayContaining([...terminalRunEventNames]));
  });
});
