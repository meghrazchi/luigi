import { buildRunRequest, cliCommand, type NewRunFields } from "./new-run-form";

const fields: NewRunFields = {
  category: "21-ai-ml-llm",
  plans: ["b", "a"],
  runnablePlanCount: 2,
  trials: "",
  parallel: "32",
  seed: "",
};

describe("new-run-form", () => {
  it("all_plans_selected_names_no_plans_and_builds_the_cli_command", () => {
    const { request, valid, errors } = buildRunRequest(fields);
    expect(valid).toBe(true);
    expect(errors).toEqual({});
    expect(request).toEqual({
      category: "21-ai-ml-llm",
      plans: [],
      scenarios: [],
      trials: null,
      parallel: 32,
      seed: null,
      model: null,
    });
    expect(cliCommand(request)).toBe("luigi run --category 21-ai-ml-llm --parallel 32");
  });

  it("narrowed_plans_trials_and_seed_travel_in_the_request", () => {
    const { request, valid } = buildRunRequest({
      ...fields,
      runnablePlanCount: 3,
      trials: " 10 ",
      seed: "a037c46aaffd7235",
    });
    expect(valid).toBe(true);
    expect(request.plans).toEqual(["a", "b"]);
    expect(cliCommand(request)).toBe(
      "luigi run --category 21-ai-ml-llm --plan a --plan b --trials 10 --seed a037c46aaffd7235 --parallel 32",
    );
    expect(cliCommand({ ...request, parallel: null })).not.toContain("--parallel");
  });

  it("invalid_fields_are_reported_and_left_out", () => {
    const { request, valid, errors } = buildRunRequest({
      ...fields,
      plans: [],
      trials: "0",
      parallel: "many",
      seed: "XYZ",
    });
    expect(valid).toBe(false);
    expect(Object.keys(errors).sort()).toEqual(["parallel", "plans", "seed", "trials"]);
    expect(request).toMatchObject({ trials: null, parallel: null, seed: null });
    expect(buildRunRequest({ ...fields, parallel: "99999999999" }).valid).toBe(false);
  });
});
