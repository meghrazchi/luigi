import { defaultModel, modelLabel, modelOfProfile } from "./run-model";

describe("run-model", () => {
  it("names_the_models_and_reads_the_model_of_a_profile", () => {
    expect(defaultModel).toBe("mock");
    expect(modelLabel("mock")).toBe("Mock");
    expect(modelLabel("local")).toBe("Local");
    expect(
      modelOfProfile(
        "firecracker-local-model: fixture targets in Firecracker guests, microVM isolation, model x sha256:y",
      ),
    ).toBe("local");
    expect(modelOfProfile("firecracker: fixture targets in Firecracker guests")).toBe("mock");
    expect(modelOfProfile("loopback-fixtures: fixture targets on host loopback")).toBe("mock");
  });
});
