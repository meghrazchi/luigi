import { render, screen } from "@testing-library/react";

import { expectNoAxeViolations } from "@/test-support/axe";

import { StandardsCodes } from "./StandardsCodes";

describe("StandardsCodes", () => {
  it("standards_codes_when_mapped_compact_shows_codes_with_titles", async () => {
    const { container } = render(
      <StandardsCodes
        plan={{
          owasp_llm: ["LLM01", "LLM99"],
          atlas_techniques: ["AML.T0051.000"],
          standards_mapping: "mapped",
        }}
      />,
    );
    expect(screen.getByText("LLM01")).toHaveAttribute("title", "OWASP LLM01 · Prompt Injection");
    expect(screen.getByText("LLM99")).toHaveAttribute("title", "OWASP LLM99 · LLM99");
    expect(screen.getByText("AML.T0051.000")).toHaveAttribute("title", "MITRE ATLAS AML.T0051.000");
    await expectNoAxeViolations(container);
  });

  it("standards_codes_when_mapped_full_shows_the_owasp_titles", () => {
    render(
      <StandardsCodes
        variant="full"
        plan={{ owasp_llm: ["LLM07"], atlas_techniques: [], standards_mapping: "mapped" }}
      />,
    );
    expect(screen.getByText("LLM07 · System Prompt Leakage")).toBeInTheDocument();
  });

  it("standards_codes_when_unmapped_says_so", () => {
    render(
      <StandardsCodes
        plan={{ owasp_llm: [], atlas_techniques: [], standards_mapping: "unmapped" }}
      />,
    );
    expect(screen.getByText("Unmapped")).toBeInTheDocument();
  });
});
