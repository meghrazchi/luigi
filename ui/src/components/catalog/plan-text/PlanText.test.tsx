import { render, screen, within } from "@testing-library/react";

import { expectNoAxeViolations } from "@/test-support/axe";
import { directInjectionText } from "@/test-support/catalog-targets/fixtures";

import { PlanText } from "./PlanText";

describe("PlanText", () => {
  it("plan_text_builds_every_block_as_elements_with_safe_links", async () => {
    const { container } = render(<PlanText view={directInjectionText} />);

    const sections = screen.getByRole("navigation", { name: "Plan sections" });
    expect(within(sections).getByRole("link", { name: "5. Defensive controls" })).toHaveAttribute(
      "href",
      "#plan-section-5",
    );
    expect(screen.getByRole("heading", { level: 2, name: "1. Summary" })).toBeInTheDocument();
    expect(screen.getByRole("heading", { level: 3, name: "Phase 1 — Assess" })).toBeInTheDocument();
    expect(screen.getByRole("heading", { level: 4, name: "Owners" })).toBeInTheDocument();
    expect(screen.getByRole("heading", { level: 5, name: "Effort" })).toBeInTheDocument();
    expect(screen.getByText("security boundary").tagName).toBe("STRONG");
    expect(screen.getByText("enforce").tagName).toBe("EM");
    expect(screen.getByText("the model").tagName).toBe("CODE");
    const web = screen.getByRole("link", { name: "OWASP LLM01" });
    expect(web).toHaveAttribute("href", "https://genai.owasp.org/llmrisk/llm01-prompt-injection/");
    expect(web).toHaveAttribute("rel", "noopener noreferrer");
    expect(screen.getByRole("link", { name: "indirect injection" })).toHaveAttribute(
      "href",
      expect.stringMatching(
        /^\/catalog\/plan\/?\?category=21-ai-ml-llm&plan=02-indirect-prompt-injection$/,
      ),
    );
    expect(screen.queryByRole("link", { name: "an unsafe address" })).toBeNull();
    expect(screen.getByText(/and an unsafe address\./)).toBeInTheDocument();
    const table = screen.getByRole("region", { name: "Table: Layer, Control" });
    expect(within(table).getByRole("columnheader", { name: "Control" })).toBeInTheDocument();
    expect(within(table).getByRole("cell", { name: "Architecture" })).toBeInTheDocument();
    expect(screen.getByText("Diagram source (Mermaid)")).toBeInTheDocument();
    expect(screen.getByText("toml")).toBeInTheDocument();
    expect(screen.getByText("plain text").tagName).toBe("CODE");
    expect(container.querySelector("ol[start='2']")).toHaveTextContent("Remove secrets.");
    expect(container.querySelector("blockquote")).toHaveTextContent("Assume the system prompt");
    expect(container.querySelector("hr")).not.toBeNull();
    await expectNoAxeViolations(container);
  });
});
