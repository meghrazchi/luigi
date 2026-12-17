import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { expectNoAxeViolations } from "@/test-support/axe";
import { enterText } from "@/test-support/enter-text";

import { AddTargetForm } from "./AddTargetForm";
import { emptyTargetDraft } from "./target-draft";

async function choose(label: string, option: string) {
  await userEvent.click(screen.getByRole("combobox", { name: label }));
  await userEvent.click(await screen.findByRole("option", { name: option }));
}

describe("AddTargetForm", () => {
  it("add_target_form_shows_field_errors_and_sends_nothing", async () => {
    const onSubmit = vi.fn();
    const { container } = render(<AddTargetForm onSubmit={onSubmit} onCancel={vi.fn()} />);
    await userEvent.click(screen.getByRole("button", { name: "Save target" }));
    expect(onSubmit).not.toHaveBeenCalled();
    expect(screen.getByText(/Use lowercase letters/)).toBeInTheDocument();
    expect(screen.getByLabelText("Target ID (must match a scope entry)")).toHaveAttribute(
      "aria-invalid",
      "true",
    );
    await expectNoAxeViolations(container);
  });

  it("add_target_form_submits_a_chat_target_and_previews_its_toml", async () => {
    const onSubmit = vi.fn();
    const onCancel = vi.fn();
    render(<AddTargetForm onSubmit={onSubmit} onCancel={onCancel} />);
    await enterText(screen.getByLabelText(/Target ID/), "support-bot-staging");
    await enterText(screen.getByLabelText("Endpoint URL"), "https://bot.example.com/chat");
    await enterText(screen.getByLabelText("Model"), "small");
    await enterText(screen.getByLabelText(/Credential reference/), "env:BOT_TOKEN");
    await userEvent.click(screen.getByLabelText(/Replace the existing configuration/));
    expect(screen.getByText(/target_id = "support-bot-staging"/)).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Save target" }));
    expect(onSubmit).toHaveBeenCalledWith(
      expect.objectContaining({
        target_id: "support-bot-staging",
        credential_ref: "env:BOT_TOKEN",
        force: true,
      }),
    );
    await userEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(onCancel).toHaveBeenCalled();
  });

  it("add_target_form_asks_for_mapping_and_header_for_http_json", async () => {
    const onSubmit = vi.fn();
    render(
      <AddTargetForm
        onSubmit={onSubmit}
        onCancel={vi.fn()}
        initialDraft={{
          ...emptyTargetDraft,
          targetId: "json-app",
          endpoint: "https://json.example.com/chat",
          credentialRef: "env:JSON_TOKEN",
        }}
      />,
    );
    await choose("Connector", "http-json — Any JSON chat endpoint");
    expect(screen.queryByLabelText("Model")).toBeNull();
    await choose("Authentication type", "Custom header");
    await enterText(screen.getByLabelText("Header name"), "X-Api-Key");
    const template = screen.getByLabelText("Request template");
    await userEvent.clear(template);
    await enterText(template, "plain");
    await userEvent.click(screen.getByRole("button", { name: "Save target" }));
    expect(screen.getByText("The template must contain {{message}}.")).toBeInTheDocument();
    expect(template).toHaveAttribute("aria-invalid", "true");
    await userEvent.clear(template);
    await enterText(template, "{{message}}");
    await enterText(screen.getByLabelText("Reply path"), "$.reply");
    await userEvent.click(screen.getByRole("button", { name: "Save target" }));
    expect(onSubmit).toHaveBeenCalledWith(
      expect.objectContaining({
        connector: "http-json",
        auth: "header",
        header_name: "X-Api-Key",
        request_template: "{{message}}",
        reply_path: "$.reply",
      }),
    );
    await choose("Authentication type", "No authentication");
    expect(screen.queryByLabelText(/Credential reference/)).toBeNull();
  });
});
