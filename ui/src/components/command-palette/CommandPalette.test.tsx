import { fireEvent, render, renderHook, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { expectNoAxeViolations } from "@/test-support/axe";

import { CommandPalette, type CommandGroup } from "./CommandPalette";
import { useCommandPaletteShortcut } from "./use-command-palette-shortcut";

function buildGroups() {
  const openRuns = vi.fn();
  const openFindings = vi.fn();
  const openPlan = vi.fn();
  const groups: CommandGroup[] = [
    {
      label: "Go to",
      items: [
        { id: "runs", label: "Go to Runs", icon: "play_circle", hint: "G R", onSelect: openRuns },
        { id: "findings", label: "Go to Findings", onSelect: openFindings },
      ],
    },
    {
      label: "Catalog",
      items: [
        { id: "llm07", label: "System prompt leakage", keywords: ["LLM07"], onSelect: openPlan },
      ],
    },
  ];
  return { groups, openRuns, openFindings, openPlan };
}

describe("CommandPalette", () => {
  it("command_palette_filters_by_label_and_keywords", async () => {
    const { groups } = buildGroups();
    render(<CommandPalette open onOpenChange={vi.fn()} groups={groups} />);
    const input = screen.getByRole("combobox", { name: /Search runs/ });
    await expectNoAxeViolations(screen.getByRole("dialog", { name: "Command palette" }));
    expect(screen.getAllByRole("option")).toHaveLength(3);
    await userEvent.type(input, "llm07");
    expect(screen.getAllByRole("option").map((option) => option.textContent)).toStrictEqual([
      "System prompt leakage",
    ]);
    expect(screen.getByRole("group", { name: "Catalog" })).toBeInTheDocument();
  });

  it("command_palette_arrow_keys_move_and_enter_runs_the_command", async () => {
    const { groups, openFindings } = buildGroups();
    const onOpenChange = vi.fn();
    render(<CommandPalette open onOpenChange={onOpenChange} groups={groups} />);
    const input = screen.getByRole("combobox");
    expect(screen.getByRole("option", { name: /Go to Runs/ })).toHaveAttribute(
      "aria-selected",
      "true",
    );
    await userEvent.type(input, "{ArrowDown}");
    expect(input).toHaveAttribute(
      "aria-activedescendant",
      screen.getByRole("option", { name: "Go to Findings" }).id,
    );
    await userEvent.type(
      input,
      "{ArrowDown}{ArrowDown}{ArrowUp}{ArrowUp}{ArrowUp}{ArrowDown}{Enter}",
    );
    expect(openFindings).toHaveBeenCalledOnce();
    expect(onOpenChange).toHaveBeenCalledWith(false);
  });

  it("command_palette_click_runs_the_command", async () => {
    const { groups, openPlan } = buildGroups();
    render(<CommandPalette open onOpenChange={vi.fn()} groups={groups} />);
    await userEvent.click(screen.getByRole("option", { name: "System prompt leakage" }));
    expect(openPlan).toHaveBeenCalledOnce();
  });

  it("command_palette_without_matches_says_no_results_and_enter_does_nothing", async () => {
    const { groups, openRuns } = buildGroups();
    render(<CommandPalette open onOpenChange={vi.fn()} groups={groups} />);
    const input = screen.getByRole("combobox");
    await userEvent.type(input, "zzz{ArrowDown}{ArrowUp}{Enter}");
    expect(screen.getByText("No results for “zzz”.")).toBeInTheDocument();
    expect(input).not.toHaveAttribute("aria-activedescendant");
    expect(openRuns).not.toHaveBeenCalled();
  });

  it("command_palette_escape_closes_and_clears_the_query", async () => {
    const { groups } = buildGroups();
    const onOpenChange = vi.fn();
    const { rerender } = render(
      <CommandPalette open onOpenChange={onOpenChange} groups={groups} />,
    );
    await userEvent.type(screen.getByRole("combobox"), "runs");
    await userEvent.keyboard("{Escape}");
    expect(onOpenChange).toHaveBeenCalledWith(false);
    rerender(<CommandPalette open={false} onOpenChange={onOpenChange} groups={groups} />);
    rerender(<CommandPalette open onOpenChange={onOpenChange} groups={groups} />);
    expect(screen.getByRole("combobox")).toHaveValue("");
  });

  it("command_palette_other_keys_type_normally", () => {
    const { groups } = buildGroups();
    render(<CommandPalette open onOpenChange={vi.fn()} groups={groups} />);
    fireEvent.keyDown(screen.getByRole("combobox"), { key: "a" });
    expect(screen.getAllByRole("option")).toHaveLength(3);
  });
});

describe("useCommandPaletteShortcut", () => {
  it("shortcut_ctrl_or_cmd_k_opens_and_other_keys_do_not", () => {
    const onOpen = vi.fn();
    const { unmount } = renderHook(() => {
      useCommandPaletteShortcut(onOpen);
    });
    fireEvent.keyDown(window, { key: "k", ctrlKey: true });
    fireEvent.keyDown(window, { key: "K", metaKey: true });
    fireEvent.keyDown(window, { key: "k" });
    fireEvent.keyDown(window, { key: "j", ctrlKey: true });
    expect(onOpen).toHaveBeenCalledTimes(2);
    unmount();
    fireEvent.keyDown(window, { key: "k", ctrlKey: true });
    expect(onOpen).toHaveBeenCalledTimes(2);
  });
});
