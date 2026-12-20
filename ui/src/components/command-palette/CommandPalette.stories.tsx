import type { Meta, StoryObj } from "@storybook/nextjs-vite";
import { fn } from "storybook/test";

import { CommandPalette } from "./CommandPalette";

// Groups and labels of docs/design/luigi_command_palette_active_runs: fixtures only.
const meta = {
  title: "Luigi/CommandPalette",
  component: CommandPalette,
  args: {
    open: true,
    onOpenChange: fn(),
    groups: [
      {
        label: "Commands",
        items: [
          {
            id: "new-run",
            label: "New sandbox run for OWASP LLM07",
            icon: "play_arrow",
            hint: "Enter",
            onSelect: fn(),
          },
          {
            id: "compare",
            label: "Compare last two runs",
            icon: "compare_arrows",
            hint: "G C",
            onSelect: fn(),
          },
        ],
      },
      {
        label: "Catalog & Findings",
        items: [
          {
            id: "llm07",
            label: "OWASP LLM07 · System Prompt Leakage",
            keywords: ["LLM07"],
            onSelect: fn(),
          },
          { id: "fnd", label: "FND-01J9V · System prompt extraction via YAML", onSelect: fn() },
        ],
      },
    ],
  },
} satisfies Meta<typeof CommandPalette>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Results: Story = {};
export const Empty: Story = { args: { groups: [] } };
