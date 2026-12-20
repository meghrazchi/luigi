import type { Meta, StoryObj } from "@storybook/nextjs-vite";
import { fn } from "storybook/test";

import { FindingsFilters } from "./FindingsFilters";

// Severity counts of docs/design/luigi_findings_list, used as a fixture only (ADR-0063).
const meta = {
  title: "Luigi/Findings/FindingsFilters",
  component: FindingsFilters,
  args: {
    severityCounts: { critical: 2, high: 9, medium: 14, low: 6 },
    severities: new Set(),
    onToggleSeverity: fn(),
    onClearSeverities: fn(),
    categories: ["21-ai-ml-llm"],
    category: null,
    onCategoryChange: fn(),
    mode: "sandbox",
    onModeChange: fn(),
    triage: "open",
    onTriageChange: fn(),
    locale: "en-GB",
  },
} satisfies Meta<typeof FindingsFilters>;

export default meta;
type Story = StoryObj<typeof meta>;

export const AllSeverities: Story = {};
export const CriticalOnly: Story = { args: { severities: new Set(["critical"] as const) } };
export const Live: Story = { args: { mode: "live" } };
export const EveryState: Story = { args: { triage: "all" } };
