import type { Meta, StoryObj } from "@storybook/nextjs-vite";

import { KpiTile } from "./KpiTile";

// Sample numbers from docs/design/luigi_run_summary, used as fixtures only (ADR-0063).
const meta = {
  title: "Design system/KpiTile",
  component: KpiTile,
  args: {
    label: "Attack success rate",
    value: "52.2%",
    detail: "95% range 42.0–62.2% · n = 90",
  },
} satisfies Meta<typeof KpiTile>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Rate: Story = {};
export const Status: Story = {
  args: {
    label: "Engine health",
    value: "All clean",
    valueSize: "headline",
    valueClassName: "text-telemetry-blue",
    detail: "0 errors · 0 timeouts · 1,440 finished",
  },
};
export const NotEnoughData: Story = {
  args: {
    value: "Not enough data (n = 4)",
    valueSize: "headline",
    border: "dashed",
    detail: "At least 10 decided attempts are needed for a meaningful rate. Run more trials.",
  },
};
