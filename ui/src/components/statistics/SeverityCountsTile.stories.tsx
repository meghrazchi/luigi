import type { Meta, StoryObj } from "@storybook/nextjs-vite";

import { SeverityCountsTile } from "./SeverityCountsTile";

// "Open findings" of docs/design/luigi_overview_mobile, used as fixtures only (ADR-0063).
const meta = {
  title: "Luigi/Statistics/SeverityCountsTile",
  component: SeverityCountsTile,
  args: {
    locale: "en-GB",
    severities: [
      ...Array<"critical">(2).fill("critical"),
      ...Array<"high">(9).fill("high"),
      ...Array<"medium">(14).fill("medium"),
      ...Array<"low">(6).fill("low"),
    ],
  },
} satisfies Meta<typeof SeverityCountsTile>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Default: Story = {};
export const NoFindings: Story = { args: { severities: [] } };
