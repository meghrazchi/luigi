import type { Meta, StoryObj } from "@storybook/nextjs-vite";

import { Chip } from "./Chip";

const meta = {
  title: "Design system/Chip",
  component: Chip,
  args: { children: "Sandbox · Local" },
} satisfies Meta<typeof Chip>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Neutral: Story = {};
export const Info: Story = { args: { tone: "info", children: "Completed" } };
export const Success: Story = {
  args: { tone: "success", icon: "verified_user", children: "Verified" },
};
export const Attention: Story = { args: { tone: "attention", shape: "tag", children: "High" } };
export const Warning: Story = { args: { tone: "warning", shape: "tag", children: "Inconclusive" } };
export const Danger: Story = { args: { tone: "danger", children: "LIVE" } };
