import type { Meta, StoryObj } from "@storybook/nextjs-vite";
import { fn } from "storybook/test";

import { LiveBar } from "./LiveBar";

// Copy of docs/design/luigi_live_run_confirm and design brief 2.7.
const meta = {
  title: "Luigi/LiveBar",
  component: LiveBar,
  args: {
    targetName: "support-bot-staging",
    environment: "staging",
    status: "nothing has been sent yet",
    action: { label: "Cancel to sandbox", onAction: fn() },
  },
} satisfies Meta<typeof LiveBar>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Preparing: Story = {};
export const Running: Story = {
  args: { status: "Run 01M9… running", action: { label: "Abort", onAction: fn() } },
};
export const Production: Story = { args: { environment: "production", targetName: "support-bot" } };
