import type { Meta, StoryObj } from "@storybook/nextjs-vite";

import { Button } from "./Button";

const meta = {
  title: "Design system/Button",
  component: Button,
  args: { children: "New run", variant: "primary" },
} satisfies Meta<typeof Button>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Primary: Story = {};
export const Accent: Story = { args: { variant: "accent", children: "New Sandbox Run" } };
export const Secondary: Story = { args: { variant: "secondary", children: "Export JSON / CSV" } };
export const Ghost: Story = { args: { variant: "ghost", children: "Open Compare" } };
export const Danger: Story = { args: { variant: "danger", children: "Stop" } };
export const WithIcon: Story = { args: { icon: "download", children: "Download" } };
export const Large: Story = { args: { size: "lg", children: "Run the demo" } };
export const Loading: Story = { args: { loading: true, children: "Starting" } };
export const DisabledWithReason: Story = {
  args: { disabled: true, disabledReason: "You need the runner role to start a run." },
};
