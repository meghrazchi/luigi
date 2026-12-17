import type { Meta, StoryObj } from "@storybook/nextjs-vite";

import { ActionLink } from "./ActionLink";

const meta = {
  title: "Luigi/Statistics/ActionLink",
  component: ActionLink,
  args: { href: "/runs/new/", icon: "play_arrow", children: "New run" },
} satisfies Meta<typeof ActionLink>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Primary: Story = {};
export const Secondary: Story = {
  args: { variant: "secondary", icon: undefined, children: "All runs" },
};
