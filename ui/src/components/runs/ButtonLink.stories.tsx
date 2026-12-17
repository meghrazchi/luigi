import type { Meta, StoryObj } from "@storybook/nextjs-vite";

import { ButtonLink } from "./ButtonLink";

const meta = {
  title: "Luigi/Runs/ButtonLink",
  component: ButtonLink,
  args: { href: "/runs/new/", children: "New run" },
} satisfies Meta<typeof ButtonLink>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Primary: Story = { args: { variant: "primary" } };
export const Secondary: Story = {};
export const Ghost: Story = {
  args: { variant: "ghost", icon: "arrow_back", children: "Run summary" },
};
