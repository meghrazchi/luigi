import type { Meta, StoryObj } from "@storybook/nextjs-vite";

import { ButtonLink } from "./ButtonLink";

const meta = {
  title: "Luigi/ButtonLink",
  component: ButtonLink,
  args: { href: "/targets/new/", children: "Add app" },
} satisfies Meta<typeof ButtonLink>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Primary: Story = { args: { variant: "primary" } };
export const Secondary: Story = {};
export const WithIcon: Story = { args: { icon: "add", variant: "primary" } };
export const Ghost: Story = {
  args: { variant: "ghost", icon: "arrow_back", children: "Run summary" },
};
