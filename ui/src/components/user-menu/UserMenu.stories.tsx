import type { Meta, StoryObj } from "@storybook/nextjs-vite";

import { UserMenu } from "./UserMenu";

const meta = {
  title: "Luigi/UserMenu",
  component: UserMenu,
  args: { displayName: "Local user", roles: ["all roles"], timeZone: "Europe/Berlin" },
} satisfies Meta<typeof UserMenu>;

export default meta;
type Story = StoryObj<typeof meta>;

export const LocalMode: Story = {};
export const TeamMember: Story = { args: { displayName: "Sam", roles: ["analyst", "runner"] } };
