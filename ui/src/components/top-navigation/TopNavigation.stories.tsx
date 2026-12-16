import type { Meta, StoryObj } from "@storybook/nextjs-vite";
import { fn } from "storybook/test";

import { TopNavigation } from "./TopNavigation";

const meta = {
  title: "Luigi/TopNavigation",
  component: TopNavigation,
  parameters: { layout: "fullscreen" },
  args: {
    currentSection: "runs",
    modeLabel: "Sandbox · Local",
    user: { displayName: "Local user", roles: ["all roles"], timeZone: "Europe/Berlin" },
    onOpenSearch: fn(),
    onOpenNavigation: fn(),
  },
} satisfies Meta<typeof TopNavigation>;

export default meta;
type Story = StoryObj<typeof meta>;

export const RunsSelected: Story = {};
export const NoSectionSelected: Story = { args: { currentSection: undefined } };
export const Live: Story = { args: { live: true } };
export const Mobile: Story = { globals: { viewport: { value: "mobile1" } } };
