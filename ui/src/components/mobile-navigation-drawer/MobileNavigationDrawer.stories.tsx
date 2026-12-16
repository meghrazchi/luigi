import type { Meta, StoryObj } from "@storybook/nextjs-vite";
import { fn } from "storybook/test";

import { MobileNavigationDrawer } from "./MobileNavigationDrawer";

// docs/design/luigi_mobile_navigation_drawer; the 31 findings badge is design sample data.
const meta = {
  title: "Luigi/MobileNavigationDrawer",
  component: MobileNavigationDrawer,
  args: {
    open: true,
    onOpenChange: fn(),
    currentSection: "overview",
    displayName: "Local user",
    modeLabel: "Sandbox · Local",
  },
} satisfies Meta<typeof MobileNavigationDrawer>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Default: Story = {};
export const AsDesigned: Story = {
  args: { badgeCounts: { findings: 31 }, newRun: { label: "New Sandbox Run", href: "/runs/new/" } },
};
