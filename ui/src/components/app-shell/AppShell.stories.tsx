import type { Meta, StoryObj } from "@storybook/nextjs-vite";
import { fn } from "storybook/test";

import { EmptyState } from "@/design-system/state-block/StateBlock";

import { PageHeader } from "../page-header/PageHeader";
import { AppShell } from "./AppShell";

const meta = {
  title: "Luigi/AppShell",
  component: AppShell,
  parameters: { layout: "fullscreen" },
  args: {
    currentSection: "runs",
    modeLabel: "Sandbox · Local",
    user: { displayName: "Local user", roles: ["all roles"], timeZone: "Europe/Berlin" },
    onNavigate: fn(),
    children: (
      <>
        <PageHeader
          title="Runs"
          job="Find any run, see what is running, and continue an interrupted one."
        />
        <EmptyState
          title="No runs yet"
          description="A run tests your defenses and shows how often attacks got through."
        />
      </>
    ),
  },
} satisfies Meta<typeof AppShell>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Sandbox: Story = {};
export const LiveFlow: Story = {
  args: {
    live: {
      targetName: "support-bot-staging",
      environment: "staging",
      status: "nothing has been sent yet",
      action: { label: "Cancel to sandbox", onAction: fn() },
    },
  },
};
export const Mobile: Story = { globals: { viewport: { value: "mobile1" } } };
