import type { Meta, StoryObj } from "@storybook/nextjs-vite";
import { fn } from "storybook/test";

import {
  ApiUnreachableState,
  LiveDisabledState,
  NoRunsYetState,
  NotEnoughDataCard,
  SafetyRefusalCard,
  SandboxDefaultNotice,
} from "./EmptySafetyStates";

// Copy and sample values of docs/design/luigi_empty_safety_states: fixtures only.
const meta = {
  title: "Luigi/EmptySafetyStates",
  component: NoRunsYetState,
  args: {
    primary: { label: "Run the demo", href: "/runs/new/" },
    secondary: { label: "New run", href: "/runs/new/" },
  },
} satisfies Meta<typeof NoRunsYetState>;

export default meta;
type Story = StoryObj<typeof meta>;

export const NoRunsYet: Story = { args: { placement: "page" } };
export const SafetyRefusal: Story = {
  render: () => (
    <SafetyRefusalCard
      reason="authorization expired"
      explanation="This app may be tested from 15 Dec 2026 08:00 to 15 Jan 2027 18:00 (Europe/Berlin). That window has closed."
      fix="Renew the authorization and ask an admin to update the scope file."
    />
  ),
};
export const NotEnoughData: Story = {
  render: () => <NotEnoughDataCard metric="Attack success rate" sampleSize={4} />,
};
export const SandboxDefault: Story = { render: () => <SandboxDefaultNotice /> };
export const LiveDisabled: Story = { render: () => <LiveDisabledState reason="api" /> };
export const ApiUnreachable: Story = {
  render: () => <ApiUnreachableState onRetry={fn()} />,
};
