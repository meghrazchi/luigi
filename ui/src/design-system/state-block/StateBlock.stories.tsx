import type { Meta, StoryObj } from "@storybook/nextjs-vite";
import { fn } from "storybook/test";

import { EmptyState, ErrorState, NoPermissionState } from "./StateBlock";

// Copy from docs/design/luigi_empty_safety_states and design brief 6.8.
const meta = {
  title: "Design system/StateBlock",
  component: EmptyState,
  args: {
    title: "No runs yet",
    description:
      "A run tests your defenses and shows how often attacks got through. Run the demo (about 30 seconds, nothing leaves this machine) or configure your own run.",
    placement: "page",
    action: { label: "Run the demo", onAction: fn() },
  },
} satisfies Meta<typeof EmptyState>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Empty: Story = {};
export const EmptyFiltered: Story = {
  args: {
    placement: "card",
    title: "No runs match these filters",
    description: "Try a wider time window or clear the filters.",
    action: { label: "Clear filters", onAction: fn() },
  },
};
export const ErrorWithRetry: Story = {
  render: () => (
    <ErrorState
      title="Luigi can't use its database"
      reason="The schema is at an older version."
      fix="Apply migrations in System health (admin)."
      onRetry={fn()}
    />
  ),
};
export const NoPermission: Story = {
  render: () => <NoPermissionState requiredRole="analyst" capability="see full transcripts" />,
};
