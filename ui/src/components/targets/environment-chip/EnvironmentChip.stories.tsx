import type { Meta, StoryObj } from "@storybook/nextjs-vite";

import { EnvironmentChip } from "./EnvironmentChip";

const meta = {
  title: "Luigi/Targets/EnvironmentChip",
  component: EnvironmentChip,
  args: { environment: "staging" },
} satisfies Meta<typeof EnvironmentChip>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Staging: Story = {};
export const Production: Story = { args: { environment: "production" } };
