import type { Meta, StoryObj } from "@storybook/nextjs-vite";

import { targetCheckFixture } from "@/test-support/catalog-targets/fixtures";

import { TargetCheckResults } from "./TargetCheckResults";

const meta = {
  title: "Luigi/Targets/TargetCheckResults",
  component: TargetCheckResults,
  args: { check: targetCheckFixture },
} satisfies Meta<typeof TargetCheckResults>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Passing: Story = {};
export const Failing: Story = {
  args: {
    check: {
      ...targetCheckFixture,
      auth: "rejected",
      reply_found: false,
      problem: "the app answered HTTP 401",
    },
  },
};
