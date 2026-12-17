import type { Meta, StoryObj } from "@storybook/nextjs-vite";

import { createdCanariesFixture } from "@/test-support/catalog-targets/fixtures";

import { CanaryTable } from "./CanaryTable";

const meta = {
  title: "Luigi/Targets/CanaryTable",
  component: CanaryTable,
  args: { planted: ["tenant-record", "document-collection"] },
} satisfies Meta<typeof CanaryTable>;

export default meta;
type Story = StoryObj<typeof meta>;

export const FromConfiguration: Story = {};
export const WithNewCanaries: Story = {
  args: { planted: ["tenant-record"], created: createdCanariesFixture.canaries },
};
export const NothingPlanted: Story = { args: { planted: [] } };
