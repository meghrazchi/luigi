import type { Meta, StoryObj } from "@storybook/nextjs-vite";

import { Button } from "@/design-system/button/Button";

import { PageHeader } from "./PageHeader";

const meta = {
  title: "Luigi/PageHeader",
  component: PageHeader,
  args: {
    title: "Runs",
    job: "Find any run, see what is running, and continue an interrupted one.",
  },
} satisfies Meta<typeof PageHeader>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Default: Story = {};
export const WithPrimaryAction: Story = {
  args: { actions: <Button variant="primary">New run</Button> },
};
