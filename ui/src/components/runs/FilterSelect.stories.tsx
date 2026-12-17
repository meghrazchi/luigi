import type { Meta, StoryObj } from "@storybook/nextjs-vite";

import { FilterSelect } from "./FilterSelect";

const meta = {
  title: "Luigi/Runs/FilterSelect",
  component: FilterSelect,
  args: {
    label: "Status",
    value: "all",
    onValueChange: () => undefined,
    options: [
      { value: "all", label: "All" },
      { value: "running", label: "Running" },
      { value: "interrupted", label: "Interrupted" },
    ],
  },
} satisfies Meta<typeof FilterSelect>;

export default meta;
type Story = StoryObj<typeof meta>;

export const AllStatuses: Story = {};
export const Interrupted: Story = { args: { value: "interrupted" } };
