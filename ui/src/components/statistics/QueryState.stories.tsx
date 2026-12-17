import type { Meta, StoryObj } from "@storybook/nextjs-vite";

import { QueryState } from "./QueryState";

const meta = {
  title: "Luigi/Statistics/QueryState",
  component: QueryState<string>,
  args: {
    loadingLabel: "Loading the statistics",
    errorTitle: "The statistics could not be loaded",
    query: {
      data: "52.2% (42.0–62.2%) · n = 90",
      isPending: false,
      error: null,
      refetch: () => undefined,
    },
    children: (data: string) => <p className="text-body-md text-on-surface">{data}</p>,
  },
} satisfies Meta<typeof QueryState<string>>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Loaded: Story = {};
export const Loading: Story = {
  args: { query: { data: undefined, isPending: true, error: null, refetch: () => undefined } },
};
export const Failed: Story = {
  args: {
    query: {
      data: undefined,
      isPending: false,
      error: { message: "Luigi can't use its database", hint: "Start PostgreSQL, then try again." },
      refetch: () => undefined,
    },
  },
};
