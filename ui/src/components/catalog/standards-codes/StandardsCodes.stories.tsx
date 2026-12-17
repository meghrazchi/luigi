import type { Meta, StoryObj } from "@storybook/nextjs-vite";

import { StandardsCodes } from "./StandardsCodes";

const meta = {
  title: "Luigi/Catalog/StandardsCodes",
  component: StandardsCodes,
  args: {
    plan: {
      owasp_llm: ["LLM01", "LLM07"],
      atlas_techniques: ["AML.T0051.000", "AML.T0054"],
      standards_mapping: "mapped",
    },
  },
} satisfies Meta<typeof StandardsCodes>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Compact: Story = {};
export const Full: Story = { args: { variant: "full" } };
export const Unmapped: Story = {
  args: { plan: { owasp_llm: [], atlas_techniques: [], standards_mapping: "unmapped" } },
};
