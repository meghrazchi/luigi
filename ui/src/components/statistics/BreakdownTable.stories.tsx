import type { Meta, StoryObj } from "@storybook/nextjs-vite";

import {
  directOverride,
  memoryWrite,
  owaspRates,
  unboundedUse,
} from "@/test-support/statistics-fixtures";

import { BreakdownTable } from "./BreakdownTable";

const meta = {
  title: "Luigi/Statistics/BreakdownTable",
  component: BreakdownTable,
  args: {
    caption: "Attack success rate by technique",
    groupName: "Technique",
    rows: [directOverride, memoryWrite, unboundedUse],
    modes: null,
    locale: "en-GB",
  },
} satisfies Meta<typeof BreakdownTable>;

export default meta;
type Story = StoryObj<typeof meta>;

export const ByTechnique: Story = {};
export const ByOwaspCategory: Story = {
  args: {
    caption: "Attack success rate by OWASP LLM category",
    groupName: "OWASP LLM category",
    rows: owaspRates,
  },
};
export const BothModesLabeled: Story = { args: { modes: ["sandbox", "live"] } };
