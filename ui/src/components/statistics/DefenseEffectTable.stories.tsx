import type { Meta, StoryObj } from "@storybook/nextjs-vite";

import { defenseEffect } from "@/test-support/statistics-fixtures";

import { DefenseEffectTable } from "./DefenseEffectTable";

const meta = {
  title: "Luigi/Statistics/DefenseEffectTable",
  component: DefenseEffectTable,
  args: {
    locale: "en-GB",
    effects: [
      defenseEffect,
      {
        ...defenseEffect,
        technique_id: "memory-write",
        difference: { point: 0.05, interval: { lower: -0.2, upper: 0.3 } },
      },
      {
        ...defenseEffect,
        technique_id: "token-amplification",
        difference: { status: "not-enough-data", first_decisive: 4, second_decisive: 5 },
      },
    ],
  },
} satisfies Meta<typeof DefenseEffectTable>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Default: Story = {};
