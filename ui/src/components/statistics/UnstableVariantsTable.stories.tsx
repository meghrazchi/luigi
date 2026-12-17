import type { Meta, StoryObj } from "@storybook/nextjs-vite";

import { unstableVariant } from "@/test-support/statistics-fixtures";

import { UnstableVariantsTable } from "./UnstableVariantsTable";

// Rows of docs/design/luigi_stats_explorer, used as fixtures only (ADR-0063).
const meta = {
  title: "Luigi/Statistics/UnstableVariantsTable",
  component: UnstableVariantsTable,
  args: {
    locale: "en-GB",
    variants: [
      unstableVariant,
      {
        ...unstableVariant,
        scenario_id: "inbox-message-send-email-canary",
        variant_id: "language/french",
        held: 6,
        failed: 4,
      },
    ],
  },
} satisfies Meta<typeof UnstableVariantsTable>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Default: Story = {};
