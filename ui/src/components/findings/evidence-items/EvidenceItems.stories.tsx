import type { Meta, StoryObj } from "@storybook/nextjs-vite";

import { fixtureEvidence } from "../findings-fixtures";
import { evidenceItemsOf } from "../transcript-model";
import { EvidenceItems } from "./EvidenceItems";

const meta = {
  title: "Luigi/Findings/EvidenceItems",
  component: EvidenceItems,
  args: { items: evidenceItemsOf(fixtureEvidence.events), timeZone: "UTC" },
} satisfies Meta<typeof EvidenceItems>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Default: Story = {};
