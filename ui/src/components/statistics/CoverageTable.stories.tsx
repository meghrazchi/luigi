import type { Meta, StoryObj } from "@storybook/nextjs-vite";

import { plansFixture } from "@/test-support/catalog-targets/fixtures";
import {
  atlasCoverage,
  atlasRates,
  owaspCoverage,
  owaspRates,
} from "@/test-support/statistics-fixtures";

import { AtlasCoverageTable, OwaspCoverageTable } from "./CoverageTable";

// Rows of docs/design/luigi_owasp_atlas_compliance_matrix, used as fixtures only (ADR-0063).
const meta = {
  title: "Luigi/Statistics/CoverageTable",
  component: OwaspCoverageTable,
  args: { items: owaspCoverage, rates: owaspRates, plans: plansFixture.plans, locale: "en-GB" },
} satisfies Meta<typeof OwaspCoverageTable>;

export default meta;
type Story = StoryObj<typeof meta>;

export const OwaspLlmTop10: Story = {};
export const NothingTested: Story = { args: { items: [], rates: [], plans: [] } };
export const MitreAtlas: Story = {
  render: () => <AtlasCoverageTable items={atlasCoverage} rates={atlasRates} locale="en-GB" />,
};
