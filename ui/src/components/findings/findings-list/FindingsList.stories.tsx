import type { Meta, StoryObj } from "@storybook/nextjs-vite";

import { sortFindingRows, toFindingRows } from "../finding-model";
import { fixtureFindings, fixturePlanTitles } from "../findings-fixtures";
import { FindingsList } from "./FindingsList";

const rows = sortFindingRows(toFindingRows(fixtureFindings, fixturePlanTitles));

const meta = {
  title: "Luigi/Findings/FindingsList",
  component: FindingsList,
  args: { rows, mode: "sandbox", locale: "en-GB" },
} satisfies Meta<typeof FindingsList>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Default: Story = {};
export const WithoutCatalogTitles: Story = {
  args: { rows: sortFindingRows(toFindingRows(fixtureFindings, new Map())) },
};
export const Live: Story = {
  args: { mode: "live", rows: rows.map((row) => ({ ...row, modes: ["live" as const] })) },
};
export const Phone: Story = { globals: { viewport: { value: "mobile1" } } };
