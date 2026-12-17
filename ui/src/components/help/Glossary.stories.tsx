import type { Meta, StoryObj } from "@storybook/nextjs-vite";

import { Glossary } from "./Glossary";
import { glossaryTerms } from "./glossary-terms";
import { StatisticalGuide } from "./StatisticalGuide";

const meta = {
  title: "Luigi/Help/Glossary",
  component: Glossary,
} satisfies Meta<typeof Glossary>;

export default meta;
type Story = StoryObj<typeof meta>;

export const AllTerms: Story = {};
export const FewTerms: Story = { args: { terms: glossaryTerms.slice(0, 5) } };
export const Guide: Story = { render: () => <StatisticalGuide /> };
