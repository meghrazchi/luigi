import type { Meta, StoryObj } from "@storybook/nextjs-vite";

import { AddTargetForm } from "./AddTargetForm";
import { emptyTargetDraft } from "./target-draft";

const meta = {
  title: "Luigi/Targets/AddTargetForm",
  component: AddTargetForm,
  args: { onSubmit: () => undefined, onCancel: () => undefined },
} satisfies Meta<typeof AddTargetForm>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Empty: Story = {};
export const Filled: Story = {
  args: {
    initialDraft: {
      ...emptyTargetDraft,
      targetId: "support-bot-staging",
      endpoint: "https://support-bot.staging.example.com/api/chat",
      model: "support-model-small",
      credentialRef: "keychain:luigi/support-bot",
    },
  },
};
export const HttpJson: Story = {
  args: {
    initialDraft: {
      ...emptyTargetDraft,
      targetId: "json-app",
      connector: "http-json",
      auth: "header",
      headerName: "X-Api-Key",
      endpoint: "https://json.example.com/chat",
      credentialRef: "env:JSON_TOKEN",
      replyPath: "$.reply.text",
    },
  },
};
export const Saving: Story = { args: { submitting: true } };
