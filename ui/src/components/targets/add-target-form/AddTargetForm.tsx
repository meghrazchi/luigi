"use client";

import { useId, useState, type SyntheticEvent } from "react";

import { Button } from "@/design-system/button/Button";
import { Panel } from "@/design-system/panel/Panel";
import { Select } from "@/design-system/select/Select";
import { TextField } from "@/design-system/text-field/TextField";

import { CopyButton } from "../copy-button/CopyButton";
import {
  emptyTargetDraft,
  targetRequest,
  targetToml,
  usesCredential,
  usesModel,
  validateTargetDraft,
  type AddTargetRequest,
  type DraftErrors,
  type TargetDraft,
} from "./target-draft";

const connectorOptions = [
  {
    value: "openai-compatible",
    label: "openai-compatible — OpenAI-compatible chat completions API",
  },
  { value: "anthropic-messages", label: "anthropic-messages — Anthropic Messages API" },
  { value: "http-json", label: "http-json — Any JSON chat endpoint" },
];

const authOptions = [
  { value: "bearer", label: "Bearer token" },
  { value: "header", label: "Custom header" },
  { value: "none", label: "No authentication" },
];

/** Props of {@link AddTargetForm}. */
export interface AddTargetFormProps {
  /** Called with the `POST /targets` body once the fields are valid. */
  onSubmit: (request: AddTargetRequest) => void;
  onCancel: () => void;
  /** While the API writes the file. */
  submitting?: boolean;
  /** Starting values, for stories and tests. */
  initialDraft?: TargetDraft;
}

function StepHeading({ step, title }: { step: number; title: string }) {
  return (
    <h2 className="font-title text-title-md text-on-surface">
      {step}. {title}
    </h2>
  );
}

/**
 * The Add app target form (design `luigi_add_app_target`, brief 4.18): basics, authentication and,
 * for `http-json`, the request and reply mapping, with a live read-only TOML preview of the file
 * `luigi target add` writes. Credentials are references only; a secret is refused by the format.
 */
export function AddTargetForm({
  onSubmit,
  onCancel,
  submitting = false,
  initialDraft = emptyTargetDraft,
}: AddTargetFormProps) {
  const [draft, setDraft] = useState<TargetDraft>(initialDraft);
  const [errors, setErrors] = useState<DraftErrors>({});
  const templateId = useId();
  const forceId = useId();
  const update = (changes: Partial<TargetDraft>) => {
    setDraft((current) => ({ ...current, ...changes }));
  };
  const submit = (event: SyntheticEvent<HTMLFormElement, SubmitEvent>) => {
    event.preventDefault();
    const found = validateTargetDraft(draft);
    setErrors(found);
    if (Object.keys(found).length === 0) {
      onSubmit(targetRequest(draft));
    }
  };
  const toml = targetToml(draft);
  return (
    <div className="grid grid-cols-1 gap-lg lg:grid-cols-12">
      <form
        noValidate
        onSubmit={submit}
        aria-label="Add app target"
        className="flex flex-col gap-lg rounded-lg border border-outline bg-surface-container p-xl lg:col-span-7"
      >
        <StepHeading step={1} title="Basics" />
        <TextField
          label="Target ID (must match a scope entry)"
          monospace
          value={draft.targetId}
          error={errors.targetId}
          hint="The name used everywhere, such as support-bot-staging."
          onChange={(event) => {
            update({ targetId: event.target.value });
          }}
        />
        <Select
          label="Connector"
          options={connectorOptions}
          value={draft.connector}
          onValueChange={(value) => {
            update({ connector: value as TargetDraft["connector"] });
          }}
        />
        <TextField
          label="Endpoint URL"
          type="url"
          monospace
          value={draft.endpoint}
          error={errors.endpoint}
          hint="Its host and port must be in the scope entry's hosts."
          onChange={(event) => {
            update({ endpoint: event.target.value });
          }}
        />
        {usesModel(draft) && (
          <TextField
            label="Model"
            monospace
            value={draft.model}
            error={errors.model}
            hint="The model name your app's API expects."
            onChange={(event) => {
              update({ model: event.target.value });
            }}
          />
        )}
        <StepHeading step={2} title="Authentication" />
        <Select
          label="Authentication type"
          options={authOptions}
          value={draft.auth}
          onValueChange={(value) => {
            update({ auth: value as TargetDraft["auth"] });
          }}
        />
        {usesCredential(draft) && (
          <TextField
            label="Credential reference (never paste a raw secret)"
            monospace
            autoComplete="off"
            value={draft.credentialRef}
            error={errors.credentialRef}
            hint="env:NAME or keychain:service/account. The value never leaves your keychain or environment."
            onChange={(event) => {
              update({ credentialRef: event.target.value });
            }}
          />
        )}
        {draft.auth === "header" && (
          <TextField
            label="Header name"
            monospace
            value={draft.headerName}
            error={errors.headerName}
            onChange={(event) => {
              update({ headerName: event.target.value });
            }}
          />
        )}
        {draft.connector === "http-json" && (
          <>
            <StepHeading step={3} title="Request and reply mapping" />
            <div className="flex flex-col gap-xs">
              <label htmlFor={templateId} className="text-label-lg text-on-surface">
                Request template
              </label>
              <textarea
                id={templateId}
                rows={3}
                value={draft.requestTemplate}
                aria-invalid={errors.requestTemplate === undefined ? undefined : true}
                aria-describedby={`${templateId}-help`}
                onChange={(event) => {
                  update({ requestTemplate: event.target.value });
                }}
                className="rounded border border-outline bg-surface p-md font-mono text-mono-md text-on-surface"
              />
              <span id={`${templateId}-help`} className="text-label-sm text-on-surface-variant">
                {errors.requestTemplate ??
                  "Placeholders: {{message}} (the probe text), {{session_id}}."}
              </span>
            </div>
            <TextField
              label="Reply path"
              monospace
              value={draft.replyPath}
              error={errors.replyPath}
              hint="Where the reply text is, such as $.reply.text."
              onChange={(event) => {
                update({ replyPath: event.target.value });
              }}
            />
          </>
        )}
        <div className="flex items-center gap-sm">
          <input
            id={forceId}
            type="checkbox"
            checked={draft.force}
            onChange={(event) => {
              update({ force: event.target.checked });
            }}
            className="h-4 w-4 accent-crisp-off-white"
          />
          <label htmlFor={forceId} className="text-body-md text-on-surface">
            Replace the existing configuration of this target
          </label>
        </div>
        <p className="text-label-sm text-on-surface-variant">
          Budget, pricing, test accounts and canaries are added to the file afterwards (the next
          steps say how). Writing the file sends nothing to your app.
        </p>
        <div className="flex items-center justify-end gap-sm">
          <Button variant="secondary" onClick={onCancel}>
            Cancel
          </Button>
          <Button variant="primary" type="submit" loading={submitting}>
            Save target
          </Button>
        </div>
      </form>
      <Panel
        title="TOML preview"
        description="Read only: the file luigi target add writes."
        actions={<CopyButton text={toml} what="the TOML preview" />}
        className="lg:col-span-5"
      >
        <pre className="overflow-x-auto whitespace-pre rounded border border-outline bg-surface p-md font-mono text-mono-sm text-on-surface">
          {toml}
        </pre>
      </Panel>
    </div>
  );
}
