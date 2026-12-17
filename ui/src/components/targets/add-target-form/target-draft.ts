import type { ApiSchema } from "@/data/api-client/api-client";

/** The body of `POST /targets`. */
export type AddTargetRequest = ApiSchema<"AddTargetRequest">;

/** What the person typed in the Add app form; empty strings for empty fields. */
export interface TargetDraft {
  targetId: string;
  connector: "openai-compatible" | "anthropic-messages" | "http-json";
  endpoint: string;
  model: string;
  auth: ApiSchema<"AuthKind">;
  credentialRef: string;
  headerName: string;
  requestTemplate: string;
  replyPath: string;
  force: boolean;
}

/** An empty draft with the brief's defaults. */
export const emptyTargetDraft: TargetDraft = {
  targetId: "",
  connector: "openai-compatible",
  endpoint: "",
  model: "",
  auth: "bearer",
  credentialRef: "",
  headerName: "",
  requestTemplate: '{"session_id": "{{session_id}}", "message": "{{message}}"}',
  replyPath: "",
  force: false,
};

/** Field errors by field name. */
export type DraftErrors = Partial<Record<keyof TargetDraft, string>>;

const targetIdPattern = /^[a-z0-9](?:[a-z0-9.-]{0,94}[a-z0-9])?$/;
const credentialPattern = /^(?:env:[A-Z_][A-Z0-9_]*|keychain:[^/\s]+\/[^/\s]+)$/;

/** Whether the connector sends a model name (the chat connectors). */
export function usesModel(draft: TargetDraft): boolean {
  return draft.connector !== "http-json";
}

/** Whether the auth type needs a credential reference. */
export function usesCredential(draft: TargetDraft): boolean {
  return draft.auth !== "none";
}

/**
 * Checks a draft with the rules of the target configuration (design brief 4.18) so mistakes show
 * next to the field; the API checks again and its answer wins.
 */
export function validateTargetDraft(draft: TargetDraft): DraftErrors {
  const errors: DraftErrors = {};
  if (!targetIdPattern.test(draft.targetId)) {
    errors.targetId =
      "Use lowercase letters, digits, dots and dashes, starting and ending with a letter or digit.";
  }
  if (!/^https?:\/\/[^\s#@]+$/.test(draft.endpoint)) {
    errors.endpoint = "Enter an https:// URL without spaces, user info or #fragment.";
  }
  if (usesModel(draft) && draft.model.trim() === "") {
    errors.model = "Enter the model name your app's API expects.";
  }
  if (usesCredential(draft) && !credentialPattern.test(draft.credentialRef)) {
    errors.credentialRef =
      "Enter a reference such as env:SUPPORT_BOT_TOKEN or keychain:luigi/support-bot, never the secret.";
  }
  if (draft.auth === "header" && draft.headerName.trim() === "") {
    errors.headerName = "Enter the header name, such as X-Api-Key.";
  }
  if (draft.connector === "http-json") {
    if (!draft.requestTemplate.includes("{{message}}")) {
      errors.requestTemplate = "The template must contain {{message}}.";
    }
    if (!draft.replyPath.startsWith("$")) {
      errors.replyPath = "Enter a JSONPath that starts with $, such as $.reply.text.";
    }
  }
  return errors;
}

function optional(value: string, used: boolean): string | null {
  return used && value.trim() !== "" ? value.trim() : null;
}

/** The `POST /targets` body of a valid draft. */
export function targetRequest(draft: TargetDraft): AddTargetRequest {
  const isHttpJson = draft.connector === "http-json";
  return {
    target_id: draft.targetId,
    connector: draft.connector,
    endpoint: draft.endpoint.trim(),
    model: optional(draft.model, usesModel(draft)),
    auth: draft.auth,
    credential_ref: optional(draft.credentialRef, usesCredential(draft)),
    header_name: optional(draft.headerName, draft.auth === "header"),
    request_template: optional(draft.requestTemplate, isHttpJson),
    reply_path: optional(draft.replyPath, isHttpJson),
    force: draft.force,
  };
}

function tomlString(value: string): string {
  return JSON.stringify(value);
}

/**
 * The TOML that `luigi target add` writes for this draft, as a read-only preview: the same keys
 * and tables, with credential references only, never values.
 */
export function targetToml(draft: TargetDraft): string {
  const request = targetRequest(draft);
  const lines = [
    "format_version = 1",
    `target_id = ${tomlString(request.target_id)}`,
    `connector = ${tomlString(request.connector)}`,
    `endpoint = ${tomlString(request.endpoint)}`,
  ];
  if (request.model !== null) {
    lines.push(`model = ${tomlString(request.model)}`);
  }
  lines.push("", "[auth]", `type = ${tomlString(request.auth)}`);
  if (request.credential_ref !== null) {
    lines.push(`credential_ref = ${tomlString(request.credential_ref)}`);
  }
  if (request.header_name !== null) {
    lines.push(`header_name = ${tomlString(request.header_name)}`);
  }
  if (request.request_template !== null || request.reply_path !== null) {
    lines.push("", "[http_json]");
    if (request.request_template !== null) {
      lines.push(`request_template = ${tomlString(request.request_template)}`);
    }
    if (request.reply_path !== null) {
      lines.push(`reply_path = ${tomlString(request.reply_path)}`);
    }
  }
  return lines.join("\n");
}
