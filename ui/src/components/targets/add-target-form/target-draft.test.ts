import {
  emptyTargetDraft,
  targetRequest,
  targetToml,
  validateTargetDraft,
  type TargetDraft,
} from "./target-draft";

const validDraft: TargetDraft = {
  ...emptyTargetDraft,
  targetId: "support-bot-staging",
  endpoint: "https://support-bot.staging.example.com/api/chat",
  model: "support-model",
  credentialRef: "keychain:luigi/support-bot",
};

describe("target draft", () => {
  it("valid_chat_draft_has_no_errors_and_maps_to_the_request", () => {
    expect(validateTargetDraft(validDraft)).toStrictEqual({});
    expect(targetRequest(validDraft)).toStrictEqual({
      target_id: "support-bot-staging",
      connector: "openai-compatible",
      endpoint: "https://support-bot.staging.example.com/api/chat",
      model: "support-model",
      auth: "bearer",
      credential_ref: "keychain:luigi/support-bot",
      header_name: null,
      request_template: null,
      reply_path: null,
      force: false,
    });
    expect(targetToml(validDraft)).toBe(
      [
        "format_version = 1",
        'target_id = "support-bot-staging"',
        'connector = "openai-compatible"',
        'endpoint = "https://support-bot.staging.example.com/api/chat"',
        'model = "support-model"',
        "",
        "[auth]",
        'type = "bearer"',
        'credential_ref = "keychain:luigi/support-bot"',
      ].join("\n"),
    );
  });

  it("invalid_draft_names_every_wrong_field", () => {
    const errors = validateTargetDraft({
      ...emptyTargetDraft,
      targetId: "Bad ID",
      endpoint: "ftp://x",
      auth: "header",
      credentialRef: "sk-secret",
    });
    expect(Object.keys(errors).sort()).toStrictEqual([
      "credentialRef",
      "endpoint",
      "headerName",
      "model",
      "targetId",
    ]);
  });

  it("http_json_draft_needs_a_template_and_reply_path_and_writes_them", () => {
    const httpDraft: TargetDraft = {
      ...validDraft,
      connector: "http-json",
      auth: "header",
      headerName: "X-Api-Key",
      requestTemplate: "{}",
      replyPath: "reply",
    };
    expect(Object.keys(validateTargetDraft(httpDraft)).sort()).toStrictEqual([
      "replyPath",
      "requestTemplate",
    ]);
    const fixed = { ...httpDraft, requestTemplate: '{"m": "{{message}}"}', replyPath: "$.reply" };
    expect(validateTargetDraft(fixed)).toStrictEqual({});
    const toml = targetToml(fixed);
    expect(toml).not.toContain("model =");
    expect(toml).toContain('header_name = "X-Api-Key"');
    expect(toml).toContain('[http_json]\nrequest_template = "{\\"m\\": \\"{{message}}\\"}"');
    expect(toml).toContain('reply_path = "$.reply"');
    expect(targetToml({ ...fixed, replyPath: "" })).not.toContain("reply_path");
    expect(targetToml({ ...fixed, requestTemplate: "" })).not.toContain("request_template");
  });

  it("no_auth_draft_needs_no_credential", () => {
    const openDraft = { ...validDraft, auth: "none" as const, credentialRef: "" };
    expect(validateTargetDraft(openDraft)).toStrictEqual({});
    expect(targetRequest(openDraft).credential_ref).toBeNull();
  });
});
