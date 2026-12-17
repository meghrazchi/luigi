import type { ApiSchema } from "@/data/api-client/api-client";
import { Chip, type ChipTone } from "@/design-system/chip/Chip";

/** The answer of `POST /targets/{target_id}/check`. */
export type TargetCheck = ApiSchema<"TargetCheck">;

type CheckStatus = "pass" | "fail" | "note";

const statusPresentations: Record<CheckStatus, { tone: ChipTone; icon: string }> = {
  pass: { tone: "info", icon: "check_circle" },
  fail: { tone: "attention", icon: "cancel" },
  note: { tone: "warning", icon: "info" },
};

interface CheckRow {
  label: string;
  status: CheckStatus;
  result: string;
}

function authRow(auth: string): CheckRow {
  if (auth === "accepted") {
    return { label: "Authentication", status: "pass", result: "Accepted" };
  }
  if (auth === "rejected") {
    return { label: "Authentication", status: "fail", result: "Rejected (HTTP 401 or 403)" };
  }
  return { label: "Authentication", status: "fail", result: "No answer" };
}

function checkRows(check: TargetCheck): CheckRow[] {
  return [
    {
      label: "Scope (host and port in scope, window valid)",
      status: "pass",
      result: "Allowed",
    },
    authRow(check.auth),
    {
      label: "Reply mapping",
      status: check.reply_found ? "pass" : "fail",
      result: check.reply_found ? "Reply text found" : "Reply text not found",
    },
    {
      label: "App answered ready",
      status: check.reply_says_ready ? "pass" : "note",
      result: check.reply_says_ready ? "Yes" : "No",
    },
    {
      label: "Tool-call trace",
      status: check.tool_call_trace ? "pass" : "note",
      result: check.tool_call_trace ? "Readable" : "Not mapped: tool-call tests are skipped",
    },
    {
      label: "Usage reporting",
      status: check.usage_reported ? "pass" : "note",
      result: check.usage_reported ? "Reported" : "Not reported: tokens are estimated",
    },
    ...check.canaries.map((canary): CheckRow => ({
      label: `Canary: ${canary.location}`,
      status: canary.planted ? "pass" : "note",
      result: canary.planted ? "Planted" : "Not planted yet",
    })),
  ];
}

/**
 * The checklist of one target check (design `luigi_target_check_canaries`, brief 4.19). Every
 * result has a word and an icon, never colour alone. The check reports no text from the app.
 */
export function TargetCheckResults({ check }: { check: TargetCheck }) {
  return (
    <div className="flex flex-col gap-sm">
      <ul aria-label="Target check results" className="flex flex-col gap-sm">
        {checkRows(check).map((row) => {
          const presentation = statusPresentations[row.status];
          return (
            <li
              key={row.label}
              className="flex flex-wrap items-center justify-between gap-sm rounded border border-outline bg-surface p-md text-body-md"
            >
              <span>{row.label}</span>
              <Chip tone={presentation.tone} icon={presentation.icon}>
                {row.result}
              </Chip>
            </li>
          );
        })}
      </ul>
      {check.problem !== null && (
        <p role="alert" className="text-label-sm text-rust-terracotta">
          The request failed: {check.problem}
        </p>
      )}
    </div>
  );
}
