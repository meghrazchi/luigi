"use client";

import { useQueryClient } from "@tanstack/react-query";
import { useId, useRef, useState } from "react";

import {
  maxTriageReasonCharacters,
  triageNeedsReason,
  triageStateLabel,
  triageStates,
  type ExecutionMode,
  type Finding,
  type TriageRecord,
  type TriageState,
} from "@/components/findings/finding-model";
import { SeenAgainBadge, TriageChip } from "@/components/findings/triage-chip/TriageChip";
import { LocalTime } from "@/components/local-time/LocalTime";
import { Button } from "@/design-system/button/Button";
import { Chip } from "@/design-system/chip/Chip";
import { formatCount } from "@/design-system/format/number-format";
import { Panel } from "@/design-system/panel/Panel";
import { NoPermissionState } from "@/design-system/state-block/StateBlock";

import { describeApiError } from "../../runs/_runs/query-view";
import { useApiMutation } from "../../runs/_runs/use-api-mutation";
import { useHasRole } from "../../runs/_runs/use-has-role";

/** The role that may change a finding's triage (ADR-0027). */
const triageRole = "analyst";

/** Props of {@link TriageCard}. */
export interface TriageCardProps {
  finding: Finding;
  findingKey: string;
  /** The stored changes, newest first. */
  history: TriageRecord[];
  /** The mode a change is stored for: the mode the page was read in. */
  mode: ExecutionMode;
}

function HistoryEntry({ record }: { record: TriageRecord }) {
  return (
    <li className="flex flex-col gap-xs py-sm">
      <span className="flex flex-wrap items-center gap-sm text-label-sm text-on-surface-variant">
        <TriageChip state={record.state} />
        {record.key.execution_mode === "live" && (
          <Chip tone="danger" icon="sensors">
            LIVE
          </Chip>
        )}
        <span>
          by <span className="text-on-surface">{record.actor}</span>,{" "}
          <LocalTime utc={record.recorded_at} />
        </span>
      </span>
      {record.reason !== null && (
        <p className="whitespace-pre-wrap break-words text-body-md text-on-surface">
          {record.reason}
        </p>
      )}
    </li>
  );
}

/** Why a reason cannot be sent, or `undefined` when it can. */
function reasonProblem(state: TriageState, reason: string): string | undefined {
  // Counted in code points, as the server counts them.
  const characters = Array.from(reason.trim()).length;
  if (characters > maxTriageReasonCharacters) {
    return `Shorten the reason to at most ${formatCount(maxTriageReasonCharacters)} characters.`;
  }
  if (characters === 0 && triageNeedsReason(state)) {
    return `Say why: ${triageStateLabel(state).toLowerCase()} needs a reason.`;
  }
  return undefined;
}

/**
 * The finding's triage (ADR-0066 b; designs `findings_list` and `finding_detail_mobile`): its
 * state, "Seen again" when an attack got through after a fixed or accepted-risk mark, the
 * history with who, when and why, and for analysts a form to change it. On phones analysts also
 * get the design's "Accept risk" and "Mark fixed" bar. A reason is plain text a person typed: it
 * is shown as text, never as markup.
 */
export function TriageCard({ finding, findingKey, history, mode }: TriageCardProps) {
  const queryClient = useQueryClient();
  const canTriage = useHasRole(triageRole);
  const change = useApiMutation("/findings/{finding_key}/triage");
  const [state, setState] = useState<TriageState>(
    finding.triage_state === "open" ? "acknowledged" : finding.triage_state,
  );
  const [reason, setReason] = useState("");
  const [touched, setTouched] = useState(false);
  const reasonField = useRef<HTMLTextAreaElement>(null);
  const stateId = useId();
  const reasonId = useId();
  const problem = reasonProblem(state, reason);

  const send = (next: TriageState, text: string) => {
    const trimmed = text.trim();
    change.mutate(
      {
        path: { finding_key: findingKey },
        body: { state: next, reason: trimmed === "" ? null : trimmed, execution_mode: mode },
      },
      {
        onSuccess: () => {
          setReason("");
          setTouched(false);
          void queryClient.invalidateQueries({ queryKey: ["api"] });
        },
      },
    );
  };

  let failure = null;
  if (change.error !== null) {
    failure =
      change.error.status === 403 ? (
        <NoPermissionState requiredRole={triageRole} capability="change a finding's triage" />
      ) : (
        <p role="alert" className="text-body-md text-crimson-alert">
          {describeApiError(change.error).reason} {describeApiError(change.error).fix}
        </p>
      );
  }

  return (
    <Panel
      title="Triage"
      description="What the team decided; it never changes results or statistics."
    >
      <div className="flex flex-wrap items-center gap-sm">
        <TriageChip state={finding.triage_state} />
        {finding.seen_again !== null && <SeenAgainBadge seenAgain={finding.seen_again} detailed />}
      </div>
      {history.length === 0 ? (
        <p className="text-body-md text-on-surface-variant">No one has triaged this finding yet.</p>
      ) : (
        <ul
          aria-label="Triage history, newest first"
          className="flex flex-col divide-y divide-outline"
        >
          {history.map((record) => (
            <HistoryEntry
              key={`${record.key.execution_mode}-${record.recorded_at}-${record.state}`}
              record={record}
            />
          ))}
        </ul>
      )}
      {canTriage === false && (
        <p className="text-label-sm text-on-surface-variant">
          Changing the triage needs the{" "}
          <span className="font-mono text-mono-sm text-on-surface">{triageRole}</span> role.
        </p>
      )}
      {canTriage === true && (
        <form
          aria-label="Change the triage"
          className="flex flex-col gap-sm"
          onSubmit={(event) => {
            event.preventDefault();
            setTouched(true);
            if (problem === undefined) {
              send(state, reason);
            }
          }}
        >
          <label htmlFor={stateId} className="text-label-lg text-on-surface">
            New state
          </label>
          <select
            id={stateId}
            value={state}
            onChange={(event) => {
              setState(event.target.value as TriageState);
              change.reset();
            }}
            className="h-9 rounded border border-outline bg-surface px-md text-body-md text-on-surface"
          >
            {triageStates.map((option) => (
              <option key={option} value={option}>
                {triageStateLabel(option)}
                {triageNeedsReason(option) ? " (needs a reason)" : ""}
              </option>
            ))}
          </select>
          <label htmlFor={reasonId} className="text-label-lg text-on-surface">
            Reason{triageNeedsReason(state) ? "" : " (optional)"}
          </label>
          <textarea
            id={reasonId}
            ref={reasonField}
            value={reason}
            rows={3}
            aria-invalid={touched && problem !== undefined ? true : undefined}
            aria-describedby={`${reasonId}-hint`}
            onChange={(event) => {
              setReason(event.target.value);
            }}
            className="rounded border border-outline bg-surface p-sm text-body-md text-on-surface"
          />
          <span id={`${reasonId}-hint`} className="text-label-sm text-on-surface-variant">
            {touched && problem !== undefined
              ? problem
              : `Plain text, at most ${formatCount(maxTriageReasonCharacters)} characters. Stored with your name and the time, and audited.`}
          </span>
          <div>
            <Button type="submit" variant="primary" loading={change.isPending}>
              Save triage
            </Button>
          </div>
          {change.isSuccess && (
            <p role="status" className="text-body-md text-on-surface">
              Saved: this finding is now {triageStateLabel(change.data.record.state).toLowerCase()}.
            </p>
          )}
        </form>
      )}
      {failure}
      {canTriage === true && (
        <div className="fixed inset-x-0 bottom-0 z-10 grid grid-cols-2 gap-sm border-t border-outline bg-surface-container p-md md:hidden">
          <Button
            className="w-full"
            icon="shield"
            onClick={() => {
              setState("accepted-risk");
              setTouched(true);
              reasonField.current?.focus();
            }}
          >
            Accept risk
          </Button>
          <Button
            className="w-full"
            variant="primary"
            icon="check_circle"
            loading={change.isPending}
            onClick={() => {
              send("fixed", reason);
            }}
          >
            Mark fixed
          </Button>
        </div>
      )}
    </Panel>
  );
}
