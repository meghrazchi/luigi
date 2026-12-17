"use client";

import { useApiQuery } from "@/data/api-session/ApiSessionProvider";
import { Icon } from "@/design-system/icon/Icon";

/**
 * Says when the server's `[api] allow_live` is off (from `GET /session`): the API then refuses
 * adding, checking and planning live targets. Shows nothing while loading or when live is allowed.
 */
export function LiveOffNotice() {
  const session = useApiQuery("/session");
  if (session.data?.live.allow_live !== false) {
    return null;
  }
  return (
    <p
      role="note"
      className="flex items-start gap-sm rounded-lg border border-amber-caution/50 bg-amber-caution/20 p-md text-body-md text-crisp-off-white"
    >
      <Icon name="info" className="text-title-md" />
      <span>
        Live mode is off on this server (<span className="font-mono">[api] allow_live</span> is
        false), so the API refuses adding, checking and planning live targets. Sandbox runs are not
        affected. {session.data.live.start_live_runs}
      </span>
    </p>
  );
}
