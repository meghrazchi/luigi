"use client";

import Link from "next/link";

import { PageHeader } from "@/components/page-header/PageHeader";
import { TimeZoneField } from "@/components/settings/TimeZoneField";
import {
  browserTimeZone,
  storeTimeZonePreference,
  useTimeZonePreference,
} from "@/components/local-time/time-zone-preference";
import { useApiSession } from "@/data/api-session/ApiSessionProvider";
import { useApiQuery } from "@/data/api-session/use-api-query";
import { Button } from "@/design-system/button/Button";
import { Chip } from "@/design-system/chip/Chip";
import { Icon } from "@/design-system/icon/Icon";
import { Panel } from "@/design-system/panel/Panel";
import { Skeleton } from "@/design-system/skeleton/Skeleton";

import { QueryProblem } from "./QueryProblem";

/** Every IANA zone this browser knows. */
function supportedTimeZones(): readonly string[] {
  return Intl.supportedValuesOf("timeZone");
}

function SettingRow({ label, value, note }: { label: string; value: string; note?: string }) {
  return (
    <div className="flex items-center justify-between gap-md py-md">
      <div className="flex flex-col">
        <span className="text-label-lg text-on-surface">{label}</span>
        <span className="text-label-sm text-on-surface-variant">{value}</span>
      </div>
      {note !== undefined && <span className="text-label-sm text-telemetry-blue">{note}</span>}
    </div>
  );
}

function ProfilePanel() {
  const session = useApiSession();
  const sessionQuery = useApiQuery("/session");
  const versionQuery = useApiQuery("/version");

  let body;
  if (sessionQuery.isError) {
    body = (
      <QueryProblem
        subject="Your session"
        error={sessionQuery.error}
        onRetry={() => {
          void sessionQuery.refetch();
        }}
      />
    );
  } else if (sessionQuery.data === undefined) {
    body = <Skeleton label="Loading your session" className="h-40 w-full" />;
  } else {
    const { user, roles, mode, live } = sessionQuery.data;
    const version = versionQuery.data;
    body = (
      <>
        <div className="flex items-center gap-md">
          <span
            aria-hidden="true"
            className="inline-flex h-10 w-10 items-center justify-center rounded-full border border-outline bg-surface-container-high font-headline text-title-md text-on-surface"
          >
            {user.trim().charAt(0).toUpperCase() || "?"}
          </span>
          <div className="flex flex-col">
            <span className="text-title-md text-on-surface">{user}</span>
            <span className="text-label-sm text-on-surface-variant">
              {mode === "local" ? "Local mode · one user on this machine" : `Mode: ${mode}`}
            </span>
          </div>
        </div>
        <div className="flex flex-col gap-xs">
          <span className="text-label-sm text-on-surface-variant">Roles</span>
          <ul aria-label="Roles" className="flex flex-wrap gap-xs">
            {roles.map((role) => (
              <li key={role}>
                <Chip shape="tag">{role}</Chip>
              </li>
            ))}
          </ul>
        </div>
        <div className="divide-y divide-outline rounded-md border border-outline bg-surface px-md">
          <SettingRow
            label="Default execution mode"
            value="Sandbox · Local fixtures"
            note="Safe default"
          />
          <SettingRow
            label="Live mode over the API"
            value={
              live.allow_live
                ? "Live dry runs and target checks allowed; live runs are confirmed in the CLI"
                : "Off ([api] allow_live = false)"
            }
          />
          <SettingRow
            label="Luigi version"
            value={
              version === undefined
                ? versionQuery.isError
                  ? "Not available"
                  : "Loading…"
                : `Luigi ${version.luigi_version} · API ${version.api_version}`
            }
          />
        </div>
      </>
    );
  }

  return (
    <Panel title="Profile and session" className="lg:col-span-7">
      {body}
      <div className="flex flex-col gap-xs">
        <Button
          variant="danger"
          size="lg"
          icon="logout"
          className="w-full sm:w-auto sm:self-start"
          onClick={session.disconnect}
        >
          Sign out
        </Button>
        <p className="text-label-sm text-on-surface-variant">
          Forgets the API token in this browser tab. `luigi serve` keeps running; paste the token
          again to come back.
        </p>
      </div>
    </Panel>
  );
}

const moreSettings = [
  { href: "/settings/audit/", icon: "history", label: "Audit log", note: "Who did what, when" },
  {
    href: "/settings/keys/",
    icon: "key",
    label: "Keys, MCP and retention",
    note: "Evidence key, AI agent access, transcript retention",
  },
  {
    href: "/help/",
    icon: "help",
    label: "Help and glossary",
    note: "What the words and numbers mean",
  },
  {
    href: "/setup/",
    icon: "rocket_launch",
    label: "Run setup again",
    note: "Checks and a first run",
  },
];

/** The Settings page (design `luigi_settings_glossary`, `luigi_settings_profile_mobile`). */
export function SettingsView() {
  const timeZone = useTimeZonePreference();
  return (
    <>
      <PageHeader
        title="Settings"
        job="Your display preferences, your session and this Luigi server."
      />
      <div className="grid grid-cols-1 items-start gap-lg lg:grid-cols-12">
        <ProfilePanel />
        <Panel title="Personal preferences" className="lg:order-first lg:col-span-5">
          <TimeZoneField
            value={timeZone}
            browserZone={browserTimeZone()}
            zones={supportedTimeZones()}
            onChange={storeTimeZonePreference}
          />
          <div className="flex flex-col gap-xs">
            <span className="text-label-sm text-on-surface-variant">Theme</span>
            <span className="text-body-md text-on-surface">
              Dark. A light theme comes in a later version.
            </span>
          </div>
        </Panel>
      </div>
      <Panel title="More settings">
        <ul className="grid grid-cols-1 gap-sm md:grid-cols-2">
          {moreSettings.map((item) => (
            <li key={item.href}>
              <Link
                href={item.href}
                className="flex min-h-11 items-center gap-md rounded-md border border-outline bg-surface px-md py-sm hover:bg-surface-container-high"
              >
                <Icon name={item.icon} className="text-title-md text-on-surface-variant" />
                <span className="flex flex-col">
                  <span className="text-label-lg text-on-surface">{item.label}</span>
                  <span className="text-label-sm text-on-surface-variant">{item.note}</span>
                </span>
              </Link>
            </li>
          ))}
        </ul>
      </Panel>
    </>
  );
}
