import { screen } from "@testing-library/react";
import type { ComponentType } from "react";

import {
  createFakeApi,
  renderWithApi,
  sessionFixture,
  versionFixture,
} from "@/test-support/settings-area-api";

import HelpPage from "./help/page";
import AuditLogPage from "./settings/audit/page";
import KeysPage from "./settings/keys/page";
import SettingsPage from "./settings/page";
import SetupPage from "./setup/page";

describe("settings, help and setup pages", () => {
  it.each<[string, ComponentType]>([
    ["Settings", SettingsPage],
    ["Audit log", AuditLogPage],
    ["Keys, MCP and retention", KeysPage],
    ["Help and glossary", HelpPage],
    ["Welcome to Luigi", SetupPage],
  ])("page_%s_loads_its_view", async (title, Page) => {
    renderWithApi(
      <Page />,
      createFakeApi({
        "/session": sessionFixture,
        "/version": versionFixture,
        "/audit": { head_sequence: 0, next_cursor: null, records: [] },
      }),
    );
    expect(await screen.findByRole("heading", { level: 1, name: title })).toBeInTheDocument();
  });
});
