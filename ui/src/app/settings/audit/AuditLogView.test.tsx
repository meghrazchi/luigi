import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { expectNoAxeViolations } from "@/test-support/axe";
import {
  auditPageFixture,
  createFakeApi,
  jsonResponse,
  olderAuditPageFixture,
  problemResponse,
  renderWithApi,
  requestedUrls,
} from "@/test-support/settings-area-api";

import { AuditLogView } from "./AuditLogView";

function auditApi() {
  return createFakeApi({
    "/audit": (url: string) =>
      jsonResponse(url.includes("cursor=2") ? olderAuditPageFixture : auditPageFixture),
  });
}

describe("Audit log page", () => {
  it("audit_log_lists_records_checks_links_and_pages_through_older_records", async () => {
    const fakeApi = auditApi();
    const { container } = renderWithApi(<AuditLogView />, fakeApi);
    expect(screen.getByRole("heading", { level: 1, name: "Audit log" })).toBeInTheDocument();
    const table = await screen.findByRole("table");
    expect(within(table).getAllByRole("row")).toHaveLength(3);
    expect(screen.getByText(/Hash links unbroken · records 3–4 of 4/)).toBeInTheDocument();
    expect(requestedUrls(fakeApi)[0]).toContain("limit=200");
    await expectNoAxeViolations(container);
    expect(screen.queryByRole("button", { name: "Newer records" })).toBeNull();
    await userEvent.click(screen.getByRole("button", { name: "Older records" }));
    expect(await screen.findByText(/records 1–2 of 4/)).toBeInTheDocument();
    expect(within(screen.getByRole("table")).getAllByRole("row")).toHaveLength(3);
    expect(requestedUrls(fakeApi).at(-1)).toContain("cursor=2");
    expect(screen.queryByRole("button", { name: "Older records" })).toBeNull();
    expect(screen.getByText("Showing 2 of 2 records on this page.")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Newer records" }));
    expect(await screen.findByText(/records 3–4 of 4/)).toBeInTheDocument();
  });

  it("audit_log_filters_clear_and_open_details", async () => {
    renderWithApi(<AuditLogView />, auditApi());
    await screen.findByRole("table");
    await userEvent.selectOptions(screen.getByLabelText("Safety decision"), "blocked");
    expect(within(screen.getByRole("table")).getAllByRole("row")).toHaveLength(2);
    expect(
      screen.getByText(/Showing 1 of 2 records on this page; older records are on the next pages/),
    ).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Clear filters" }));
    expect(within(screen.getByRole("table")).getAllByRole("row")).toHaveLength(3);
    await userEvent.type(screen.getByLabelText("Actor, object or audit ID"), "nothing-like-this");
    expect(
      screen.getByRole("heading", { name: "No records match these filters" }),
    ).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Clear filters" }));
    await userEvent.click(screen.getByRole("button", { name: "Details of record 4" }));
    const drawer = await screen.findByRole("dialog", { name: "Audit record 4" });
    await userEvent.keyboard("{Escape}");
    await waitFor(() => {
      expect(drawer).not.toBeInTheDocument();
    });
  });

  it("audit_log_marks_a_broken_chain", async () => {
    renderWithApi(
      <AuditLogView />,
      createFakeApi({
        "/audit": {
          ...auditPageFixture,
          records: [
            auditPageFixture.records[0]!,
            { ...auditPageFixture.records[1]!, entry_hash: "blake3:changed" },
          ],
        },
      }),
    );
    expect(await screen.findByText("Chain broken at record 4")).toBeInTheDocument();
  });

  it("audit_log_empty_explains_what_will_appear", async () => {
    renderWithApi(
      <AuditLogView />,
      createFakeApi({ "/audit": { head_sequence: 0, next_cursor: null, records: [] } }),
    );
    expect(
      await screen.findByRole("heading", { name: "No audit records yet" }),
    ).toBeInTheDocument();
  });

  it("audit_log_without_admin_names_the_role", async () => {
    renderWithApi(
      <AuditLogView />,
      createFakeApi({ "/audit": () => problemResponse(403, "the admin role is needed") }),
    );
    expect(await screen.findByText(/role to read the audit log/)).toBeInTheDocument();
  });

  it("audit_log_error_retries", async () => {
    const fakeApi = createFakeApi({ "/audit": () => problemResponse(500, "broken") });
    renderWithApi(<AuditLogView />, fakeApi);
    await userEvent.click(await screen.findByRole("button", { name: "Try again" }));
    await waitFor(() => {
      expect(fakeApi).toHaveBeenCalledTimes(2);
    });
  });
});
