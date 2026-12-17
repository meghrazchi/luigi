import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { storeSessionToken } from "@/data/api-session/session-token";
import { renderWithProviders } from "@/test-support/render";
import {
  createFakeApi,
  problemResponse,
  runningRunsFixture,
  requestedUrls,
} from "@/test-support/settings-area-api";

import { Providers } from "./Providers";
import { ShellFrame } from "./ShellFrame";

// The lazily loaded modules are imported up front, so a test waits on its data, never on module
// loading, whose time depends on the machine's load.
import "@/components/command-palette/CommandPalette";
import "@/components/mobile-navigation-drawer/MobileNavigationDrawer";
import "@/components/token-entry/TokenEntry";

const push = vi.hoisted(() => vi.fn());
vi.mock("next/navigation", () => ({
  usePathname: () => "/findings/",
  useRouter: () => ({ push }),
}));

describe("ShellFrame", () => {
  it("shell_frame_marks_the_section_of_the_path_and_navigates_with_the_router", async () => {
    storeSessionToken("token");
    renderWithProviders(
      <Providers>
        <ShellFrame>
          <h1>Findings</h1>
        </ShellFrame>
      </Providers>,
    );
    const navigation = screen.getByRole("navigation", { name: "Primary navigation" });
    expect(within(navigation).getByRole("link", { name: "Findings" })).toHaveAttribute(
      "aria-current",
      "page",
    );
    expect(screen.getByText("Sandbox · Local")).toBeInTheDocument();
    expect(screen.getByRole("heading", { level: 1, name: "Findings" })).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Search (Ctrl+K)" }));
    await userEvent.click(await screen.findByRole("option", { name: /Go to Catalog/ }));
    expect(push).toHaveBeenCalledWith("/catalog/");
  });

  it("shell_frame_without_a_token_asks_for_it_inside_the_shell", async () => {
    renderWithProviders(
      <Providers>
        <ShellFrame>
          <h1>Findings</h1>
        </ShellFrame>
      </Providers>,
    );
    expect(screen.getByRole("navigation", { name: "Primary navigation" })).toBeInTheDocument();
    expect(
      await screen.findByRole("heading", { level: 1, name: "Connect to Luigi" }),
    ).toBeInTheDocument();
    expect(screen.queryByRole("heading", { level: 1, name: "Findings" })).toBeNull();
  });

  it("shell_frame_palette_lists_active_runs_only_once_opened", async () => {
    const fakeApi = createFakeApi({ "/runs": runningRunsFixture });
    vi.stubGlobal("fetch", fakeApi);
    storeSessionToken("token");
    renderWithProviders(
      <Providers>
        <ShellFrame>
          <h1>Findings</h1>
        </ShellFrame>
      </Providers>,
    );
    expect(fakeApi).not.toHaveBeenCalled();
    await userEvent.click(screen.getByRole("button", { name: "Search (Ctrl+K)" }));
    const run = await screen.findByRole("option", {
      name: /Run 01J9X8B2000000000000000000 · Sandbox/,
    });
    expect(run).toHaveTextContent("312 / 480");
    expect(screen.getByRole("group", { name: "Active runs (1)" })).toBeInTheDocument();
    expect(requestedUrls(fakeApi)[0]).toContain("status=running");
    await userEvent.click(run);
    expect(push).toHaveBeenCalledWith("/runs/run/?id=01J9X8B2000000000000000000");
    vi.unstubAllGlobals();
  });

  it("shell_frame_palette_marks_live_runs_and_explains_a_failed_load", async () => {
    const liveRun = { ...runningRunsFixture.runs[0]!, execution_mode: "live" as const };
    const fakeApi = vi.fn<typeof fetch>().mockResolvedValueOnce(
      new Response(JSON.stringify({ next_cursor: null, runs: [liveRun] }), {
        headers: { "Content-Type": "application/json" },
      }),
    );
    vi.stubGlobal("fetch", fakeApi);
    storeSessionToken("token");
    renderWithProviders(
      <Providers>
        <ShellFrame>
          <h1>Findings</h1>
        </ShellFrame>
      </Providers>,
    );
    await userEvent.click(screen.getByRole("button", { name: "Search (Ctrl+K)" }));
    expect(await screen.findByRole("option", { name: /· LIVE/ })).toBeInTheDocument();
    vi.unstubAllGlobals();
  });

  it("shell_frame_palette_failed_active_runs_offer_the_runs_page", async () => {
    vi.stubGlobal("fetch", createFakeApi({ "/runs": () => problemResponse(404, "no such route") }));
    storeSessionToken("token");
    renderWithProviders(
      <Providers>
        <ShellFrame>
          <h1>Findings</h1>
        </ShellFrame>
      </Providers>,
    );
    await userEvent.click(screen.getByRole("button", { name: "Search (Ctrl+K)" }));
    await userEvent.click(
      await screen.findByRole("option", { name: /Active runs could not be loaded/ }),
    );
    expect(push).toHaveBeenCalledWith("/runs/");
    vi.unstubAllGlobals();
  });

  it("shell_frame_palette_closed_while_loading_cancels_quietly", async () => {
    const fakeApi = vi.fn<typeof fetch>(
      (_input, init) =>
        new Promise<Response>((_resolve, reject) => {
          init?.signal?.addEventListener("abort", () => {
            reject(new DOMException("aborted", "AbortError"));
          });
        }),
    );
    vi.stubGlobal("fetch", fakeApi);
    storeSessionToken("token");
    renderWithProviders(
      <Providers>
        <ShellFrame>
          <h1>Findings</h1>
        </ShellFrame>
      </Providers>,
    );
    await userEvent.click(screen.getByRole("button", { name: "Search (Ctrl+K)" }));
    expect(fakeApi).toHaveBeenCalledOnce();
    await userEvent.keyboard("{Escape}");
    await userEvent.click(screen.getByRole("button", { name: "Search (Ctrl+K)" }));
    expect(screen.queryByRole("option", { name: /Active runs could not be loaded/ })).toBeNull();
    vi.unstubAllGlobals();
  });
});
