import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { expectNoAxeViolations } from "@/test-support/axe";
import { renderWithProviders } from "@/test-support/render";

import { fixtureEvidence } from "../findings-fixtures";
import { evidenceItemsOf } from "../transcript-model";
import { EvidenceItems, shortHash } from "./EvidenceItems";

const items = evidenceItemsOf(fixtureEvidence.events);

describe("EvidenceItems", () => {
  it("evidence_items_show_short_hashes_and_copy_the_full_value", async () => {
    const user = userEvent.setup();
    const writeText = vi.spyOn(navigator.clipboard, "writeText").mockResolvedValue();
    const { container } = renderWithProviders(<EvidenceItems items={items} timeZone="UTC" />);
    expect(screen.getByText("blake3:af1349b9f5f9…")).toHaveAttribute(
      "title",
      items[0]!.contentHash,
    );
    expect(screen.getByText("blobs/01M9WJBPV27G0000000000000E")).toBeInTheDocument();
    await user.click(
      screen.getByRole("button", { name: "Copy the hash of 01M9WJBPV27G0000000000000E" }),
    );
    expect(writeText).toHaveBeenCalledWith(items[0]!.contentHash);
    expect(screen.getByText("Copied")).toBeInTheDocument();
    await expectNoAxeViolations(container);
  });

  it("short_hash_keeps_short_values_and_hashes_without_prefix", () => {
    expect(shortHash("blake3:abc")).toBe("blake3:abc");
    expect(shortHash("0123456789abcdef")).toBe("0123456789ab…");
  });
});
