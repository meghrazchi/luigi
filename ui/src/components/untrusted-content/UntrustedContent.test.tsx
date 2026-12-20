import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { expectNoAxeViolations } from "@/test-support/axe";

import { displayTextOf, escapeCharacter, segmentUntrustedText } from "./untrusted-segments";
import { UntrustedContent } from "./UntrustedContent";

describe("segmentUntrustedText", () => {
  it("segment_plain_text_is_one_text_segment", () => {
    expect(segmentUntrustedText("Hello\n\tworld")).toStrictEqual([
      { kind: "text", text: "Hello\n\tworld" },
    ]);
  });

  it("segment_invisible_and_bidi_characters_become_escapes", () => {
    expect(segmentUntrustedText("a​b‮c\u0007")).toStrictEqual([
      { kind: "text", text: "a" },
      { kind: "escape", text: "\\u{200b}" },
      { kind: "text", text: "b" },
      { kind: "escape", text: "\\u{202e}" },
      { kind: "text", text: "c" },
      { kind: "escape", text: "\\u{7}" },
    ]);
  });

  it("segment_engine_markers_become_marker_segments", () => {
    expect(segmentUntrustedText("key [redacted-credential] end[truncated by Luigi]")).toStrictEqual(
      [
        { kind: "text", text: "key " },
        { kind: "marker", text: "[redacted-credential]" },
        { kind: "text", text: " end" },
        { kind: "marker", text: "[truncated by Luigi]" },
      ],
    );
  });

  it("segment_keeps_astral_characters_whole", () => {
    expect(segmentUntrustedText("ok 🦅")).toStrictEqual([{ kind: "text", text: "ok 🦅" }]);
  });

  it("escape_character_of_empty_text_is_code_zero", () => {
    expect(escapeCharacter("")).toBe("\\u{0}");
  });

  it("display_text_joins_the_shown_parts", () => {
    expect(displayTextOf(segmentUntrustedText("a​b"))).toBe("a\\u{200b}b");
  });
});

describe("UntrustedContent", () => {
  it("untrusted_content_renders_markup_as_inert_text", async () => {
    const hostile = '<img src=x onerror="alert(1)"><a href="https://example.com">link</a>';
    const { container } = render(<UntrustedContent text={hostile} source="Model reply" />);
    expect(container.querySelector("img")).toBeNull();
    expect(container.querySelector("a")).toBeNull();
    expect(screen.getByText(hostile)).toBeInTheDocument();
    expect(
      screen.getByText("Model reply · From the target · untrusted, shown as text"),
    ).toBeInTheDocument();
    await expectNoAxeViolations(container);
  });

  it("untrusted_content_shows_escapes_and_marker_chips", () => {
    render(<UntrustedContent text={"x​y [truncated by Luigi]"} />);
    expect(screen.getByText("\\u{200b}")).toHaveAttribute(
      "title",
      "Invisible character, shown as an escape",
    );
    expect(screen.getByText("[truncated by Luigi]")).toHaveClass("rounded-sm");
    expect(screen.getByText("From the target · untrusted, shown as text")).toBeInTheDocument();
  });

  it("untrusted_content_copy_copies_the_shown_text_and_says_so", async () => {
    const user = userEvent.setup();
    const writeText = vi.spyOn(navigator.clipboard, "writeText").mockResolvedValue();
    render(<UntrustedContent text={"x​y"} />);
    await user.click(screen.getByRole("button", { name: /Copy/ }));
    expect(writeText).toHaveBeenCalledWith("x\\u{200b}y");
    expect(await screen.findByText("Copied (untrusted text)")).toBeInTheDocument();
  });
});
