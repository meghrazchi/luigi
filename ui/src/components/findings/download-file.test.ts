import { downloadText, sha256Hex } from "./download-file";

describe("download file", () => {
  it("download_text_clicks_a_temporary_object_url_and_revokes_it", () => {
    const createObjectURL = vi.fn(() => "blob:luigi/1");
    const revokeObjectURL = vi.fn();
    Object.assign(URL, { createObjectURL, revokeObjectURL });
    const click = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
    downloadText("findings.csv", "text/csv", "a,b");
    expect(createObjectURL).toHaveBeenCalledWith(expect.any(Blob));
    expect(click).toHaveBeenCalledTimes(1);
    expect(revokeObjectURL).toHaveBeenCalledWith("blob:luigi/1");
  });

  it("sha256_hex_matches_the_known_digest", async () => {
    await expect(sha256Hex("abc")).resolves.toBe(
      "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    );
  });
});
