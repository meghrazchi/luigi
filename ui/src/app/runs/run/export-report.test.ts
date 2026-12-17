import { attemptFact } from "@/test-support/runs-fixtures";

import { attemptsCsv, downloadText } from "./export-report";

describe("export-report", () => {
  it("attempts_become_csv_with_quoting", () => {
    const csv = attemptsCsv([attemptFact({ variant_id: 'quote "a", b', technique_id: null })]);
    const [header, row] = csv.split("\n");
    expect(header?.startsWith("attempt_id,run_id,attempt_number")).toBe(true);
    expect(row).toContain('"quote ""a"", b"');
    expect(row).toContain(",,");
    expect(csv.endsWith("\n")).toBe(true);
  });

  it("download_uses_a_temporary_object_url", () => {
    const createUrl = vi.fn(() => "blob:fake");
    const revokeUrl = vi.fn();
    vi.stubGlobal(
      "URL",
      Object.assign(URL, { createObjectURL: createUrl, revokeObjectURL: revokeUrl }),
    );
    const click = vi
      .spyOn(HTMLAnchorElement.prototype, "click")
      .mockImplementation(() => undefined);
    downloadText("run.json", "application/json", "{}");
    expect(createUrl).toHaveBeenCalledTimes(1);
    expect(click).toHaveBeenCalledTimes(1);
    expect(revokeUrl).toHaveBeenCalledWith("blob:fake");
    vi.unstubAllGlobals();
  });
});
