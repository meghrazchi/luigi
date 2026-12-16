import { joinClassNames } from "./class-names";

describe("joinClassNames", () => {
  it("join_class_names_with_empty_parts_skips_them", () => {
    expect(joinClassNames("one", false, undefined, null, "", "two")).toBe("one two");
  });
});
