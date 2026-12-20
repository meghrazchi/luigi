/** Joins class names and skips empty, false and undefined parts. */
export function joinClassNames(...classNames: (string | false | null | undefined)[]): string {
  return classNames
    .filter((className) => typeof className === "string" && className !== "")
    .join(" ");
}
