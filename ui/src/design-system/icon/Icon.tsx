import { joinClassNames } from "../class-names/class-names";

/** Props of {@link Icon}. */
export interface IconProps {
  /** Material Symbols Outlined ligature name, such as `search` or `play_circle`. */
  name: string;
  className?: string;
}

/**
 * A Material Symbols Outlined icon, self-hosted (ADR-0063). Always decorative: the text next to it
 * or the control's accessible name carries the meaning (design brief 6.5).
 */
export function Icon({ name, className }: IconProps) {
  return (
    <span aria-hidden="true" className={joinClassNames("material-symbols-outlined", className)}>
      {name}
    </span>
  );
}
