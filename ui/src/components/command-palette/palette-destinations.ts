/** A page the command palette can open besides the navigation sections (design brief 3.2). */
export interface PaletteDestination {
  id: string;
  label: string;
  href: string;
  icon: string;
  /** Extra words that match the search. */
  keywords?: string[];
}

/** Commands that start a journey (brief 3.2 "Commands"). Live runs start from a target. */
export const paletteCommands: readonly PaletteDestination[] = [
  {
    id: "new-run",
    label: "New sandbox run",
    href: "/runs/new/",
    icon: "play_arrow",
    keywords: ["start", "demo"],
  },
  { id: "add-target", label: "Add an app target", href: "/targets/new/", icon: "add_circle" },
  { id: "setup", label: "Run setup again", href: "/setup/", icon: "rocket_launch" },
];

/** Pages outside the seven sections: results views, settings and help. */
export const palettePages: readonly PaletteDestination[] = [
  {
    id: "coverage",
    label: "Coverage",
    href: "/stats/coverage/",
    icon: "grid_view",
    keywords: ["OWASP", "ATLAS"],
  },
  { id: "canaries", label: "Canaries", href: "/stats/canaries/", icon: "flag" },
  {
    id: "settings",
    label: "Settings",
    href: "/settings/",
    icon: "settings",
    keywords: ["time zone"],
  },
  {
    id: "audit",
    label: "Audit log",
    href: "/settings/audit/",
    icon: "history",
    keywords: ["hash chain"],
  },
  {
    id: "keys",
    label: "Keys, MCP and retention",
    href: "/settings/keys/",
    icon: "key",
    keywords: ["evidence key", "allow_live"],
  },
  {
    id: "help",
    label: "Help and glossary",
    href: "/help/",
    icon: "help",
    keywords: ["ASR", "confidence", "Wilson", "statistics"],
  },
];
