import { render, type RenderResult } from "@testing-library/react";
import type { ReactElement } from "react";

import { TooltipProvider } from "@/design-system/tooltip/Tooltip";

/** Renders with the providers every page has (tooltips). */
export function renderWithProviders(element: ReactElement): RenderResult {
  return render(<TooltipProvider>{element}</TooltipProvider>);
}
