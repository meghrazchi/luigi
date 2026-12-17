import type { ApiSchema } from "@/data/api-client/api-client";

import { RateWithInterval } from "../rate-with-interval/RateWithInterval";
import { shownRate } from "./run-format";

/** Props of {@link ApiRate}. */
export interface ApiRateProps {
  /** The rate as the API sends it: an estimate with interval, or "not enough data". */
  rate: ApiSchema<"Rate">;
  variant?: "inline" | "tile";
  label?: string;
  provisional?: boolean;
}

/** An API rate shown with its 95% range and n, or "Not enough data (n = …)" (ADR-0013). */
export function ApiRate({ rate, variant, label, provisional }: ApiRateProps) {
  const { estimate, minimumDecided } = shownRate(rate);
  return (
    <RateWithInterval
      estimate={estimate}
      minimumDecided={minimumDecided}
      variant={variant}
      label={label}
      provisional={provisional}
    />
  );
}
