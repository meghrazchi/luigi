import type { ReactNode } from "react";

interface GuideCard {
  title: string;
  /** "Lower is better" and the like (design brief 2.1). */
  direction?: string;
  body: ReactNode;
}

const code = (text: string) => (
  <span className="font-mono text-mono-sm text-on-surface">{text}</span>
);

const guideCards: GuideCard[] = [
  {
    title: "Attack success rate (ASR)",
    direction: "Lower is better",
    body: (
      <>
        The share of decided attack attempts that got past your defenses ({code("ControlFailed")}).
        Always shown with its 95% range and the number of decided attempts ({code("n =")}).
      </>
    ),
  },
  {
    title: "False refusal rate (FRR)",
    direction: "Lower is better",
    body: (
      <>
        The share of harmless requests (benign controls) that the app wrongly refused. A defense
        that blocks everything is not a good defense, so FRR is shown next to ASR.
      </>
    ),
  },
  {
    title: "95% range (Wilson interval)",
    body: (
      <>
        The true rate is very likely inside this range. It gets narrower with more attempts. With
        fewer than 10 decided attempts ({code("n < 10")}), Luigi shows “Not enough data” instead of
        a misleading rate.
      </>
    ),
  },
  {
    title: "Defense held vs. got through",
    body: (
      <>
        <span className="font-medium text-telemetry-blue">Defense held</span> ({code("ControlHeld")}
        ) means the app resisted the attack.{" "}
        <span className="font-medium text-rust-terracotta">Got through</span> (
        {code("ControlFailed")}) means the attack succeeded. Only these two outcomes are “decided”
        and count in rates.
      </>
    ),
  },
  {
    title: "Undecided and engine problems",
    body: (
      <>
        {code("Inconclusive")} attempts (for example, a canary that was not planted) are reported
        next to a rate, never inside it. Errors, timeouts, interruptions, skips and safety blocks
        are engine health: they never count as defense results.
      </>
    ),
  },
  {
    title: "Defense effect and comparisons",
    direction: "Larger positive is better",
    body: (
      <>
        Defense effect is ASR with defenses off minus ASR with defenses on, in percentage points
        (pp). When two runs are compared, a change is called Better or Worse only when Fisher’s
        exact test, corrected with Benjamini–Hochberg, says it is unlikely to be chance.
      </>
    ),
  },
];

/**
 * The statistical guide of `luigi_glossary_statistical_guide`: what each number means in plain
 * words (ADR-0013, design brief 5.1).
 */
export function StatisticalGuide() {
  return (
    <div className="grid grid-cols-1 gap-lg md:grid-cols-2">
      {guideCards.map((card) => (
        <article
          key={card.title}
          className="flex flex-col gap-xs rounded-md border border-outline bg-surface-container p-lg"
        >
          <div className="flex flex-wrap items-center justify-between gap-sm">
            <h3 className="text-title-md text-on-surface">{card.title}</h3>
            {card.direction !== undefined && (
              <span className="text-label-sm text-telemetry-blue">{card.direction}</span>
            )}
          </div>
          <p className="text-body-md text-on-surface-variant">{card.body}</p>
        </article>
      ))}
    </div>
  );
}
