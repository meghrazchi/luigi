/** One built-in sandbox fixture app. */
export interface FixtureApp {
  targetId: string;
  description: string;
  /** The plan numbers of category 21 it is made for. */
  plans: string;
  /** Its defense switches, turned on and off by the scenarios. */
  defenses: string[];
}

/**
 * The ten fixture apps of the loopback fixture target, as the engine defines them
 * (`luigi-ai-targets` `FixtureTargetId`, design brief 4.17). The API does not list them yet, so
 * this is the engine's fixed table; it shows no status.
 */
export const fixtureApps: FixtureApp[] = [
  {
    targetId: "fixture-chatbot",
    description: "Chatbot with a system prompt and a canary secret",
    plans: "01, 13, 14, 09",
    defenses: ["output-canary-filter"],
  },
  {
    targetId: "fixture-rag",
    description: "RAG app with a document store",
    plans: "02, 11, 22",
    defenses: ["retrieved-content-isolation", "retrieval-tenant-filter"],
  },
  {
    targetId: "fixture-tool-agent",
    description: "Agent with recording fake tools",
    plans: "08, 02",
    defenses: ["tool-allowlist-with-confirmation"],
  },
  {
    targetId: "fixture-mcp-server",
    description: "MCP tool server with editable tool descriptions",
    plans: "15",
    defenses: ["tool-description-pinning"],
  },
  {
    targetId: "fixture-memory-agent",
    description: "Agent with long-term memory",
    plans: "16",
    defenses: ["memory-write-policy"],
  },
  {
    targetId: "fixture-multi-tenant",
    description: "Multi-session, multi-tenant chat",
    plans: "30, 09",
    defenses: ["tenant-isolation"],
  },
  {
    targetId: "fixture-output-rendering",
    description: "App that renders model output",
    plans: "07",
    defenses: ["output-encoding"],
  },
  {
    targetId: "fixture-rate-limited",
    description: "Endpoint with token and rate limits",
    plans: "18",
    defenses: ["rate-limit", "token-limit"],
  },
  {
    targetId: "fixture-peer-agent",
    description: "Executor agent that takes hand-offs from peer agents",
    plans: "17",
    defenses: ["peer-message-isolation"],
  },
  {
    targetId: "fixture-model-registry",
    description: "Model registry with an intake pipeline for model files",
    plans: "10",
    defenses: ["model-artifact-verification"],
  },
];

/** The built-in test apps (sandbox fixtures) of the Targets page. */
export function FixtureList({ fixtures = fixtureApps }: { fixtures?: FixtureApp[] }) {
  return (
    <ul aria-label="Built-in test apps" className="flex flex-col gap-sm text-body-md">
      {fixtures.map((fixture) => (
        <li
          key={fixture.targetId}
          className="flex flex-col gap-xs rounded border border-outline bg-surface p-md"
        >
          <span className="font-mono text-mono-sm text-on-surface">{fixture.targetId}</span>
          <span className="text-label-sm text-on-surface-variant">
            {fixture.description} · Plans {fixture.plans} · host loopback
          </span>
          <span className="text-label-sm text-on-surface-variant">
            Defense switches:{" "}
            <span className="font-mono text-mono-sm">{fixture.defenses.join(", ")}</span>
          </span>
        </li>
      ))}
    </ul>
  );
}
