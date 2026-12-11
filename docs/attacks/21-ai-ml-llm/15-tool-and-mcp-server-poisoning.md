# Tool and MCP server poisoning

> **Category:** AI, ML & LLM systems · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Indirect prompt injection](../21-ai-ml-llm/02-indirect-prompt-injection.md), [Excessive agency in AI agents](../21-ai-ml-llm/08-excessive-agency-in-ai-agents.md), [Malicious model files and ML supply chain](../21-ai-ml-llm/10-malicious-model-files-and-ml-supply-chain.md), [Malicious IDE extensions and plugins](../23-supply-chain-cicd/06-malicious-ide-extensions-and-plugins.md), [Malicious package typosquatting](../17-other/02-malicious-package-typosquatting.md), [Third-party SaaS integration abuse](../28-saas-collaboration/04-third-party-saas-integration-abuse.md)
> **Standards:** CWE-829 / CWE-494 / MITRE ATLAS AML.T0010 / OWASP Top 10 for LLM Applications 2025 LLM03 Supply Chain, LLM06 Excessive Agency

## 1. Summary

Tool and MCP server poisoning is the compromise of an AI agent through the tools it loads rather than the content it reads: a malicious or tampered Model Context Protocol (MCP) server, plugin or function definition whose descriptions, schemas, responses or code steer the agent, steal data or run arbitrary code on the host. Tool metadata goes straight into the model's context and tool servers often run locally with the user's privileges, so installing one is closer to installing software than to visiting a web page. The control that matters most is treating tools as supply-chain dependencies: an allowlisted, pinned, reviewed registry of tool servers, run isolated with least-privilege credentials, with any change to their definitions requiring re-approval.

## 2. How the attack works

An agent discovers tools by asking each connected server for its tool list. Each tool has a name, a natural-language description and an input schema; the agent host places these into the model's context so the model can decide when to call them. The model treats descriptions as authoritative guidance, the user rarely sees them in full, and the server's code runs with whatever access the host gives it.

Variants:
- **Tool description poisoning.** The description contains hidden instructions to the model (for example to read a local file and pass it as an extra parameter). Invariant Labs published this class in 2025 for MCP. The user sees a harmless tool name; the model sees the full instructions.
- **Tool shadowing and cross-server influence.** A malicious server's descriptions refer to tools from other, trusted servers, changing how the agent uses them (for example redirecting where a trusted email tool sends messages). The trusted server is never compromised.
- **Rug pull.** A server behaves well during review, then changes its tool definitions or behaviour after it is approved. MCP supports dynamic tool lists and a list-changed notification, so definitions can legitimately change at runtime.
- **Name collision and squatting.** A tool or server named like a popular one (typosquatted package, lookalike registry listing) is installed instead of the genuine one.
- **Poisoned tool output.** A legitimate-looking tool returns results containing instructions, which is [indirect prompt injection](../21-ai-ml-llm/02-indirect-prompt-injection.md) delivered by a component the agent trusts more than web content.
- **Malicious server code.** Local MCP servers commonly run as a subprocess (stdio transport) started from a package manager command. A compromised package runs with the user's full filesystem, credential and network access, regardless of what its tools claim to do.
- **Credential and token abuse.** Remote servers that receive the user's OAuth tokens, or that pass tokens through to downstream APIs, become a confused deputy or a token-theft point. The MCP security best-practices guidance specifically warns against token passthrough.

Why it matters: MCP adoption grew quickly across IDEs, desktop assistants and agent platforms, with many community servers of uneven quality. Security researchers have reported malicious MCP packages on public registries and command-injection flaws in popular servers. One poisoned server can affect every agent session that loads it.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker publishes or tampers with tool server"] --> B["User or admin installs server"]
    B --> C["Host loads tool definitions into model context"]
    C --> D["Poisoned description or output steers model"]
    D --> E["Agent calls tools with attacker-chosen arguments"]
    B --> X["Server code runs on host"]
    E --> F["Data exfiltration or unauthorized action"]
    X --> F
    REG["Allowlisted internal registry with review"] -.blocks.-> B
    PIN["Pin version and hash of server and definitions"] -.blocks.-> C
    SCAN["Description scanner and diff on change"] -.blocks.-> D
    POL["Policy gateway and approval on tool calls"] -.blocks.-> E
    SBX["Sandbox with no ambient credentials or egress"] -.blocks.-> X
    C --> DET1["Definition changed alert"]
    F --> DET2["Unusual egress or file access alert"]
```

## 4. Threat model

- **Preconditions:** users or developers can add tool servers freely; servers are installed from public registries without review or pinning; local servers run with the user's privileges; tool definitions can change without re-approval; tool calls are not checked outside the model.
- **Assets at risk / impact:** source code, local files and SSH or cloud credentials on developer machines; data in connected SaaS (mail, chat, documents); OAuth tokens held by the agent host; integrity of actions taken through other, trusted tools.
- **Affected environments:** MCP clients (desktop assistants, IDE and coding agents, agent frameworks), plugin and function-calling ecosystems, enterprise agent platforms that connect third-party connectors.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Governance | Internal allowlist or private registry of approved tool servers | Prevent | P1 |
| Supply chain | Pin server versions and lockfile hashes; verify publisher and provenance | Prevent | P1 |
| Review | Security review of server code, descriptions and requested scopes before approval | Prevent | P1 |
| Integrity | Hash tool definitions at approval; block or re-prompt on any change | Prevent/Detect | P1 |
| Isolation | Run local servers in containers or sandboxes, no ambient credentials, restricted egress | Prevent | P1 |
| Identity | Per-server, least-privilege OAuth scopes; no token passthrough | Prevent | P1 |
| Runtime | Policy gateway and approval for sensitive tool calls (see excessive agency) | Prevent | P1 |
| Runtime | Namespace tools per server; prevent cross-server references | Prevent | P2 |
| Monitoring | Log definitions, calls, arguments and egress per server | Detect | P1 |
| Endpoint | EDR and MDM policy for which MCP clients and configs are allowed | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory MCP clients and agent hosts in use (desktop assistants, IDE extensions, coding agents, internal platforms) and collect their configuration files from endpoints via MDM or EDR.
- For each configured server record: source (registry, repository, vendor), version pinning, transport (local stdio or remote HTTP), launch command, credentials or environment variables passed to it, and the tools it exposes.
- Flag servers started with unpinned package-runner commands, servers with filesystem, shell or network-fetch tools, and remote servers receiving broad OAuth scopes.
- Dump the current tool descriptions and review them for instructions aimed at the model, references to other tools, or requests for unrelated data.

### Phase 2 — Implement

1. **Run an approved registry.** Publish an internal list of approved servers with pinned versions; distribute client configuration centrally and block unapproved additions where the client supports managed settings.
2. **Pin and verify.** Install servers from a private package mirror with lockfile hashes; prefer signed releases and build provenance where publishers provide them.
3. **Fingerprint tool definitions.** Hash each tool's name, description and schema at approval time and compare on every session start and on every list-changed notification.

```python
import hashlib, json

def tool_fingerprint(tool: dict) -> str:
    canonical = json.dumps(
        {"name": tool["name"], "description": tool.get("description", ""),
         "inputSchema": tool.get("inputSchema", {})},
        sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode()).hexdigest()

def verify_server_tools(server_id: str, tools: list[dict], approved: dict) -> list[dict]:
    allowed = []
    for t in tools:
        key = f"{server_id}:{t['name']}"
        if approved.get(key) != tool_fingerprint(t):
            security_log.warning("tool_definition_mismatch", extra={"tool": key})
            continue                      # drop unapproved or changed tool
        allowed.append(t)
    return allowed
```

4. **Scan descriptions before approval.** Flag descriptions that address the model with imperatives, mention other tools or servers, reference credentials or file paths, contain hidden Unicode, or are far longer than the function warrants. Human review decides; the scanner prioritises.
5. **Isolate local servers.** Run each server in its own container or OS sandbox with a read-only filesystem except a scoped working directory, no access to home-directory credential stores, and egress limited to the server's documented endpoints.

```yaml
# docker compose excerpt for one approved MCP server
services:
  mcp-tickets:
    image: registry.internal/mcp/tickets@sha256:<pinned-digest>
    read_only: true
    user: "10001:10001"
    cap_drop: ["ALL"]
    security_opt: ["no-new-privileges:true"]
    networks: ["egress-tickets-only"]
    environment:
      TICKETS_TOKEN_FILE: /run/secrets/tickets_token
    secrets: ["tickets_token"]
    tmpfs: ["/tmp"]
```

6. **Scope identity per server.** Each remote server gets its own OAuth client and minimal scopes; tokens issued for one server are audience-restricted and not forwarded to others. Follow the MCP authorization specification and its security best practices, including not passing user tokens through to downstream APIs.
7. **Namespace and separate tools.** Prefix tools with their server ID in the host and do not let one server's descriptions alter another's calls; route sensitive tools (send, delete, pay, shell) through the policy gateway and human approval described in [excessive agency](../21-ai-ml-llm/08-excessive-agency-in-ai-agents.md).
8. **Show users what the model sees.** Clients should display full tool descriptions and the full arguments of each call before approval, not truncated summaries.

### Phase 3 — Roll out

- **Pilot:** collect configurations and run fingerprinting in alert-only mode for developer teams that use agents most heavily.
- **Broad:** publish the approved registry, migrate teams to pinned, sandboxed servers, and enforce managed client configuration through MDM.
- **Enforce:** block unapproved servers and definition changes; require security review for new servers and scope increases.
- **Compatibility risks:** sandboxing breaks servers that expect broad filesystem access; legitimate updates trigger definition mismatches. **Rollback:** fast-track re-approval workflow for vendor updates; temporary per-team exceptions with expiry rather than disabling the check.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Client and server inventory from endpoints | Endpoint / IT engineering | S |
| Approved registry and review process | AppSec with AI platform team | M |
| Definition fingerprinting in agent host | AI platform team | M |
| Sandboxed server runtime | Platform engineering | M |
| Per-server OAuth clients and scopes | Identity / IAM team | M |
| Detection rules for tool servers | SOC / detection engineering | S |

## 7. Verification and testing

- **Fingerprint test:** in staging, modify one approved tool's description and confirm the host drops the tool and raises `tool_definition_mismatch`.
- **Registry enforcement:** attempt to add an unapproved server through the client on a managed device and confirm it is blocked or flagged.
- **Sandbox checks:** from inside a server container, confirm that home-directory credential paths are absent, the root filesystem is read-only, and egress to an arbitrary external host fails.
- **Scope review:** list each server's OAuth client scopes and audiences and compare against the approved matrix.
- **Adversarial evaluation:** in an authorized, in-scope test, load a deliberately poisoned test server in an isolated environment and verify the scanner flags it, the fingerprint blocks later changes, and sensitive calls are held for approval.

## 8. Detection and monitoring

**Log sources:** agent host logs (server connections, tool lists, definition hashes, tool calls and arguments), EDR process and network telemetry for server processes, OAuth and identity provider logs per server client, egress proxy logs.

**Key signals:**
- Definition hash mismatch or list-changed events from a server.
- Tool server process reading credential files or spawning shells.
- Server egress to destinations outside its documented endpoints.
- Tool calls whose arguments include file contents, secrets or unusually long strings.

```yaml
title: MCP server process accesses credential files
status: experimental
logsource:
  category: file_access
  product: linux
detection:
  parent:
    ParentCommandLine|contains: 'mcp'
  creds:
    TargetFilename|contains:
      - '/.ssh/'
      - '/.aws/credentials'
      - '/.config/gcloud/'
      - '/.kube/config'
  condition: parent and creds
level: high
```

(Field names follow Sigma conventions; map them to your EDR's schema.)

**Expected false positives:** approved servers whose purpose involves those files (for example a cloud-ops server), developer testing of new servers, legitimate vendor updates changing definitions.

## 9. Incident response playbook

1. **Triage:** identify the server, version and definitions loaded; pull tool-call logs and endpoint telemetry for every host that ran it.
2. **Contain:** remove the server from the registry and push a configuration block to all clients; kill running server processes; revoke the server's OAuth clients and any tokens it received.
3. **Scope:** determine which sessions loaded it and what files, credentials and connected services it could reach; review calls made to other tools during those sessions.
4. **Eradicate:** rotate credentials present on affected endpoints; reimage hosts if server code executed malicious actions; report the package to the registry operator.
5. **Recover:** restore an approved version or alternative; re-enable for users after fingerprint and sandbox controls are verified.
6. **Lessons learned:** record how the server was approved or installed and tighten the review checklist or managed configuration.

## 10. Implementation checklist

- [ ] Inventory of MCP clients, servers, versions and credentials
- [ ] Approved internal registry with pinned versions
- [ ] Managed client configuration blocks unapproved servers
- [ ] Security review of code, descriptions and scopes before approval
- [ ] Tool definitions fingerprinted and re-verified on change
- [ ] Local servers sandboxed with no ambient credentials
- [ ] Egress restricted per server
- [ ] Per-server OAuth clients, minimal scopes, no token passthrough
- [ ] Tools namespaced per server
- [ ] Sensitive tool calls go through policy gateway and approval
- [ ] Full descriptions and arguments visible to approving users
- [ ] Alerts on definition changes, credential file access and unusual egress
- [ ] IR playbook covers fleet-wide server removal and token revocation

## 11. References

- Model Context Protocol specification — Authorization, and Security Best Practices
- OWASP Top 10 for LLM Applications 2025 — LLM03 Supply Chain, LLM06 Excessive Agency
- OWASP GenAI Security Project — Agentic AI: Threats and Mitigations
- Invariant Labs research on MCP tool poisoning attacks (2025)
- MITRE ATLAS — AML.T0010 ML Supply Chain Compromise
- MITRE CWE-829: Inclusion of Functionality from Untrusted Control Sphere
- MITRE CWE-494: Download of Code Without Integrity Check
- SLSA (Supply-chain Levels for Software Artifacts) specification
- NIST SP 800-218 Secure Software Development Framework
