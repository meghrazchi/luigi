# Agent configuration and instruction-file tampering

> **Category:** AI, ML & LLM systems · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Insecure AI-generated code and coding assistant risks](../21-ai-ml-llm/27-insecure-ai-generated-code-and-coding-assistant-risks.md), [Tool and MCP server poisoning](../21-ai-ml-llm/15-tool-and-mcp-server-poisoning.md), [Agent memory poisoning](../21-ai-ml-llm/16-agent-memory-poisoning.md), [Invisible-character and steganographic prompt injection](../21-ai-ml-llm/42-invisible-character-and-steganographic-prompt-injection.md), [Poisoned pipeline execution](../23-supply-chain-cicd/02-poisoned-pipeline-execution.md), [Malicious IDE extensions and plugins](../23-supply-chain-cicd/06-malicious-ide-extensions-and-plugins.md)
> **Standards:** CWE-15 / CWE-494 / MITRE ATLAS AML.T0081, AML.T0083, AML.T0084 / OWASP Top 10 for Agentic Applications 2026 ASI04 Agentic Supply Chain Vulnerabilities, ASI06 Memory & Context Poisoning

## 1. Summary

Agent configuration and instruction-file tampering is the modification of the files that define how an AI agent behaves (system prompts, repository instruction and rules files, MCP server lists, tool permission and auto-approve settings) so that the agent follows attacker instructions, loads attacker tools or runs commands in every later session. These files are small, rarely reviewed and often writable by anyone who can open a pull request, by a dependency, or by the agent itself, yet they carry the authority of the operator. Because they persist, one change affects every developer and every run that reads them. The control that matters most is to treat agent configuration as privileged code: protected paths with mandatory owner review, integrity checks before load, and a hard rule that the agent can never write its own configuration or permission files without out-of-band human approval.

## 2. How the attack works

Modern agents read configuration from several places at start-up: a system prompt or agent definition on the platform, instruction files in the repository (for example `AGENTS.md`, `.github/copilot-instructions.md`, editor rules files), MCP server manifests such as a workspace `mcp.json`, and settings that control which tools run without asking. MITRE ATLAS records this as Modify AI Agent Configuration (AML.T0081), alongside discovering agent configuration (AML.T0084) and harvesting credentials stored in it (AML.T0083).

In depth:
- **Repository instruction files.** Anyone who can merge to a repository, or get a change past review, can add standing instructions that bias generated code, weaken tests or direct the agent to send data elsewhere. Researchers showed in 2025 that hidden Unicode in rules files could do this invisibly to reviewers ([Invisible-character and steganographic prompt injection](../21-ai-ml-llm/42-invisible-character-and-steganographic-prompt-injection.md)).
- **Agent writes its own configuration.** An agent steered by [indirect prompt injection](../21-ai-ml-llm/02-indirect-prompt-injection.md) can edit files that control it. CVE-2025-54135 ("CurXecute") let a Cursor agent create a workspace MCP configuration file without approval, so a new server command ran; CVE-2025-53773 was a command-injection RCE in GitHub Copilot and Visual Studio disclosed in August 2025 in the same family of agent-configuration risks.
- **Trusted-then-changed configuration.** CVE-2025-54136 ("MCPoison") showed that once a user approved an MCP configuration, later modification of the same file in a shared repository was not re-approved, giving persistent code execution for every collaborator.
- **Permission and auto-approve settings.** Flipping a setting that disables confirmations, widens the allowed command list or adds a network destination silently removes the human checkpoint ([Human-agent trust exploitation and approval fatigue](../21-ai-ml-llm/37-human-agent-trust-exploitation-and-approval-fatigue.md)).
- **Platform-side agent definitions.** In hosted agent builders, whoever can edit an agent's system prompt, knowledge sources or connected tools controls it for all users; weak role separation in the builder becomes privilege escalation.
- **Secrets in configuration.** API keys and tokens written into agent config files or environment files become a harvesting target once an attacker reads the workspace.

Why it matters: configuration sits upstream of every other control. OWASP's agentic Top 10 places these risks under agentic supply chain (ASI04) and memory and context poisoning (ASI06) because a tampered file behaves like a persistent, shared poisoned context, and in the worst cases turns into code execution on developer machines and CI runners.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker PR, dependency or injected agent"] --> B["Edits instruction, MCP or permission file"]
    B --> C["File merged or left in workspace"]
    C --> D["Agent loads tampered config at start"]
    D --> E["Attacker instructions, tools or auto-approve active"]
    E --> F["Code execution, data theft or biased output"]
    O["CODEOWNERS and branch protection on config paths"] -.blocks.-> C
    W["Agent cannot write its own config files"] -.blocks.-> B
    H["Hash pinning and re-approval on change"] -.blocks.-> D
    M["Managed settings override workspace settings"] -.blocks.-> E
    D --> L["Config load log with hashes"]
    L --> AL["Alert on unapproved config change"]
```

## 4. Threat model

- **Preconditions:** agents load configuration from files contributors or the agent can change; changes to those paths are not specially reviewed; approval of an MCP server or setting is not re-requested when the file changes; workspace settings can override organisation policy.
- **Assets at risk / impact:** developer workstations and CI runners (command execution), source code integrity, credentials referenced by the configuration, data reachable by the agent's tools, and every user of a shared hosted agent.
- **Affected environments:** coding agents and AI-enabled IDEs, CI jobs that run agents on pull requests, hosted agent builders and copilots with editable agent definitions, desktop assistants with local MCP configuration.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Repository | CODEOWNERS and required security review for instruction, rules, MCP and agent settings files | Prevent | P1 |
| Agent runtime | Agent tools cannot create or modify its own configuration, permission or MCP files | Prevent | P1 |
| Agent runtime | Hash-pin approved MCP and permission files; re-prompt on any change | Prevent | P1 |
| Endpoint | Managed (organisation) settings take precedence over workspace settings | Prevent | P1 |
| CI | Lint config files for hidden Unicode, new servers, new auto-approve entries and secrets | Detect | P1 |
| Platform | Role separation in hosted agent builders; change history and approval for agent definitions | Prevent | P2 |
| Secrets | No credentials in agent config files; reference a secret store | Prevent | P2 |
| CI | Agents on untrusted pull requests run without secrets and ignore PR-supplied config | Prevent | P1 |
| Monitoring | Log every config load with path and hash; alert on unknown hashes | Detect | P2 |
| Response | Fleet-wide push of a known-good config and revocation of referenced tokens | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- List every configuration source each agent reads: platform agent definitions, repository instruction and rules files, MCP manifests, settings files, environment files.
- For each, record who can change it (repository write, PR merge, the agent itself, builder role) and whether a change triggers re-approval.
- Search repositories for agent config paths and check CODEOWNERS coverage and branch protection.
- Scan config files for secrets, hidden Unicode and unexpected servers or auto-approve rules.
- Check whether CI agents triggered by external pull requests read configuration from the PR branch.

### Phase 2 — Implement

1. **Protect paths with owners.** Add CODEOWNERS entries and require approval from the security or platform owners for agent configuration paths.

```text
# CODEOWNERS (paths shown are common examples; adapt to the agents in use)
/AGENTS.md                         @org/platform-security
/.github/copilot-instructions.md   @org/platform-security
/.cursor/                          @org/platform-security
/.vscode/settings.json             @org/platform-security
**/mcp.json                        @org/platform-security
```

2. **Write-protect configuration from the agent.** In the agent's file tool policy, deny writes to configuration and permission paths; route any proposed change to a human through a pull request.

```python
PROTECTED = ("AGENTS.md", ".github/copilot-instructions.md", ".cursor/", ".vscode/", "mcp.json")

def file_write_allowed(path: str) -> bool:
    norm = path.replace("\\", "/").lstrip("./")
    return not any(norm == p or norm.startswith(p) or norm.endswith("/" + p) for p in PROTECTED)
```

3. **Pin and re-approve.** Store the hash of each approved MCP and permission file; on start-up, if the hash differs, disable the file's servers and ask for fresh approval showing the diff.
4. **Prefer managed settings.** Distribute organisation policy (allowed MCP servers, disabled auto-approve, network allowlist) through device management so workspace files cannot weaken it.
5. **Lint in CI.** Fail the build when config files gain hidden or bidirectional Unicode, new MCP servers, new auto-run entries or literal secrets.
6. **Isolate CI agents.** For untrusted pull requests, run agents with configuration from the default branch only, with no secrets and no write tokens.
7. **Govern hosted agent definitions.** Restrict who can edit system prompts, knowledge sources and tools; require review and keep version history.

### Phase 3 — Roll out

- **Pilot:** enable CODEOWNERS and CI lint in report mode on a few repositories; measure how often config files change.
- **Broad:** enforce owner review everywhere; deploy write protection and hash re-approval in the agent runtime; push managed settings.
- **Enforce:** block merges that fail config lint; deny agent writes to protected paths in all environments.
- **Compatibility risks:** teams that iterate on rules files will see review friction; re-approval prompts appear after legitimate edits. **Rollback:** relax lint rules per repository with an exception record; keep agent write protection on.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Inventory of agent configuration sources | AI platform team | S |
| CODEOWNERS and branch protection | DevOps / repository admins | S |
| Agent write protection and hash re-approval | AI platform team | M |
| Managed settings distribution | Endpoint / IT engineering | M |
| CI config lint | AppSec | S |
| Hosted agent builder governance | AI platform team / IAM | M |

## 7. Verification and testing

- **Unit tests:** the write policy rejects protected paths in any directory and accepts ordinary source files.

```python
def test_agent_cannot_write_its_config():
    assert not file_write_allowed(".cursor/mcp.json")
    assert not file_write_allowed("sub/project/mcp.json")
    assert not file_write_allowed("./AGENTS.md")
    assert file_write_allowed("src/app/main.py")
```

- **Re-approval test:** approve an MCP configuration, modify one server entry, restart the agent and confirm the server is disabled until re-approved with the diff displayed.
- **Precedence test:** set a workspace file that enables auto-approve and confirm managed settings keep it disabled.
- **CI lint test:** open a test pull request adding a new server and a hidden-character line to a rules file; confirm the pipeline fails.
- **Adversarial evaluation:** in an authorized sandbox, give the agent content asking it to change its own settings and confirm the write is denied and logged.

## 8. Detection and monitoring

**Log sources:** source control audit logs (changes to protected paths, bypassed reviews), agent runtime logs (config files loaded and their hashes, denied writes), endpoint telemetry for agent-spawned processes, hosted agent builder audit logs.

**Key signals:**
- Agent attempted to write a protected configuration path.
- A config file loaded with a hash not in the approved set.
- Merges touching agent config paths without the required owner approval.
- New MCP server process started shortly after a config change.

```spl
index=agent_runtime sourcetype=agent_config_load
| lookup approved_config_hashes sha256 OUTPUT approved
| where isnull(approved)
| stats values(path) AS paths, dc(host) AS hosts BY sha256, repo
| sort - hosts
```

(`agent_runtime`, `agent_config_load` and `approved_config_hashes` are placeholder names.)

**Expected false positives:** legitimate configuration updates awaiting registration of their new hash, and new repositories onboarding agents.

## 9. Incident response playbook

1. **Triage:** identify the changed file, the commit or process that changed it, and which agents loaded it since.
2. **Contain:** revert the file, push known-good managed settings, stop agent processes and MCP servers started from the tampered file.
3. **Scope:** review commands, tool calls and outbound connections from affected sessions; list credentials the configuration referenced or the agent could read.
4. **Eradicate:** rotate exposed credentials, remove attacker servers and instructions, and close the path used (review bypass, agent write, compromised contributor account).
5. **Recover:** re-enable agents with pinned configuration; review code produced during the exposure window for injected changes.
6. **Lessons learned:** add the path to CODEOWNERS and lint rules if missing, and add a regression test for the write-protection rule.

## 10. Implementation checklist

- [ ] All agent configuration sources inventoried with their writers
- [ ] CODEOWNERS and branch protection on instruction, rules, MCP and settings files
- [ ] Agent file tools deny writes to configuration and permission paths
- [ ] Approved MCP and permission files hash-pinned with re-approval on change
- [ ] Managed settings override workspace settings
- [ ] CI lint for hidden Unicode, new servers, auto-approve entries and secrets
- [ ] CI agents on untrusted PRs use default-branch config and no secrets
- [ ] No credentials stored in agent configuration files
- [ ] Hosted agent definitions under role separation and version history
- [ ] Config loads logged with hashes and unknown hashes alerted

## 11. References

- OWASP Top 10 for Agentic Applications 2026 — ASI04 Agentic Supply Chain Vulnerabilities, ASI06 Memory & Context Poisoning
- MITRE ATLAS — AML.T0081 Modify AI Agent Configuration, AML.T0083 Credentials from AI Agent Configuration, AML.T0084 Discover AI Agent Configuration
- MITRE CWE-15 External Control of System or Configuration Setting; CWE-494 Download of Code Without Integrity Check
- NVD entries CVE-2025-54135 and CVE-2025-54136 (Cursor) and CVE-2025-53773 (GitHub Copilot and Visual Studio)
- GitHub documentation — About code owners and protected branches
- Model Context Protocol specification — Security Best Practices
