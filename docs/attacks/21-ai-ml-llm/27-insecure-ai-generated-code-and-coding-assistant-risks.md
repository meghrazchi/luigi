# Insecure AI-generated code and coding assistant risks

> **Category:** AI, ML & LLM systems · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Hallucinated package names (slopsquatting)](../21-ai-ml-llm/23-hallucinated-package-names-slopsquatting.md), [Overreliance and AI misinformation](../21-ai-ml-llm/24-overreliance-and-ai-misinformation.md), [Excessive agency in AI agents](../21-ai-ml-llm/08-excessive-agency-in-ai-agents.md), [Indirect prompt injection](../21-ai-ml-llm/02-indirect-prompt-injection.md), [Malicious IDE extensions and plugins](../23-supply-chain-cicd/06-malicious-ide-extensions-and-plugins.md), [Hardcoded secrets](../15-cryptography-data/02-hardcoded-secrets.md), [Unexpected code execution and sandbox escape in AI agents](../21-ai-ml-llm/34-unexpected-code-execution-and-sandbox-escape-in-ai-agents.md), [Agent configuration and instruction-file tampering](../21-ai-ml-llm/38-agent-configuration-and-instruction-file-tampering.md)
> **Standards:** OWASP Top 10 for LLM Applications 2025 LLM09 Misinformation (unsafe code generation), LLM06 Excessive Agency / NIST SP 800-218 SSDF

## 1. Summary

AI coding assistants and autonomous coding agents now write a large share of new code. They reproduce insecure patterns from their training data (string-built SQL, weak crypto, missing authorization checks, disabled TLS verification), invent dependencies, and are trusted more than they deserve. Agentic tools add a second risk: they run shell commands, edit configuration and open pull requests with the developer's credentials, and can be steered by content in the repository, issues or web pages. The control that matters most is to treat AI-authored changes exactly like untrusted contributor code: mandatory human review plus automated SAST, secret and dependency gates in CI, while running coding agents in sandboxes without production credentials.

## 2. How the attack works

There are two related problems: the code is often insecure, and the tool itself is a privileged actor in the development environment.

In depth:
- **Insecure suggestions.** Models complete code in the style of what they have seen. Academic studies found a substantial share of assistant-generated programs in security-relevant scenarios contained vulnerabilities (Pearce et al., "Asleep at the Keyboard?"), and a user study found participants with an assistant wrote less secure code while being more confident it was secure (Perry et al., 2023). Common defects: injection, path traversal, missing authorization, hardcoded secrets, insecure randomness, outdated crypto, disabled certificate checks, permissive CORS, verbose error handling.
- **Plausible but wrong security logic.** Generated authentication, input validation and crypto code compiles and passes happy-path tests but has subtle gaps, which reviewers miss because the code looks idiomatic (see [Overreliance and AI misinformation](../21-ai-ml-llm/24-overreliance-and-ai-misinformation.md)).
- **Dependency risk.** Suggested packages may be outdated, vulnerable, unmaintained or nonexistent and later registered by attackers ([slopsquatting](../21-ai-ml-llm/23-hallucinated-package-names-slopsquatting.md)).
- **Agent actions with developer privileges.** Coding agents run tests, install packages, call CLIs and push branches. With auto-approve modes they can modify CI workflows, delete files or reach cloud accounts using whatever credentials sit in the developer's shell.
- **Steering through repository content.** Agents read READMEs, issues, pull request comments, dependency source and fetched web pages. Instructions planted there are an [indirect prompt injection](../21-ai-ml-llm/02-indirect-prompt-injection.md) path. Agent configuration and rules files (for example `.github/copilot-instructions.md`, `AGENTS.md`, editor rules files) are especially sensitive; researchers demonstrated in 2025 that hidden Unicode in such files could silently bias generated code.
- **Tool and extension supply chain.** Assistant extensions, MCP servers and plugins run inside the IDE with access to code and tokens ([Malicious IDE extensions and plugins](../23-supply-chain-cicd/06-malicious-ide-extensions-and-plugins.md)).
- **Code and secret leakage.** Code and open files are sent to the assistant's backend as context; unmanaged tools may retain them (see [Shadow AI](../21-ai-ml-llm/26-shadow-ai-and-data-leakage-to-public-ai-tools.md)).

Why it matters: AI tools increase the volume and speed of change, which overwhelms manual review and lets small defects reach production at scale. Volume, not novelty, is what makes the problem serious.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Developer prompts assistant or agent"] --> B["Context includes repo files, issues, web pages"]
    B --> C["Model generates code and commands"]
    C --> D["Agent executes commands in dev environment"]
    C --> E["Code with insecure pattern or bad dependency"]
    D --> F["Credential misuse or config tampering"]
    E --> G["Pull request merged"]
    G --> H["Vulnerability in production"]
    SB["Sandboxed agent, no prod credentials, command allowlist"] -.blocks.-> F
    CFG["CODEOWNERS and Unicode scan on agent config files"] -.blocks.-> B
    SAST["SAST, secret scan and dependency review in CI"] -.blocks.-> G
    REV["Required human review and branch protection"] -.blocks.-> G
    LIB["Secure-by-default libraries and paved-road templates"] -.blocks.-> E
    D --> L1["Agent command and tool audit log"]
    G --> L2["Alert on AI-authored PR merged without review"]
```

## 4. Threat model

- **Preconditions:** developers use AI assistants or agents; generated code reaches main branches without independent security checks; agents run with the developer's credentials and network access; agent configuration files are writable by any contributor.
- **Assets at risk / impact:** application security (new vulnerabilities at scale), source code confidentiality, developer workstation and cloud credentials, CI/CD pipelines and release integrity, software supply chain for downstream customers.
- **Affected environments:** IDE assistants (GitHub Copilot, Cursor, JetBrains AI and similar), CLI and autonomous coding agents, AI code-review bots, CI-integrated agents that open or merge pull requests.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Pipeline | SAST, secret scanning and dependency review as required checks | Detect/Prevent | P1 |
| Pipeline | Branch protection: human approval required, agents cannot approve their own PRs | Prevent | P1 |
| Agent runtime | Sandbox (devcontainer or VM), no production credentials, egress allowlist | Prevent | P1 |
| Agent runtime | Command and tool allowlist; confirmation for destructive or network actions; no auto-approve on sensitive repos | Prevent | P1 |
| Repository | CODEOWNERS for CI workflows and agent config/rules files; invisible Unicode check | Prevent | P2 |
| Tooling | Approved assistant list with enterprise terms; extensions and MCP servers allowlisted | Prevent | P2 |
| Tooling | Enable vendor security features such as public-code matching filters and content exclusions for secrets | Prevent | P2 |
| Engineering | Secure-by-default libraries and templates so the easy path is safe | Prevent | P2 |
| Process | Label AI-assisted changes; heightened review for auth, crypto and input handling | Detect | P2 |
| Training | Secure review of AI output for developers | Prevent | P3 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory assistants, agents, extensions and MCP servers in use, and whether they run under enterprise accounts.
- Check repositories for branch protection, required reviews and required status checks; note any bot or agent identity with merge rights.
- Review how agents run: on laptops with cloud CLI sessions, in containers, or in CI with which tokens and permissions.
- Find agent configuration and rules files across repositories and check who can change them.
- Baseline SAST and secret-scanning findings to measure change as AI usage grows.

### Phase 2 — Implement

1. **Make security checks mandatory.** Run SAST, dependency review and secret scanning on every pull request and require them in branch protection.

```yaml
# .github/workflows/pr-security.yml (excerpt)
on: pull_request
permissions:
  contents: read
  security-events: write
jobs:
  security:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: github/codeql-action/init@v3
        with:
          languages: python, javascript
      - uses: github/codeql-action/analyze@v3
      - uses: actions/dependency-review-action@v4
        with:
          fail-on-severity: high
```

2. **Require independent human review.** Enable branch protection or rulesets with at least one approving review from someone other than the author, dismiss stale approvals, and do not grant agent or bot identities approval or bypass rights.
3. **Protect sensitive paths with CODEOWNERS.** Route changes to CI, infrastructure and agent instructions to security-aware owners.

```text
# .github/CODEOWNERS
/.github/workflows/            @org/platform-security
/.github/copilot-instructions.md  @org/platform-security
/AGENTS.md                     @org/platform-security
/infra/                        @org/cloud-platform
/src/auth/                     @org/appsec
```

4. **Scan agent configuration and prompts for hidden characters.** Fail CI if rules or instruction files contain bidirectional controls or invisible Unicode.

```python
import sys, pathlib
SUSPECT = set(range(0x200B, 0x2010)) | set(range(0x202A, 0x202F)) \
        | set(range(0x2066, 0x206A)) | {0xFEFF} | set(range(0xE0000, 0xE0080))
bad = []
for path in sys.argv[1:]:
    text = pathlib.Path(path).read_text(encoding="utf-8")
    for n, line in enumerate(text.splitlines(), 1):
        if any(ord(ch) in SUSPECT for ch in line):
            bad.append(f"{path}:{n}")
if bad:
    print("Hidden or bidi Unicode found:", *bad, sep="\n")
    sys.exit(1)
```

5. **Sandbox coding agents.** Run agents in a devcontainer or ephemeral VM with only the repository mounted, no cloud CLI sessions or production secrets, outbound access limited to package registries and the model API, and short-lived scoped tokens for pushes.
6. **Restrict agent permissions.** Configure the agent's allowed commands and tools; require confirmation for package installation, network calls, file deletion outside the workspace, and edits to CI or infra; disable auto-approve modes on repositories that deploy to production.
7. **Govern tools.** Approve assistants under enterprise terms; allowlist IDE extensions and MCP servers; exclude secret-bearing files from assistant context where the product supports content exclusion.
8. **Pave the road.** Provide vetted wrappers (parameterized DB access, output encoding, HTTP clients with TLS verification, crypto helpers) and project templates, and add them to the assistant's instruction file so suggestions use them.
9. **Mark AI-assisted work.** Use a commit trailer or PR label convention so reviewers apply extra scrutiny to authentication, authorization, crypto and input handling.

### Phase 3 — Roll out

- **Pilot:** required checks and CODEOWNERS on a few high-risk repositories; sandboxed agents for one team.
- **Broad:** org-wide rulesets; agent sandbox image published as the default; extension allowlist enforced.
- **Enforce:** agents without sandbox may not operate on production-deploying repositories; merges blocked on failing security checks.
- **Compatibility risks:** CI time increases; SAST false positives slow teams; sandboxes break tools that expect local credentials. **Rollback:** move individual checks to non-blocking while tuning; keep human review mandatory.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Required security checks and rulesets | DevSecOps / platform engineering | M |
| CODEOWNERS and config-file protection | Repository owners / AppSec | S |
| Agent sandbox image and token model | Developer productivity team | M |
| Assistant, extension and MCP governance | IT / security architecture | M |
| Secure-by-default libraries and templates | AppSec / platform engineering | L |
| Developer training on reviewing AI output | Security champions | S |

## 7. Verification and testing

- **Rule verification:** open a test PR that adds a known-vulnerable pattern (for example string-concatenated SQL in a test fixture branch) and confirm CodeQL or Semgrep flags it and the merge is blocked.
- **Dependency gate:** add a dependency with a known high-severity advisory in a test branch; confirm dependency review fails.
- **Secret gate:** commit a provider test token format in a scratch repository with push protection enabled; confirm the push is blocked.
- **Unicode check:** unit test the scanner with files containing each suspect range; confirm CI fails.
- **Agent sandbox:** from inside the agent environment, verify cloud credential lookups return nothing and egress to non-allowlisted hosts fails.
- **Review enforcement:** confirm via repository rulesets API or settings that bots cannot approve and that admins cannot bypass without an audit entry.
- **Evaluation:** periodically run a secure-coding benchmark of representative prompts through the approved assistant and track the vulnerability rate.

## 8. Detection and monitoring

**Log sources:** source-control audit logs (merges, ruleset bypasses, CODEOWNERS changes), code scanning and secret scanning alerts, agent command logs, endpoint and EDR telemetry on developer machines, CI logs.

**Key signals:**
- Pull requests from agent identities merged without human approval or with ruleset bypass.
- Changes to workflows or agent instruction files outside the normal owners.
- Spikes in new SAST or secret-scanning alerts per repository after assistant rollout.
- Agent processes spawning cloud CLIs, credential tools or unexpected network connections.

```yaml
title: Pull request merged by bypassing branch protection
logsource:
  product: github
  service: audit
detection:
  selection:
    action: 'protected_branch.policy_override'
  condition: selection
level: high
```

Confirm the action name against your GitHub audit log export, and add the equivalent ruleset-bypass event if you use repository rulesets.

**Expected false positives:** emergency hotfixes with documented bypass, bulk dependency bots with approved exemptions, scanner noise in test fixtures.

## 9. Incident response playbook

1. **Triage:** identify the vulnerable change or harmful agent action, the tool and model involved, and the author and reviewer.
2. **Contain:** revert or hotfix the change; if an agent acted, stop its sessions and revoke its tokens and any credentials it could reach.
3. **Scope:** search for the same insecure pattern across repositories (CodeQL or Semgrep query); check other repositories touched by the same agent or prompt template.
4. **Eradicate:** fix all instances; correct the instruction file or template that encouraged the pattern; remove any planted instructions from repository content.
5. **Recover:** redeploy, rotate exposed secrets, and notify customers if a shipped vulnerability was exploited.
6. **Lessons learned:** add a custom SAST rule for the pattern, update paved-road libraries, and adjust agent permissions.

## 10. Implementation checklist

- [ ] Inventory of assistants, agents, extensions and MCP servers
- [ ] SAST, dependency review and secret scanning required on every PR
- [ ] Branch protection with independent human approval; agents cannot approve
- [ ] CODEOWNERS on CI, infra and agent instruction files
- [ ] Invisible and bidi Unicode check on instruction and rules files
- [ ] Coding agents run in sandboxes without production credentials
- [ ] Agent command allowlist and confirmation for sensitive actions
- [ ] Approved tools under enterprise terms; content exclusion for secret files
- [ ] Secure-by-default libraries referenced in assistant instructions
- [ ] AI-assisted changes labelled for heightened review
- [ ] Alerts on ruleset bypass and agent-authored merges
- [ ] Periodic secure-coding evaluation of the approved assistant

## 11. References

- OWASP Top 10 for LLM Applications 2025 — LLM09 Misinformation, LLM06 Excessive Agency, LLM03 Supply Chain
- NIST SP 800-218 Secure Software Development Framework (SSDF) and SP 800-218A SSDF Community Profile for Generative AI
- OWASP Secure Code Review Guide
- Pearce et al., "Asleep at the Keyboard? Assessing the Security of GitHub Copilot's Code Contributions" (IEEE S&P 2022)
- Perry et al., "Do Users Write More Insecure Code with AI Assistants?" (ACM CCS 2023)
- GitHub documentation: rulesets, CODEOWNERS, code scanning with CodeQL, dependency review, secret scanning push protection
- CISA and partners, Secure by Design guidance
