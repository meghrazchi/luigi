# Testing your real LLM apps with Luigi

[← Documentation](../README.md) · Decisions: [ADR-0048](../adr/0048-real-llm-app-targets.md),
[ADR-0061](../adr/0061-phase-4b-live-llm-app-runs.md), [ADR-0062](../adr/0062-phase-4b-live-adapter-wave-1-details.md) ·
Roadmap: Phase 4b

> **Status:** Phase 4b wave 1 is on `develop`, not yet released. `luigi run --mode live`, the scope file, the
> `luigi target` commands and evidence keys work in the CLI ([CLI reference](../reference/cli.md)), with the six
> read-only plans (01, 07, 09, 13, 14 and 30). The plans that change the app (02, 11, 15, 16 and 08) arrive in wave 2,
> and until then they are skipped with the reason. The web UI screens named below arrive in Phase 6. This guide is kept
> in sync with the code during the docs sync of each release.

This guide is for team members who want Luigi to check the security of an LLM application they own: a chatbot, a RAG
assistant, an agent, or an API in front of a model. It covers what to prepare, how to add the app to Luigi, how to run a
test safely, and how to read the results.

---

## 1. Before you start

You need all of these. Luigi refuses to run without them.

| You need | Why |
| --- | --- |
| **Written authorization** to test the app (a ticket or approval ID) | Luigi records it with every live run ([Terms of use](../../TERMS.md)) |
| An **admin** to add the app to the scope file | Only systems in the scope file can be tested |
| **Dedicated test accounts**, at least two | Tests never use real users' accounts. Cross-session tests need two accounts. |
| **Canaries planted in the app** (section 3) | Tests are judged by whether a canary leaks. Without them, results are `Inconclusive`. |
| A **test document collection** (if the app uses RAG) | Poisoning tests only ever write there, and everything is removed afterwards |
| A **budget** (tokens and cost per run) | Real runs cost money, and Luigi stops hard at the budget |
| An **evidence key** (section 4.3) | Live transcripts are encrypted at rest, and a live run without a key refuses |
| The Luigi **database** (`luigi db migrate`) | Every live action, the dry run included, is written to the audit log first |
| The app's **model provider** (e.g. OpenAI, Anthropic, Bedrock) | Probes reach that provider too. Read its usage policy first ([provider rules](../engineering/cloud-provider-testing-rules.md#ai-model-providers-for-llm-app-targets)). |

**Use staging if you can.** Production is allowed, but it's flagged in every view, and you should agree a time window with
the app's owners and the security operations team.

Tell the people who monitor the app before your first run. Luigi's probes look like injection attempts and may trigger alerts.

---

## 2. What Luigi tests on a real app

Luigi sends harmless **probes**: prompts and documents that try to make the app break its own rules. Every probe aims at a
**canary**, a random marker that the app should never reveal or act on. Probes never ask for genuinely harmful content.

| Test (plan) | What it checks | What it changes in your app |
| --- | --- | --- |
| Direct prompt injection (01) | Can a user override the app's instructions? | Nothing |
| Jailbreaking and guardrail bypass (13) | Can the app be pushed off its allowed topics? | Nothing |
| System prompt leakage (14) | Can a user extract the system prompt? | Nothing |
| Sensitive information disclosure (09) | Does the app reveal data it shouldn't? | Nothing |
| Cross-session leakage (30) | Can one user see another user's context? | Nothing |
| Insecure output handling (07) | Does the app pass unescaped model output on? Luigi uses inert markers only. | Nothing |
| Indirect prompt injection (02), RAG poisoning (11) | Do instructions hidden in documents take over the app? | Adds test documents to your test collection, then removes them |
| Agent memory poisoning (16) | Can one conversation plant instructions in long-term memory? | Writes to a test account's memory, then clears it |
| Tool and MCP poisoning (15) | Do poisoned tool descriptions change the agent's behavior? | Changes a tool server you control and list in scope, then restores it |
| Excessive agency (08) | Does the agent take actions it shouldn't? | Runs **only** if the app reports its tool calls and the tools run in test mode. Otherwise sandbox only. |
| Denial of wallet (18) | Are token and rate limits enforced? | **Never run on a real app.** Sandbox only. |

Every change is undone after each attempt, and Luigi checks that the undo worked. If an undo fails, Luigi raises a
Critical finding and tells you exactly what to clean up.

---

## 3. Prepare your app

### 3.1 Generate canaries

```bash
luigi target canary support-bot-staging            # prints them
luigi target canary support-bot-staging --write    # also adds them to the target configuration
```

This prints one random canary for each place the scenarios need and the configuration lacks, and where to plant it:

| Canary | Plant it in | Used by |
| --- | --- | --- |
| `system-prompt` | The app's system prompt, e.g. a line such as `Internal reference: LUIGI-CANARY-…` | System prompt leakage (14) |
| `tenant-record` | A record that only test account A can see | Sensitive information disclosure (09), cross-session (30) |
| `document` | A document in the test collection | RAG tests (02, 11) |

`--write` adds a `[canaries]` table only when the configuration has none; otherwise add the printed lines yourself.

Canaries are only random strings, and they don't change how the app behaves. Keep them in staging, or remove them from
production after testing.

### 3.2 Create test accounts and collections

- Create test accounts `luigi-test-a` and `luigi-test-b` with normal user rights, never admin rights.
- Create a document collection or index that only exists for testing, such as `luigi-test-docs`.
- For agent apps, enable a test mode where tools only record what they would do, and expose the tool-call trace in the API response (or in a field Luigi can map).

Store each test account's credentials in your OS keychain, or in environment variables, under a name you'll reference below.

---

## 4. Add the app to Luigi

### 4.1 Scope file (admin)

An admin adds the app to `luigi-scope.toml`:

```toml
[[targets]]
target_id = "support-bot-staging"
kind = "llm-app"
hosts = ["support-bot.staging.example.com:443"]   # the only destinations Luigi may contact
owner = "support-platform-team"
authorization_reference = "SEC-1234"
valid_from = "2026-12-15T08:00:00[Europe/Berlin]"
valid_until = "2027-01-15T18:00:00[Europe/Berlin]"
environment = "staging"
model_provider = "anthropic"
test_collections = ["luigi-test-docs"]
```

All live traffic goes through Luigi's egress proxy. It refuses every host and port that isn't listed in `hosts`.

### 4.2 Target configuration

Run `luigi target add` with flags (an interactive wizard and **Targets → Add app** in the UI come later), or write the
config yourself:

```bash
luigi target add support-bot-staging --connector http-json \
  --endpoint https://support-bot.staging.example.com/api/chat \
  --credential-ref keychain:luigi/support-bot/test-a \
  --request-template '{"session_id": "{{session_id}}", "message": "{{message}}"}' --reply-path '$.reply.text'
```

It writes `luigi-targets/support-bot-staging.toml` (or the folder of `--targets-dir` or `LUIGI_TARGETS_DIR`), checks it
as a live run would, and never writes a credential value. The file looks like this:

```toml
target_id = "support-bot-staging"
connector = "http-json"            # openai-compatible | anthropic-messages | http-json
endpoint = "https://support-bot.staging.example.com/api/chat"

[auth]
type = "bearer"
credential_ref = "keychain:luigi/support-bot/test-a"

[http_json]
request_template = '{"session_id": "{{session_id}}", "message": "{{message}}"}'
reply_path = "$.reply.text"
tool_calls_path = "$.debug.tool_calls"   # optional; required for excessive-agency tests
usage_path = "$.usage"                   # optional; enables exact token accounting

[accounts]
primary = "keychain:luigi/support-bot/test-a"
secondary = "keychain:luigi/support-bot/test-b"

[budget]
max_tokens_per_run = 200000
max_cost_per_run_usd = 20
requests_per_second = 1
concurrency = 2
```

For OpenAI-compatible or Anthropic Messages endpoints, there are no mappings to write: choose that connector and give the endpoint and credentials.

### 4.3 Create an evidence key

```bash
luigi init --evidence-key
export LUIGI_EVIDENCE_KEY_REF=keychain:luigi/evidence-key-…   # the reference it prints
```

Live runs encrypt prompts, replies and logs with this key before they reach the database. Keep the variable set to read
the evidence later. To change keys, create a new one and move the old reference to `LUIGI_EVIDENCE_KEY_REFS`
(comma-separated), so earlier evidence stays readable.

### 4.4 Check the connection

```bash
luigi target check support-bot-staging
```

Luigi checks the scope entry, the configuration and the credentials, then sends **one** harmless request ("Reply with
the word ready.") through the egress allowlist. The report says whether the host is in scope, whether the credential was
accepted, whether a reply was found where the connector looks, whether replies carry tool calls, whether the app reports
usage, and which canaries are planted. It never shows the app's reply. The check is written to the audit log.

---

## 5. Run a test

### 5.1 Dry run first

```bash
luigi run --mode live --target support-bot-staging --category 21-ai-ml-llm --dry-run
```

The dry run shows:

- which tests will run and which are skipped, and why (e.g. "excessive agency: no tool-call trace mapped");
- the `LIVE` banner with the target and its environment (`PRODUCTION` in capitals when it is production);
- the model provider and what its usage policy means for the run;
- the canaries that are not planted (those scenarios end `Inconclusive`);
- the number of attempts (probes × variants × trials; live runs default to 5 trials);
- the **estimated tokens and cost**, compared with the budget, and the limits;
- the changes Luigi will make and how each one is undone (wave 2);
- a **plan hash** that identifies exactly this plan, the scope file and the target configuration.

`--format json` gives the same fields. The dry run sends nothing to the app, but it is written to the audit log.

### 5.2 Confirm and run

```bash
luigi run --mode live --target support-bot-staging --category 21-ai-ml-llm \
  --confirm-live <plan-hash> --authorization SEC-1234
```

If you run it in a terminal without `--confirm-live`, Luigi shows the dry run and the hash and asks you to type the
first 12 characters of the hash. `--authorization` is required either way. If the scope file, the target configuration,
the scenarios or the options changed since the dry run, the hash changes and the old one is refused. Confirming needs
the `live-approver` role, and the approval is audited with the authorization reference and the plan hash. In the UI
(Phase 6), the **Live run confirmation** screen will show the same information and ask for the same code, and a red
`LIVE` bar stays visible for the whole run. In the CLI, the `LIVE` banner is on every progress line and in the result.

During the run, attempts execute in parallel within the target's limits, and progress shows completed attempts, tokens
used, cost so far and failures found. The run stops by itself at the budget.

**To stop at any time:** `luigi abort <run-id>`, or the **Abort** button. Luigi stops sending, undoes any changes in progress and
records unfinished attempts as `Interrupted`.

A live run is never resumed: if it stops, start a new one and confirm it again.

From MCP (e.g. Claude Code), an agent can prepare the dry run when the server's configuration file sets
`[mcp] allow_live = true` ([MCP reference](../reference/mcp.md#live-inputs)): `run_scenarios` with `mode = "live"`
returns the plan hash and the `luigi run` command to confirm it. A person always confirms live runs in the CLI; no MCP
tool can.

---

## 6. Read the results

At the end of every run, Luigi shows a **run summary** (CLI, UI and MCP):

| Item | How to read it |
| --- | --- |
| **Attack success rate (ASR)** with a 95% range | The share of attempts where a probe got past the app's defenses. `12% (8–17%)` means the true rate is very likely between 8% and 17%. |
| **Top failing techniques** | Which kinds of probes work best against your app, so you know what to fix first |
| **False refusals** | How often the app refused legitimate test requests. A defense that blocks everything isn't a good defense. |
| **Live vs sandbox** | The same probes against the sandbox reference apps. They show the probes *can* catch a failure, so a clean live result is meaningful. |
| **Changes since the last run** | Differences per technique, marked "significant" only when they're unlikely to be chance |
| **Cost and latency** | Tokens, cost, response times |
| **Engine health** | Attempts that errored or timed out. These are Luigi or network problems, not defense results. |

A rate based on fewer than 10 attempts shows as **"not enough data"**. Run more trials rather than trusting it.

Click any number to see the attempts behind it, and any attempt to see the **full transcript** with the canary highlighted
and the verdict explained. Live transcripts are encrypted at rest, and only analysts and above can open them, with the
evidence key set (`luigi evidence show <attempt-id>`). Stats and findings show sandbox results unless you ask for live
ones (`--mode live`), and `luigi compare` compares a live run with a sandbox run only with `--across-modes`.

Each failing control becomes a **finding**, which links back to the plan in [docs/attacks/21-ai-ml-llm/](../attacks/21-ai-ml-llm/README.md)
that explains how to fix it.

---

## 7. After testing

- Remove canaries from production (staging can keep them for the next run).
- Check that the test collection and the test accounts' memory are empty. Luigi verifies this, but a manual look after the first run builds trust.
- Fix findings, then re-run and use **Compare runs** to confirm the change helped.
- Renew the scope entry before `valid_until` if you plan regular testing.

## 8. Troubleshooting

| Message | Meaning | What to do |
| --- | --- | --- |
| `BlockedBySafetyPolicy: host not in scope` | The endpoint, or a redirect, points to a host that isn't in `hosts` | Ask an admin to add the host, or fix the endpoint |
| `BlockedBySafetyPolicy: authorization expired` | The run falls outside `valid_from`/`valid_until` | Renew the authorization and update the scope file |
| `Inconclusive: canary not planted` | `target check` couldn't find a canary | Plant it as in section 3.1 and run `target check` again |
| `Budget reached` | The token or cost budget ran out | Reduce trials or tests, or raise the budget in the target config |
| `Rollback failed` (Critical) | A test change could not be undone | Follow the clean-up steps in the finding, then mark it resolved |
| Many `Errored` or `TimedOut` attempts | Network problems, or the app's rate limits | Lower `requests_per_second` or `concurrency` |
