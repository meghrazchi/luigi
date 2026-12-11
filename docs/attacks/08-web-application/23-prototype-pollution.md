# Prototype pollution

> **Category:** Web application · **Part:** Part II — Common · **Severity:** High · **Related:** [DOM-based XSS](../08-web-application/05-dom-based-xss.md), [Insecure deserialization](../08-web-application/15-insecure-deserialization.md), [OS command injection](../08-web-application/09-os-command-injection.md), [HTTP parameter pollution](../08-web-application/31-http-parameter-pollution.md), [Supply chain dependency attack](../14-cloud-container/08-supply-chain-dependency-attack.md)
> **Standards:** CWE-1321 / OWASP Top 10 2021 A03 Injection

## 1. Summary

Prototype pollution is a JavaScript-specific flaw where attacker-controlled keys such as `__proto__` or `constructor.prototype` let input modify `Object.prototype`, so every object in the process or page inherits attacker-chosen properties. On the server (Node.js) this can bypass authorization checks, crash the process or, combined with a suitable "gadget", lead to remote code execution; in the browser it often leads to DOM XSS. The control that matters most is never merging or assigning untrusted keys into plain objects: validate input against a schema, block prototype keys in merge utilities, and use prototype-less objects or `Map` for dynamic keys.

## 2. How the attack works

JavaScript objects inherit properties from their prototype chain. Code that recursively merges, clones or sets nested properties by path (`a.b.c = value`) using keys taken from input will, if a key is `__proto__`, write to the shared `Object.prototype` instead of to the target object. From then on, every object that lacks its own property of that name reads the polluted value.

In depth:
- **Sources.** JSON request bodies, query strings parsed into nested objects (`a[b][c]=1` style), URL fragments in the browser, configuration files, and message payloads (`postMessage`, queues).
- **Sinks.** Deep merge, extend, clone, "set by path" and defaults helpers, either hand-written or from libraries; historic examples include lodash (`defaultsDeep`, CVE-2019-10744) and jQuery (`$.extend` deep, CVE-2019-11358).
- **Gadgets.** The pollution matters when later code reads a property that was never set and trusts it: an `isAdmin` flag, an options object passed to `child_process.spawn` (for example `shell` or `env`), a template engine's compile options, or a DOM sanitizer configuration.
- **Impact by context.** Server side: privilege escalation, denial of service (every request crashes), and in some gadget chains code execution. Client side: DOM XSS through polluted script-loading or sanitizer options.

It matters because Node.js services and single-page apps use deep-merge patterns pervasively, the polluting code and the gadget can sit in different dependencies, and a single polluted property affects the whole process until restart.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker sends nested input with prototype keys"] --> B["Parser builds object from input"]
    B --> C["Deep merge or set-by-path copies keys"]
    C --> D["Object.prototype modified process-wide"]
    D --> E["Gadget reads inherited property"]
    E --> F["Auth bypass, crash, XSS or code execution"]
    V["Schema validation rejects unknown keys"] -.blocks.-> B
    K["Merge helpers block __proto__ constructor prototype"] -.blocks.-> C
    N["Null-prototype objects or Map for dynamic keys"] -.blocks.-> C
    P["Node --disable-proto and frozen prototypes"] -.blocks.-> D
    G["Own-property checks and explicit option defaults"] -.blocks.-> E
    S["SCA and SAST gates in CI"] -.blocks.-> C
    B --> M1["WAF and app logs flag prototype keys in input"]
    F --> M2["Alert on crash loops and unexpected child processes"]
```

## 4. Threat model

- **Preconditions:** a JavaScript runtime (Node.js, Deno, Bun or a browser); input with attacker-controlled keys reaches a recursive merge, clone or set-by-path function that does not filter prototype keys; a gadget later reads an inherited property.
- **Assets at risk / impact:** authorization decisions, process availability, server host (via code-execution gadgets), and user sessions in the browser (via DOM XSS).
- **Affected environments:** Node.js APIs (Express, Fastify, Koa, NestJS), server-side rendering frameworks, front-end SPAs that parse URL parameters into objects, and any library that does deep merging or path assignment.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Code | Schema-validate input; reject unknown and prototype keys | Prevent | P1 |
| Code | Safe merge/set helpers that skip `__proto__`, `constructor`, `prototype` | Prevent | P1 |
| Code | `Object.create(null)` or `Map` for dictionaries built from input | Prevent | P1 |
| Dependencies | Patch libraries with known prototype pollution CVEs; SCA gate | Prevent | P1 |
| Runtime | Node.js `--disable-proto=delete` or `throw` | Prevent | P2 |
| Runtime | Freeze `Object.prototype` at startup where compatible | Prevent | P2 |
| Code | Own-property checks (`Object.hasOwn`) and explicit option defaults | Prevent | P2 |
| SDLC | SAST rules for prototype-polluting assignment | Prevent | P2 |
| Edge | WAF rule for prototype keys in bodies and query strings | Detect | P3 |
| Monitoring | Crash loops, unexpected child processes, logged prototype keys | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Run SCA (`npm audit`, Dependabot, Snyk, OSV-Scanner) and list dependencies with prototype pollution advisories.
- Search code for deep-merge and set-by-path helpers: custom recursive `merge`/`extend`, `Object.assign` in loops, `_.merge`, `_.set`, `_.defaultsDeep`, `$.extend(true, ...)`, and query parsers configured to build nested objects.
- Identify every place request data becomes an object: JSON bodies, query parsing (`qs` options), form parsing, URL fragment parsing on the client.
- Look for gadget-prone sinks that read option objects: `child_process` calls, template engines, sanitizer configs.

### Phase 2 — Implement

1. **Validate input against a strict schema** so unknown keys never reach business logic. With Ajv:

```javascript
const Ajv = require("ajv");
const ajv = new Ajv({ removeAdditional: false });

const updateProfile = ajv.compile({
  type: "object",
  properties: {
    displayName: { type: "string", maxLength: 100 },
    prefs: {
      type: "object",
      properties: { theme: { enum: ["light", "dark"] } },
      additionalProperties: false,
    },
  },
  additionalProperties: false,
});

app.post("/profile", (req, res) => {
  if (!updateProfile(req.body)) return res.status(400).json(updateProfile.errors);
  // safe to use req.body
});
```

2. **Use a safe merge helper** that only copies own enumerable keys and skips dangerous names.

```javascript
const BLOCKED = new Set(["__proto__", "constructor", "prototype"]);

function safeMerge(target, source) {
  for (const key of Object.keys(source)) {
    if (BLOCKED.has(key)) continue;
    const value = source[key];
    if (value && typeof value === "object" && !Array.isArray(value)) {
      if (!Object.hasOwn(target, key) || typeof target[key] !== "object") {
        target[key] = Object.create(null);
      }
      safeMerge(target[key], value);
    } else {
      target[key] = value;
    }
  }
  return target;
}
```

3. **Use prototype-less containers** for dictionaries keyed by input: `Object.create(null)` or `new Map()`.
4. **Harden the runtime.** Start Node.js with `--disable-proto=delete` (removes the `__proto__` accessor) or `--disable-proto=throw`, and consider freezing the base prototype at startup after dependencies load.

```javascript
// entrypoint.js — run after all modules are loaded; test for compatibility first
Object.freeze(Object.prototype);
Object.freeze(Array.prototype);
```

```dockerfile
ENV NODE_OPTIONS="--disable-proto=delete"
CMD ["node", "entrypoint.js"]
```

5. **Write gadget-resistant code.** Use `Object.hasOwn(obj, key)` instead of `obj[key]` truthiness for security decisions, and pass explicit, fully populated option objects to sensitive APIs such as `child_process.spawn` (for example `{ shell: false, env: { ... } }`).
6. **Patch and pin dependencies.** Upgrade lodash, jQuery, `qs`, `minimist` and similar libraries to versions with fixes; enforce `npm audit --audit-level=high` in CI.
7. **Configure parsers conservatively.** Limit nesting depth and disable prototype keys in query-string parsers; `qs` exposes options such as `allowPrototypes` (keep it `false`) and `depth`.
8. **Client side:** avoid parsing URL fragments or query strings into nested objects; pin and update sanitizer libraries and pass explicit configs.

### Phase 3 — Roll out

- **Pilot:** enable `--disable-proto=delete` and schema validation on one service in staging; run the full test suite and a soak test.
- **Broad:** roll the safe-merge helper and lint rules into a shared library; apply `NODE_OPTIONS` through the base container image.
- **Enforce:** SCA and SAST gates blocking on new prototype pollution findings; freezing prototypes in services where tests pass.
- **Compatibility risks:** some older libraries rely on `__proto__` or on extending built-in prototypes, and will break under `--disable-proto` or freezing. **Rollback:** remove the flag through `NODE_OPTIONS` without a code change; keep schema validation and safe merge, which are low risk.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Dependency upgrades and SCA gate | Application developers / AppSec | M |
| Schema validation on all endpoints | Application developers | L |
| Shared safe-merge helper and lint rules | Platform / AppSec | S |
| Runtime flags and base image change | Platform / SRE | S |
| Detection rules | SOC / detection engineering | S |

## 7. Verification and testing

- **Unit tests:** feed objects containing `__proto__` and `constructor.prototype` keys (built with `JSON.parse` so the key is real) into merge helpers and assert `Object.prototype` is unchanged.

```javascript
const assert = require("node:assert");
const { test } = require("node:test");

test("safeMerge does not pollute Object.prototype", () => {
  const input = JSON.parse('{"__proto__": {"polluted": true}}');
  safeMerge({}, input);
  assert.strictEqual({}.polluted, undefined);
  assert.strictEqual(Object.prototype.polluted, undefined);
});
```

- **Runtime flag check:** confirm `process.execArgv` or `NODE_OPTIONS` contains `--disable-proto` in running containers.
- **SAST:** CodeQL JavaScript queries for prototype-polluting assignment and prototype pollution in merge utilities, plus Semgrep rules, run in CI with zero open findings.
- **SCA:** `npm audit` / OSV-Scanner shows no unresolved prototype pollution advisories.
- **Authorized testing:** include prototype pollution checks in authorized, in-scope DAST and code review of new merge utilities.

## 8. Detection and monitoring

**Log sources:** WAF logs, application request logs (validation failures), Node.js process crash and restart events, EDR or auditd process-creation events on app hosts.

**Key signals:**
- Request bodies or query strings containing `__proto__` or `constructor[prototype]` keys.
- Schema validation failures citing unexpected properties, clustered by source.
- Sudden crash loops across all instances of a service; unexpected child processes spawned by `node`.

```spl
index=web_app sourcetype=app_requests
  ("__proto__" OR "constructor%5Bprototype%5D" OR "constructor[prototype]")
| stats count values(uri_path) AS paths BY src_ip
| sort - count
```

(`index=web_app` and `sourcetype=app_requests` are placeholders.)

**Expected false positives:** security scanners, developers testing input validation, and documentation or code-sharing content that legitimately mentions these strings.

## 9. Incident response playbook

1. **Triage:** confirm whether the prototype was actually polluted (unexpected behavior across unrelated requests, crashes, injected properties) and identify the endpoint and sink.
2. **Contain:** restart affected processes to clear the polluted state; block the input pattern at the WAF; enable `--disable-proto` if not already set.
3. **Scope:** determine whether a gadget was reached: check for privilege changes, unexpected child processes, outbound connections, and file changes on hosts.
4. **Eradicate:** patch the vulnerable library or replace the merge code; add schema validation; add a regression test.
5. **Recover:** if code execution is suspected, rebuild hosts from clean images and rotate secrets available to the process.
6. **Lessons learned:** add the pattern to SAST custom rules and to the shared safe-merge library.

## 10. Implementation checklist

- [ ] Dependencies with prototype pollution advisories upgraded; SCA gate enabled
- [ ] Strict schema validation (`additionalProperties: false`) on JSON inputs
- [ ] Shared safe-merge/set helper blocks `__proto__`, `constructor`, `prototype`
- [ ] Dictionaries from input use `Object.create(null)` or `Map`
- [ ] Query parser depth limited and prototype keys disallowed
- [ ] `NODE_OPTIONS="--disable-proto=delete"` in base images where compatible
- [ ] `Object.prototype` frozen at startup where tests pass
- [ ] Security decisions use `Object.hasOwn`; sensitive API options fully specified
- [ ] SAST rules for prototype-polluting assignment in CI
- [ ] Unit tests for merge helpers with prototype keys
- [ ] Alerts on prototype keys in requests and on crash loops
- [ ] Incident playbook covers process restart and secret rotation

## 11. References

- OWASP Prototype Pollution Prevention Cheat Sheet
- PortSwigger Web Security Academy — Prototype pollution
- MITRE CWE-1321: Improperly Controlled Modification of Object Prototype Attributes ('Prototype Pollution')
- Node.js documentation — command-line option `--disable-proto`
- MDN Web Docs — `Object.create`, `Object.freeze`, `Object.hasOwn`
- GitHub Advisory Database entries for CVE-2019-10744 (lodash) and CVE-2019-11358 (jQuery)
- Ajv JSON Schema validator documentation
