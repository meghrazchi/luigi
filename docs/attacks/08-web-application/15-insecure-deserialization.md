# Insecure deserialization

> **Category:** Web application · **Part:** Part II — Common · **Severity:** Critical · **Related:** [Server-side template injection (SSTI)](../08-web-application/16-server-side-template-injection-ssti.md), [OS command injection](../08-web-application/09-os-command-injection.md), [XML external entity (XXE)](../08-web-application/08-xml-external-entity-xxe.md), [Supply-chain dependency attack](../14-cloud-container/08-supply-chain-dependency-attack.md), [JWT attacks](../09-authentication-session/07-jwt-attacks.md)
> **Standards:** CWE-502 (Deserialization of Untrusted Data) / MITRE ATT&CK T1190 / CAPEC-586 (Object Injection) / OWASP Top 10 2021 A08 Software and Data Integrity Failures

## 1. Summary

Insecure deserialization occurs when an application deserializes attacker-controlled data into live objects, enabling tampering or remote code execution through crafted object graphs. In languages whose native serializers restore arbitrary types (Java, .NET, PHP, Python, Ruby), existing library classes can be chained into "gadget chains" that run code during deserialization. The control that matters most is to never deserialize untrusted data with native object serializers: use data-only formats such as JSON or Protobuf with strict schemas, and sign any state that must round-trip through clients.

## 2. How the attack works

The app deserializes attacker-controlled data into live objects, enabling tampering or remote code execution via crafted object graphs.

Languages that restore arbitrary object types can be fed "gadget chains" that execute code during deserialization (Java, PHP, .NET, Python `pickle`). The chain is built from classes already on the application's classpath or autoload path whose deserialization hooks (magic methods, `readObject`, property setters, `__reduce__`) perform side effects; the attacker only supplies the serialized graph that wires them together. Even without RCE, tampered objects bypass logic or escalate privileges — for example a serialized session or "remember me" object whose role field has been altered.

Common entry points: cookies and hidden fields carrying serialized state, message queues, RMI/JMX and other binary RPC endpoints, cache entries, file uploads, and polymorphic JSON/YAML parsers configured to honour type hints.

## 3. Attack and defense diagram

```mermaid
flowchart TD
    A["Attacker crafts serialized object graph"] --> B["Blob delivered via cookie, body, queue or RPC"]
    B --> C["App passes blob to native deserializer"]
    C --> D["Deserializer instantiates attacker-chosen types"]
    D --> E["Gadget chain side effects run"]
    E --> F["Code execution or logic tampering"]
    K1["HMAC-signed state verified before parsing"] -.blocks.-> B
    K2["Data-only formats: JSON or Protobuf with DTO schemas"] -.blocks.-> C
    K3["Type allowlist: jdk.serialFilter, allowed_classes false, TypeNameHandling None"] -.blocks.-> D
    K4["Patch gadget-bearing libraries, least-privilege process"] -.blocks.-> E
    D1["Detect: filter status REJECTED in Java logs"] -.monitors.-> D
    D2["Detect: WAF CRS 944xxx hits"] -.monitors.-> B
    D3["Detect: app process spawning shell"] -.monitors.-> F
```

## 4. Threat model

- **Preconditions:** attacker-controllable bytes reach a native deserializer (Java `ObjectInputStream`, .NET `BinaryFormatter`/`NetDataContractSerializer`, PHP `unserialize`, Python `pickle`, Ruby `Marshal`, unsafe YAML loaders, or polymorphic JSON with type hints enabled); no integrity check; suitable gadget classes available for RCE (not required for logic tampering).
- **Assets at risk / impact:** full code execution as the application process, secrets, databases, lateral movement; privilege escalation via tampered session or role objects; denial of service via deeply nested or huge object graphs.
- **Affected environments:** Java (application servers, RMI, JMX, message brokers), .NET Framework and older .NET, PHP applications and frameworks, Python services using `pickle` or `yaml.load`, Ruby/Rails using `Marshal`.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Design | Replace native object serialization with JSON/Protobuf and explicit DTO schemas | Prevent | P1 |
| Integrity | HMAC-sign or use signed tokens for any client-round-tripped state; verify before parsing | Prevent | P1 |
| Java runtime | JEP 290 allowlist filter (`jdk.serialFilter` or `ObjectInputFilter.Config.setSerialFilter`) | Prevent | P1 |
| Libraries | Jackson: no default typing without strict `PolymorphicTypeValidator`; Json.NET `TypeNameHandling.None` | Prevent | P1 |
| Dependencies | Upgrade or remove gadget-bearing libraries; SCA scanning | Prevent | P2 |
| Code | SAST: CodeQL `java/unsafe-deserialization`, Semgrep pickle/`ObjectInputStream` rules | Prevent | P1 |
| Edge | WAF CRS 944xxx (Java attack) rules | Detect | P2 |
| Endpoint | Alert on application processes spawning shells (Sysmon Event ID 1 / auditd execve) | Detect | P1 |
| Operations | IR playbook for application RCE | Respond | P3 |

## 6. Implementation plan

### Phase 1 — Assess

- Search code for native deserializers: `ObjectInputStream`, `readObject`, `XMLDecoder`, `BinaryFormatter`, `NetDataContractSerializer`, `LosFormatter`, `unserialize(`, `pickle.loads`, `yaml.load(`, `Marshal.load`, Jackson `enableDefaultTyping`/`activateDefaultTyping`, Json.NET `TypeNameHandling`.
- Map which inputs reach them (cookies, request bodies, queues, caches, RMI/JMX ports).
- Run SCA to list gadget-bearing libraries and their versions.
- Inventory exposed binary-protocol ports (RMI, JMX, proprietary) on application hosts.

### Phase 2 — Implement

1. **Replace native object serialization** with JSON/Protobuf and explicit DTO schemas.

```java
// Jackson: bind to a concrete DTO; no default typing
ObjectMapper mapper = JsonMapper.builder()
    .enable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES)
    .build();
OrderDto order = mapper.readValue(body, OrderDto.class);
```

2. **Java where unavoidable:** apply a JEP 290 allowlist filter and upgrade gadget-bearing libraries. In Jackson never enable default typing without a strict `PolymorphicTypeValidator`.

```bash
# JVM-wide allowlist: only app DTOs and java.base types; reject everything else
-Djdk.serialFilter='com.example.dto.*;java.base/*;!*'
```

```java
ObjectInputFilter filter = ObjectInputFilter.Config.createFilter(
    "com.example.dto.*;java.base/*;maxdepth=10;maxrefs=1000;maxbytes=65536;!*");
try (ObjectInputStream in = new ObjectInputStream(stream)) {
    in.setObjectInputFilter(filter);
    Object o = in.readObject();
}
```

3. **.NET:** `BinaryFormatter` is obsolete (SYSLIB0011) and removed in .NET 9; use `System.Text.Json`. For Json.NET keep `TypeNameHandling.None`.

```csharp
var settings = new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.None };
var order = JsonConvert.DeserializeObject<OrderDto>(body, settings);
// or: var order = System.Text.Json.JsonSerializer.Deserialize<OrderDto>(body);
```

4. **Python and PHP:** use `yaml.safe_load` not `yaml.load`, never `pickle` on untrusted data; in PHP use `json_decode` or `unserialize($x, ['allowed_classes' => false])`.

```python
import yaml, json
config = yaml.safe_load(untrusted_text)   # never yaml.load with an unsafe Loader
payload = json.loads(untrusted_bytes)     # never pickle.loads on untrusted input
```

5. **Sign client round-tripped state.** If serialized state must round-trip through clients, sign it with HMAC (or use signed tokens) and verify before parsing.

```python
import hmac, hashlib, json, base64

def verify_and_load(token: str, key: bytes) -> dict:
    body_b64, sig_hex = token.rsplit(".", 1)
    expected = hmac.new(key, body_b64.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, sig_hex):
        raise ValueError("bad signature")
    return json.loads(base64.urlsafe_b64decode(body_b64))
```

6. **Reduce blast radius:** close or firewall RMI/JMX ports, run the service as a non-privileged user, and block outbound internet from the app tier.

### Phase 3 — Roll out

- **Pilot:** deploy `jdk.serialFilter` in staging with a permissive pattern and enable the `java.io.serialization` logger at debug level to record filter decisions to discover the classes legitimately deserialized; then tighten to the allowlist.
- **Broad:** migrate endpoints to JSON DTOs service by service; version message formats so producers and consumers can upgrade independently.
- **Enforce:** CI blocks new native deserialization of untrusted input via SAST; SCA blocks known-vulnerable gadget library versions.
- **Compatibility risks:** cached or queued data in the old format fails to parse after migration — dual-read during transition; overly strict filters break session replication or clustered caches. **Rollback:** relax the filter pattern (never remove the final `!*`) and redeploy.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Deserialization sink inventory | AppSec engineer | M |
| Migration to JSON/Protobuf DTOs | Application developers | L |
| JEP 290 filter and library upgrades | Platform / Java developers | M |
| HMAC signing of client state | Application developers | S |
| SAST and SCA gates in CI | DevSecOps | S |
| EDR and WAF detections | Detection engineering | S |

## 7. Verification and testing

- SAST (CodeQL `java/unsafe-deserialization`, Semgrep pickle/`ObjectInputStream` rules) is clean.
- The JVM's startup flags or `jcmd <pid> VM.system_properties` show `jdk.serialFilter`.
- Unit test: deserializing a class outside the allowlist throws `InvalidClassException`; tampered HMAC tokens raise and are never parsed.
- Build check: no project targets use `BinaryFormatter` (SYSLIB0011 warnings treated as errors); grep confirms `TypeNameHandling` is `None` everywhere.
- SCA report shows no known-vulnerable gadget library versions.
- Network scan (authorized, in scope) confirms RMI/JMX ports are not exposed beyond management networks.

## 8. Detection and monitoring

**Log sources:** Java application logs, WAF logs (CRS 944xxx), EDR/Sysmon process creation (Event ID 1), auditd `execve`, egress firewall logs.

**Key signals:**
- `InvalidClassException` with "filter status: REJECTED" in Java logs.
- WAF CRS 944xxx (Java attack) hits.
- Application processes (java, w3wp, php-fpm, python) spawning shells.

```yaml
title: Web application process spawning a shell
status: experimental
logsource:
  category: process_creation
  product: windows
detection:
  parent:
    ParentImage|endswith: ['\java.exe', '\w3wp.exe', '\php-cgi.exe', '\python.exe']
  child:
    Image|endswith: ['\cmd.exe', '\powershell.exe', '\pwsh.exe']
  condition: parent and child
falsepositives:
  - Administrative scripts launched by the application by design
level: high
```

On Linux, an equivalent auditd rule records `execve` by the service account: `-a always,exit -F arch=b64 -S execve -F uid=<app-uid> -k app_exec`.

**Expected false positives:** applications that legitimately invoke helper scripts, build agents running Java tooling, and filter rejections from outdated clients after a format change.

## 9. Incident response playbook

1. **Triage:** correlate filter rejections, WAF 944xxx hits and process-spawn alerts to identify the entry point and whether execution occurred.
2. **Contain:** isolate affected hosts; block the source; disable the vulnerable endpoint or close the RMI/JMX port; tighten the serial filter immediately.
3. **Eradicate:** remove persistence (web shells, cron, services); patch gadget-bearing libraries; replace the native deserializer.
4. **Recover:** rebuild from known-good images; rotate secrets and signing keys accessible to the process; invalidate sessions created with the old format.
5. **Lessons learned:** add the sink pattern to SAST rules; extend the allowlist-filter baseline to all JVM services; review why untrusted data reached a native deserializer.

## 10. Implementation checklist

- [ ] Inventory of all native deserialization sinks and their inputs
- [ ] Untrusted inputs migrated to JSON/Protobuf with DTO schemas
- [ ] `jdk.serialFilter` allowlist ending in `!*` on every JVM that must deserialize
- [ ] Jackson default typing disabled or restricted by `PolymorphicTypeValidator`
- [ ] No `BinaryFormatter`; Json.NET `TypeNameHandling.None`
- [ ] `yaml.safe_load` only; no `pickle` on untrusted data; PHP `allowed_classes => false`
- [ ] Client round-tripped state HMAC-signed and verified before parsing
- [ ] Gadget-bearing libraries upgraded; SCA gate in CI
- [ ] SAST rules for unsafe deserialization block merges
- [ ] RMI/JMX and similar ports not exposed
- [ ] Alerts on filter rejections, CRS 944xxx and app-process shell spawns
- [ ] IR playbook includes key rotation and session invalidation

## 11. References

- OWASP Deserialization Cheat Sheet
- OWASP Top 10 2021 — A08 Software and Data Integrity Failures
- OpenJDK JEP 290 — Filter Incoming Serialization Data; Java SE documentation for `ObjectInputFilter`
- Microsoft Learn — BinaryFormatter security guide and SYSLIB0011 obsoletion notice
- Jackson Databind documentation — Polymorphic type handling and `PolymorphicTypeValidator`
- PHP Manual — `unserialize` (`allowed_classes` option)
- Python documentation — `pickle` module security warning; PyYAML `safe_load`
- OWASP Core Rule Set documentation (rule group 944)
- MITRE CWE-502; CAPEC-586
