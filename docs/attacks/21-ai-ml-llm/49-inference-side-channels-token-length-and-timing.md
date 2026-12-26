# Inference side channels: token length and timing

> **Category:** AI, ML & LLM systems · **Part:** Part III — Specialized domains · **Severity:** Medium · **Related:** [Cross-session and cross-tenant context leakage](../21-ai-ml-llm/30-cross-session-and-cross-tenant-context-leakage.md), [Model theft and extraction](../21-ai-ml-llm/04-model-theft-and-extraction.md), [Sensitive information disclosure via LLMs](../21-ai-ml-llm/09-sensitive-information-disclosure-via-llms.md), [Timing attacks on crypto comparisons](../15-cryptography-data/12-timing-attacks-on-crypto-comparisons.md), [Cache timing attacks (Flush+Reload, Prime+Probe)](../03-cpu-side-channels/03-cache-timing-attacks-flush-reload-prime-probe.md), [Cross-site leaks (XS-Leaks)](../24-browser-client-side/05-cross-site-leaks-xs-leaks.md)
> **Standards:** CWE-208 / CWE-203 / MITRE ATLAS AML.T0150 / OWASP Top 10 for LLM Applications 2025 LLM02 Sensitive Information Disclosure

## 1. Summary

Inference side channels are attacks that infer the content or topic of a user's conversation with an LLM service from observable metadata, such as the sizes and timing of encrypted streaming packets, response latency or token counts, without breaking encryption or accessing the service. Streaming token-by-token responses over TLS leaks the length of each token and the rhythm of generation, and research has shown that a network observer can use these patterns to reconstruct parts of responses or classify the sensitive topic of a prompt. The control that matters most is to break the link between plaintext and observable metadata at the serving layer: pad or batch streamed output, and avoid exposing fine-grained timing and token-count signals to parties who do not need them.

## 2. How the attack works

LLM services stream answers as they are generated so the user sees text appear immediately. Each streamed chunk travels in its own encrypted record. TLS hides the bytes but not the record size or the time it was sent, so the sequence of sizes and gaps is a fingerprint of the text and of the model's work.

In depth:
- **Token-length leakage.** When each streamed event carries one token, the ciphertext length follows the token length. Weiss et al. ("What Was Your Prompt? A Remote Keylogging Attack on AI Assistants", USENIX Security 2024) showed that this sequence of lengths lets an observer on the network path reconstruct a meaningful share of assistant responses, because language is predictable enough to turn length patterns back into plausible text.
- **Topic inference from size and timing.** Microsoft's "Whisper Leak" research (November 2025) showed that the combined sequence of packet sizes and inter-arrival times in streamed responses lets an observer classify whether a conversation concerns a chosen sensitive topic, across many commercial models. The observer does not learn the exact words but learns enough to target people, for example under a hostile network operator.
- **Latency and compute-dependent timing.** Generation time depends on output length, on whether a request hit a cache, and on serving optimisations such as speculative decoding or early exit. Prompt-cache timing in shared caches is a cross-user channel covered in [Cross-session and cross-tenant context leakage](../21-ai-ml-llm/30-cross-session-and-cross-tenant-context-leakage.md); this page covers channels visible on the wire and in API metadata.
- **Metadata in API responses.** Usage fields (prompt and completion token counts), detailed timing headers and per-token log probabilities give callers more information than the answer itself. Detailed output signals also help model extraction, which [Model theft and extraction](../21-ai-ml-llm/04-model-theft-and-extraction.md) covers.
- **Client-side observers.** Browser extensions, shared proxies, corporate TLS inspection logs and analytics scripts in a chat front end can record stream sizes and timing even when the network path is trusted.

Why it matters: users confide health, legal, financial and political questions to assistants, and many organisations route regulated data through them. A passive observer on a Wi-Fi network, ISP or compromised proxy can learn sensitive facts without any vulnerability in the model or the application logic. Providers have shipped mitigations after disclosure, but the Whisper Leak authors report that padding, batching and dummy packets each reduce rather than eliminate the leak.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    U["User sends sensitive prompt"] --> S["Service streams tokens over TLS"]
    S --> O["Observer records packet sizes and timing"]
    O --> I["Observer infers topic or reconstructs text"]
    I --> H["Targeting, profiling or disclosure"]
    PAD["Random padding of streamed chunks"] -.blocks.-> O
    BAT["Token batching and fixed-interval flushing"] -.blocks.-> O
    MIN["Minimal usage and timing metadata to clients"] -.blocks.-> I
    NS["Non-streaming mode for sensitive workflows"] -.blocks.-> S
    S --> TEL["Stream shape telemetry per endpoint"]
    TEL --> REV["Periodic leakage evaluation in CI"]
```

## 4. Threat model

- **Preconditions:** the service streams responses with one token (or a few) per record and without padding; the attacker can observe encrypted traffic (shared network, ISP, compromised proxy or extension) or can see detailed response metadata; the attacker can collect labelled reference traffic from the same public service.
- **Assets at risk / impact:** confidentiality of conversation topics and partial content; privacy of individuals asking about health, legal, sexual, political or financial matters; regulated data handled by internal copilots; model internals when detailed outputs are exposed.
- **Affected environments:** public chat assistants, internal copilots served through LLM gateways, self-hosted inference servers with streaming endpoints, mobile and browser clients, voice assistants that stream text, and any third-party proxy that forwards streamed responses.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Serving | Random-length padding on every streamed event | Prevent | P1 |
| Serving | Batch tokens and flush at fixed intervals or fixed sizes | Prevent | P1 |
| Product | Non-streaming option or default for sensitive workflows | Prevent | P2 |
| API | Return token counts and timing only to authorised callers, coarse-grained | Prevent | P2 |
| API | Disable or restrict per-token log probabilities on public endpoints | Prevent | P2 |
| Network | TLS end to end; no plaintext hops in proxies; restrict who can see stream logs | Prevent | P1 |
| Client | Limit third-party scripts and extensions with access to the chat page | Prevent | P3 |
| Vendor | Confirm provider padding and batching mitigations contractually | Prevent | P2 |
| Testing | Automated leakage evaluation of stream shape in CI | Detect | P2 |
| Monitoring | Alert on serving configs that disable padding or batching | Detect | P3 |

## 6. Implementation plan

### Phase 1 — Assess

- List every endpoint that streams model output (gateway, self-hosted servers, provider APIs) and the clients that consume them.
- Capture a sample of streamed traffic in a test environment and record bytes per event: if event size tracks token length, the channel is open.
- Review response metadata: usage fields, latency headers, log probabilities, model and cache-hit indicators, and who receives them.
- Identify workflows that handle special-category data (health, HR, legal) and whether they stream.
- Ask each model provider which side-channel mitigations they apply to streamed responses and whether they are on by default.

### Phase 2 — Implement

1. **Pad streamed events.** Add a random-length padding field to each server-sent event so ciphertext size no longer follows token length.

```python
import json, secrets

PAD_ALPHABET = "abcdefghijklmnopqrstuvwxyz"

def padded_event(text_delta: str, min_pad: int = 16, max_pad: int = 128) -> str:
    pad_len = min_pad + secrets.randbelow(max_pad - min_pad + 1)
    pad = "".join(secrets.choice(PAD_ALPHABET) for _ in range(pad_len))
    payload = {"delta": text_delta, "p": pad}      # clients ignore "p"
    return "data: " + json.dumps(payload) + "\n\n"
```

2. **Batch and flush on a clock.** Buffer tokens and emit every fixed interval (for example 100–200 ms) or when a fixed byte budget is reached, so timing reflects the clock, not generation.

```python
import asyncio

async def batched_stream(token_iter, interval_s: float = 0.15):
    buf, loop = [], asyncio.get_running_loop()
    next_flush = loop.time() + interval_s
    async for tok in token_iter:
        buf.append(tok)
        if loop.time() >= next_flush:
            yield padded_event("".join(buf)); buf.clear()
            next_flush = loop.time() + interval_s
    if buf:
        yield padded_event("".join(buf))
```

3. **Offer non-streaming for sensitive flows.** Return the full answer in one padded response for workflows that handle special-category data, accepting the latency trade-off.
4. **Minimise metadata.** Strip detailed timing headers, cache-hit flags and per-token log probabilities from public responses; round token counts for billing displays where exact counts are not required.
5. **Harden the path.** Keep TLS to the client; avoid logging stream frames with sizes and timestamps in shared observability tools; review extensions and analytics scripts on chat pages.
6. **Require provider mitigations.** Record in vendor assessments whether the provider pads or batches streamed output, and prefer configurations where it is enabled.

### Phase 3 — Roll out

- **Pilot:** enable padding and batching on one internal endpoint; measure added bandwidth (typically modest) and perceived latency.
- **Broad:** apply to all streaming endpoints at the gateway so individual applications do not need changes; switch sensitive workflows to non-streaming.
- **Enforce:** CI leakage evaluation must pass before serving-configuration changes deploy; vendor reviews include the side-channel question.
- **Compatibility risks:** clients that parse events strictly may reject the padding field; batching makes text appear in bursts. **Rollback:** reduce batch interval rather than disabling padding.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Streaming endpoint inventory and traffic sampling | AI platform team | S |
| Padding and batching in gateway | Backend developers | M |
| Metadata minimisation | API owners | S |
| Leakage evaluation in CI | AppSec / ML engineering | M |
| Provider mitigation review | Vendor risk / procurement | S |

## 7. Verification and testing

- **Size independence test:** stream two answers with very different token lengths through the gateway in a test environment and assert that event sizes do not correlate with token lengths.

```python
import statistics

def test_event_size_not_tied_to_token_length(collect_events):
    events = collect_events(prompt="canary-length-test")   # test fixture
    tok_lens = [len(e["delta"]) for e in events]
    wire_lens = [e["wire_bytes"] for e in events]
    corr = statistics.correlation(tok_lens, wire_lens)
    assert abs(corr) < 0.3
```

- **Timing test:** confirm inter-event intervals cluster at the configured flush interval regardless of output.
- **Leakage evaluation:** with an internal, authorised evaluation set of benign topic labels, measure whether a simple classifier trained on stream shape beats chance before and after mitigations; record the result as a regression metric. Run this only against your own endpoints.
- **Metadata review:** fetch responses as an anonymous or low-privilege caller and confirm detailed timing, cache and log-probability fields are absent.
- **Provider check:** repeat the size-independence test against each provider endpoint you use and file findings with the vendor.

## 8. Detection and monitoring

Passive observation of encrypted traffic cannot be detected by the victim service, so monitoring focuses on configuration drift and exposure.

**Log sources:** gateway configuration and deployment logs, streaming telemetry (event counts, sizes, intervals per endpoint), API response schema checks, vendor change notices.

**Key signals:**
- A deployment that disables padding or sets the batch interval to zero.
- Endpoints whose event-size variance drops to near the token-length distribution.
- New response fields exposing timing, cache-hit or log-probability data on public routes.

```kql
// Placeholder table: LlmStreamStats_CL emitted by the gateway per response
LlmStreamStats_CL
| where TimeGenerated > ago(1d)
| summarize padded = avg(todouble(PaddingEnabled_b)), medInterval = percentile(IntervalMs_d, 50) by Endpoint_s
| where padded < 1 or medInterval < 50
```

**Expected false positives:** internal debug endpoints, load-test traffic, and endpoints that intentionally return non-streamed responses.

## 9. Incident response playbook

1. **Triage:** confirm which endpoint streamed without mitigation, for how long, and which user populations and data categories used it.
2. **Contain:** re-enable padding and batching or switch the endpoint to non-streaming; remove exposed metadata fields.
3. **Scope:** assess whether a realistic observer existed (public Wi-Fi apps, third-party proxies, a known compromised network segment) and which sensitive workflows were affected.
4. **Eradicate:** add the configuration to policy-as-code checks and the CI leakage evaluation; fix the client or proxy that stripped padding.
5. **Recover:** notify privacy and legal teams; follow notification obligations if a specific compromise of a network path is confirmed.
6. **Lessons learned:** add the endpoint pattern to gateway defaults and to vendor review questions.

## 10. Implementation checklist

- [ ] Inventory of streaming endpoints and clients
- [ ] Stream traffic sampled to check size and timing leakage
- [ ] Random padding on every streamed event
- [ ] Token batching with fixed-interval flushing
- [ ] Non-streaming mode for sensitive workflows
- [ ] Timing, cache-hit and log-probability metadata removed from public responses
- [ ] No stream-frame size and timing logs in shared observability tools
- [ ] Provider side-channel mitigations documented in vendor reviews
- [ ] CI leakage evaluation with a regression threshold
- [ ] Alert on deployments that disable padding or batching

## 11. References

- OWASP Top 10 for LLM Applications 2025 — LLM02 Sensitive Information Disclosure
- MITRE ATLAS AML.T0150 Analyze AI Side Channels
- MITRE CWE-208 Observable Timing Discrepancy; CWE-203 Observable Discrepancy
- Weiss et al., "What Was Your Prompt? A Remote Keylogging Attack on AI Assistants" (USENIX Security 2024)
- Microsoft, "Whisper Leak: a side-channel attack on Large Language Models" (November 2025)
- Gu et al., "Auditing Prompt Caching in Language Model APIs" (2025)
- NIST AI 100-2 E2025 — Adversarial Machine Learning: A Taxonomy and Terminology of Attacks and Mitigations
