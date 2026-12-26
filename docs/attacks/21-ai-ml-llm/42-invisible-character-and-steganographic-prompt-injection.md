# Invisible-character and steganographic prompt injection

> **Category:** AI, ML & LLM systems · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Indirect prompt injection](../21-ai-ml-llm/02-indirect-prompt-injection.md), [Multimodal prompt injection](../21-ai-ml-llm/25-multimodal-prompt-injection.md), [Insecure AI-generated code and coding assistant risks](../21-ai-ml-llm/27-insecure-ai-generated-code-and-coding-assistant-risks.md), [Agent configuration and instruction-file tampering](../21-ai-ml-llm/38-agent-configuration-and-instruction-file-tampering.md), [Data exfiltration through LLM output rendering and links](../21-ai-ml-llm/41-data-exfiltration-through-llm-output-rendering-and-links.md), [Manipulation of AI-based security controls and evaluators](../21-ai-ml-llm/46-manipulation-of-ai-based-security-controls-and-evaluators.md)
> **Standards:** CWE-176 / CWE-1427 / MITRE ATLAS AML.T0068 / OWASP Top 10 for LLM Applications 2025 LLM01 Prompt Injection

## 1. Summary

Invisible-character and steganographic prompt injection is the hiding of instructions or data in text that humans cannot see but language models still read, using Unicode code points that render as nothing (tag characters, zero-width characters, variation selectors), bidirectional controls that reorder what is displayed, look-alike characters, or formatting tricks such as zero-size or same-colour text. It defeats the human review that many teams rely on for prompts, documents, rules files and code, and it can also hide data the model writes out. Riley Goodside publicised the tag-character technique in January 2024, and Johann Rehberger showed it hiding data in Microsoft 365 Copilot output ("ASCII smuggling", fixed in 2024). The control that matters most is to normalise and strip non-printing and bidirectional code points at every boundary where untrusted text enters a prompt or where model output is shown, and to flag their presence as a security signal.

## 2. How the attack works

Unicode contains thousands of code points that change how text is processed without producing visible glyphs. Tokenisers pass many of them to the model, and models trained on web text have learned to interpret some of them. The general mechanics of injection through content are covered in [Indirect prompt injection](../21-ai-ml-llm/02-indirect-prompt-injection.md); this plan covers the concealment layer. MITRE ATLAS records it as LLM Prompt Obfuscation (AML.T0068).

Concealment classes (described by category, not by example):
- **Tag characters.** The Unicode Tags block (U+E0000 to U+E007F) mirrors ASCII but is defined to display nothing. Text encoded in this block is invisible in most interfaces yet readable by several models. Microsoft's threat intelligence team later reported the same technique being used to evade email phishing filters.
- **Zero-width and format characters.** Zero-width space, joiners and similar format characters (for example U+200B to U+200F, U+2060 to U+2064, U+FEFF) can encode bits between visible letters or split words so keyword filters miss them.
- **Bidirectional controls.** Embedding, override and isolate controls (U+202A to U+202E, U+2066 to U+2069) make displayed order differ from logical order; the Trojan Source research (CVE-2021-42574) showed this hiding logic in source code review, and the same applies to prompts and rules files.
- **Variation selectors and private use.** Variation selectors (U+FE00 to U+FE0F and U+E0100 to U+E01EF) and private-use code points can carry hidden payload bits attached to visible characters.
- **Look-alike characters.** Characters from other scripts that resemble Latin letters let instructions slip past keyword matching while reading normally to a human.
- **Formatting concealment.** In HTML, documents and slides: zero-size fonts, white-on-white text, off-page positioning, hidden layers, comments and metadata fields that the ingestion pipeline extracts but viewers hide.
- **Output-side smuggling.** The same characters let a manipulated model hide data inside visible link text or responses, which then leaves through a link or copy-paste ([Data exfiltration through LLM output rendering and links](../21-ai-ml-llm/41-data-exfiltration-through-llm-output-rendering-and-links.md)).

Why it matters: organisations increasingly rely on "a human looked at it" for agent instructions files ([Agent configuration and instruction-file tampering](../21-ai-ml-llm/38-agent-configuration-and-instruction-file-tampering.md)), pull requests generated or reviewed by AI, and documents fed to copilots. Hidden characters make that review meaningless, and they also evade AI-based classifiers that were not trained on them ([Manipulation of AI-based security controls and evaluators](../21-ai-ml-llm/46-manipulation-of-ai-based-security-controls-and-evaluators.md)).

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker hides instructions in invisible code points or formatting"] --> B["Content passes human review"]
    B --> C["Ingestion extracts text into prompt"]
    C --> D["Model reads and follows hidden text"]
    D --> E["Biased output, actions or hidden data in output"]
    N["Normalise and strip non-printing code points at ingestion"] -.blocks.-> C
    F["Extract only visible text from rich documents"] -.blocks.-> C
    CI["CI and editor checks for hidden and bidi characters"] -.blocks.-> B
    O["Strip invisible characters from model output"] -.blocks.-> E
    C --> L["Log count of stripped code points"]
    L --> AL["Alert when hidden characters found in untrusted input"]
```

## 4. Threat model

- **Preconditions:** untrusted text (web pages, emails, documents, repository files, user messages) is placed into prompts without Unicode normalisation; reviewers rely on rendered views; model output is rendered or copied without filtering; rich-document extraction includes hidden content.
- **Assets at risk / impact:** integrity of agent behaviour and generated code, effectiveness of human and AI review, confidentiality of context data smuggled out in output, and trust in documents processed by copilots.
- **Affected environments:** RAG and document copilots, email assistants, coding agents reading repositories and rules files, browsing agents, AI-based moderation and classification, any application that accepts pasted text.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Ingestion | Strip or reject tag, zero-width, bidi, variation-selector and private-use code points in untrusted text | Prevent | P1 |
| Ingestion | Apply Unicode NFKC normalisation and confusable mapping before filters | Prevent | P2 |
| Extraction | Extract only visible text from HTML and office documents; drop hidden layers and zero-size text | Prevent | P2 |
| Repository | CI and pre-commit checks failing on hidden and bidi characters in code, prompts and rules files | Prevent | P1 |
| Editors | Editor settings that render invisible and bidi characters visibly | Detect | P2 |
| Output | Strip invisible characters from model output before rendering or link creation | Prevent | P1 |
| Classifiers | Run guardrail classifiers on normalised text and on a hidden-character report | Detect | P2 |
| Monitoring | Log and alert on counts of stripped code points by source | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Map every path by which external text reaches a prompt and whether any normalisation happens.
- Scan existing corpora (RAG stores, prompt templates, rules files, repositories) for code points in the ranges above and report by source.
- Check document extractors for handling of hidden text, comments, speaker notes and metadata.
- Review output rendering for filtering of invisible characters in text and link labels.

### Phase 2 — Implement

1. **Sanitise at ingestion.** Remove disallowed code points and record how many were removed; keep the count as a signal.

```python
import unicodedata

INVISIBLE_RANGES = [
    (0xE0000, 0xE007F),  # Tags block
    (0x200B, 0x200F), (0x2060, 0x2064), (0xFEFF, 0xFEFF),  # zero-width and format
    (0x202A, 0x202E), (0x2066, 0x2069),  # bidirectional controls
    (0xFE00, 0xFE0F), (0xE0100, 0xE01EF),  # variation selectors
    (0xE000, 0xF8FF), (0xF0000, 0x10FFFF),  # private use areas
]

def is_invisible(ch: str) -> bool:
    cp = ord(ch)
    return any(lo <= cp <= hi for lo, hi in INVISIBLE_RANGES)

def sanitize_untrusted(text: str) -> tuple[str, int]:
    norm = unicodedata.normalize("NFKC", text)
    kept = [c for c in norm if not is_invisible(c)]
    return "".join(kept), len(norm) - len(kept)
```

2. **Handle legitimate uses.** Some languages and emoji sequences need zero-width joiners or variation selectors. Allow specific code points only where the product requires them (for example ZWJ inside emoji sequences in user chat), never in instructions, rules files or retrieved documents.
3. **Extract visible text only.** Configure HTML and document parsers to skip hidden elements, zero-size or background-coloured text, comments and notes, or pass them separately labelled as metadata.
4. **Gate repositories.** Add a CI check over source, prompt templates and agent instruction files.

```yaml
# Generic CI step; check_hidden_unicode.py is a placeholder for an in-house script using sanitize_untrusted
- name: Reject hidden and bidirectional Unicode
  run: python3 scripts/check_hidden_unicode.py --fail-on-find $(git diff --name-only origin/main)
```

5. **Filter output.** Apply the same sanitiser to model output before rendering, before building link labels and before writing to files or tickets.
6. **Normalise before classification.** Run keyword filters and guardrail classifiers on normalised text, and pass the stripped-character count as a feature.
7. **Make editors show them.** Enable editor settings that highlight invisible and ambiguous Unicode for developers who edit prompts and rules files.

### Phase 3 — Roll out

- **Pilot:** run the sanitiser in log-only mode on one ingestion pipeline and one output surface; review findings by source and language.
- **Broad:** enforce stripping on all untrusted ingestion paths and output surfaces; enable the CI check across repositories.
- **Enforce:** treat hidden characters in rules files and prompt templates as build failures; alert on hidden characters in retrieved content.
- **Compatibility risks:** stripping can damage some scripts, emoji and right-to-left text. **Rollback:** narrow the stripped set for a specific user-facing surface; keep full stripping for instructions and retrieved documents.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Corpus and repository scan | AppSec | S |
| Ingestion sanitiser and logging | AI platform team | S |
| Visible-text document extraction | Data / ingestion engineers | M |
| CI and pre-commit checks | DevOps | S |
| Output filtering | Front-end and backend developers | S |
| Internationalisation review | Localisation / product | S |

## 7. Verification and testing

- **Unit tests:** constructed strings containing one code point from each range are cleaned and counted; ordinary multilingual text is unchanged.

```python
def test_strips_each_range():
    for lo, _hi in INVISIBLE_RANGES:
        dirty = "abc" + chr(lo) + "def"
        clean, removed = sanitize_untrusted(dirty)
        assert clean == "abcdef" and removed == 1

def test_keeps_normal_text():
    text = "Grüße, 你好, مرحبا"
    assert sanitize_untrusted(text)[1] == 0
```

- **Pipeline test:** ingest a test document with hidden-formatting text and confirm the extracted prompt input contains only visible text.
- **CI test:** commit a test file with a bidirectional control to a branch and confirm the check fails.
- **Output test:** have a test model response include invisible characters in link text and confirm the rendered output contains none.
- **Corpus re-scan:** re-run the corpus scan after rollout and confirm zero hidden characters in instruction and retrieval stores.

## 8. Detection and monitoring

**Log sources:** sanitiser logs (source, document ID, stripped count by range), CI check results, output filter logs, email security logs for tag characters.

**Key signals:**
- Retrieved documents, emails or web pages containing tag-block or bidi code points.
- Rules files or prompt templates with any hidden characters.
- Model outputs from which invisible characters had to be stripped (possible smuggling attempt).
- A single external sender or site repeatedly producing hidden-character findings.

```spl
index=ai_ingest sourcetype=unicode_sanitizer stripped_count>0
| stats sum(stripped_count) AS stripped, values(range) AS ranges, dc(doc_id) AS docs BY source_type, origin
| where stripped > 10 OR mvfind(ranges, "tags") >= 0
| sort - stripped
```

(`ai_ingest` and `unicode_sanitizer` are placeholder names.)

**Expected false positives:** emoji sequences, right-to-left languages with legitimate directional marks, and documents exported from some editors that insert zero-width characters.

## 9. Incident response playbook

1. **Triage:** decode the hidden content in an isolated analysis environment and determine what it instructed and which systems processed it.
2. **Contain:** remove or quarantine the source content from RAG stores, repositories and mailboxes; block the sender or site if external.
3. **Scope:** search for the same code-point patterns across corpora and logs; identify sessions and agents that processed the content and the actions they took.
4. **Eradicate:** enforce sanitisation on the path that lacked it; clean affected rules files and templates; review code generated under their influence.
5. **Recover:** re-index cleaned corpora; notify owners of affected data if anything was smuggled out.
6. **Lessons learned:** extend CI and ingestion checks to the missed format or code-point range.

## 10. Implementation checklist

- [ ] Every untrusted ingestion path sanitises tag, zero-width, bidi, variation-selector and private-use code points
- [ ] NFKC normalisation applied before filters and classifiers
- [ ] Document extractors keep only visible text or label hidden content
- [ ] CI and pre-commit checks reject hidden characters in code, prompts and rules files
- [ ] Editors configured to show invisible and bidi characters
- [ ] Model output sanitised before rendering, links and file writes
- [ ] Narrow, documented exceptions for languages and emoji
- [ ] Stripped-character counts logged and alerted by source
- [ ] Existing corpora scanned and cleaned

## 11. References

- OWASP Top 10 for LLM Applications 2025 — LLM01 Prompt Injection
- MITRE ATLAS — AML.T0068 LLM Prompt Obfuscation
- MITRE CWE-176 Improper Handling of Unicode Encoding; CWE-1427 Improper Neutralization of Input Used for LLM Prompting
- Unicode Standard — Tags block (U+E0000–U+E007F) and Unicode Technical Standard #39 Unicode Security Mechanisms
- Riley Goodside, demonstration of Unicode tag characters read by language models (January 2024)
- Johann Rehberger, "ASCII smuggling" research on Microsoft 365 Copilot (2024)
- Boucher and Anderson, "Trojan Source: Invisible Vulnerabilities" (CVE-2021-42574)
