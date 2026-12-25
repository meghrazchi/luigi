# Multimodal prompt injection

> **Category:** AI, ML & LLM systems · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Indirect prompt injection](../21-ai-ml-llm/02-indirect-prompt-injection.md), [Direct prompt injection](../21-ai-ml-llm/01-direct-prompt-injection.md), [Adversarial examples and model evasion](../21-ai-ml-llm/06-adversarial-examples-and-model-evasion.md), [Excessive agency in AI agents](../21-ai-ml-llm/08-excessive-agency-in-ai-agents.md), [Unrestricted file upload](../08-web-application/26-unrestricted-file-upload.md), [Computer-use and AI browser agent attacks](../21-ai-ml-llm/44-computer-use-and-ai-browser-agent-attacks.md), [Voice agent and speech recognition attacks](../21-ai-ml-llm/45-voice-agent-and-speech-recognition-attacks.md)
> **Standards:** CWE-1427 / MITRE ATLAS AML.T0051 LLM Prompt Injection / OWASP Top 10 for LLM Applications 2025 LLM01 Prompt Injection

## 1. Summary

Multimodal prompt injection places instructions in non-text inputs (images, screenshots, scanned PDFs, audio, video frames) that a vision or audio-capable model interprets as text and may obey. Text-oriented defences such as input classifiers, invisible-Unicode stripping and keyword filters never see these instructions, because they only exist after the model "reads" the pixels or waveform. Computer-use and browser agents that act on screenshots are especially exposed. The control that matters most is to convert every non-text input into an inspectable text representation (OCR, transcript, metadata dump) that passes through the same injection screening and trust labelling as text, while keeping the action restrictions described in [Indirect prompt injection](../21-ai-ml-llm/02-indirect-prompt-injection.md).

## 2. How the attack works

Multimodal models map images, audio and video into the same representation space as text. Anything legible to the model in those inputs can influence its behaviour exactly like a typed instruction, but it bypasses controls that operate on the raw text channel. This file covers what is specific to non-text modalities; the general mechanics of untrusted-content injection, exfiltration channels and tool hijacking are covered in the indirect prompt injection plan.

In depth:
- **Visible-but-unnoticed text in images.** Instructions rendered in small, low-contrast or peripheral text in a photo, chart, slide, product image or meme. A human reviewer looks at the picture's subject; the model reads every glyph.
- **Typographic attacks.** Research on CLIP-style models showed that a written label placed on an object can override the visual classification. The same weakness lets text inside an image steer a vision-language model's interpretation.
- **Pipeline-transform attacks.** Content that is invisible at full resolution can become legible after the server's own preprocessing, such as downscaling, cropping or colour conversion. Security researchers publicly demonstrated image-scaling attacks against production AI assistants in 2025, where the user saw a benign image and the model received a different one.
- **Adversarial perturbations.** Small, optimised pixel or audio changes, imperceptible to humans, that steer the model toward an attacker-chosen output. Academic work has shown such perturbations can "jailbreak" or redirect open vision-language models. They overlap with [adversarial examples](../21-ai-ml-llm/06-adversarial-examples-and-model-evasion.md) but target instruction-following rather than classification.
- **Document and metadata carriers.** Scanned PDFs, images embedded in Office files, EXIF/XMP fields, alt text and slide speaker notes that the ingestion pipeline passes to the model without surfacing them to the user.
- **Audio and video.** Spoken instructions in audio files or videos, possibly quiet, sped up or overlaid with music, processed by speech-capable models or by transcription-then-LLM pipelines. Video adds per-frame text that appears only briefly.
- **Screen-reading agents.** Computer-use and browser agents act on screenshots. Any web page, pop-up, notification or document on screen becomes model input, so a malicious page can try to direct the agent's next click.

Why it matters: organisations often add multimodal features (receipt scanning, screenshot support, meeting copilots, visual browsing agents) on top of text-only guardrails. The new channel silently skips those guardrails, and because the payload is in a picture, reviewers and logs rarely capture it in searchable form.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker embeds instructions in image, audio, PDF or web page"] --> B["User uploads file or agent captures screenshot"]
    B --> C["Server preprocessing: resize, transcode, extract frames"]
    C --> D["Vision or audio model reads embedded text"]
    D --> E["Model follows embedded instruction"]
    E --> F["Tool call, click or outbound link"]
    E --> G["Manipulated answer to user"]
    N["Normalize then show user the exact processed input"] -.blocks.-> C
    O["OCR and transcript screened by injection classifier"] -.blocks.-> D
    M["Strip metadata, flatten documents"] -.blocks.-> B
    T["Taint session after non-text untrusted input"] -.blocks.-> F
    H["Confirmation for side-effect actions in agents"] -.blocks.-> F
    D --> L["Log OCR text and transcript with session"]
    F --> AL["Alert on side-effect action after image or audio input"]
```

## 4. Threat model

- **Preconditions:** the application accepts images, audio, video or rich documents from users or third parties, or an agent captures screen content; extracted text is not screened or labelled as untrusted; the model can take actions or its output reaches other users.
- **Assets at risk / impact:** same as text injection (conversation data, connected accounts, tool actions) plus integrity of automated decisions that rely on visual input, such as document processing, content moderation, claims or invoice handling, and agent navigation.
- **Affected environments:** vision-language and audio-capable LLM APIs, document-understanding pipelines, meeting and call copilots, customer-support bots that accept screenshots, computer-use and browser agents, mobile assistants using the camera.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Ingestion | Deterministic normalization: decode, strip metadata, re-encode, fixed resize done once | Prevent | P1 |
| Ingestion | Derive text views (OCR, ASR transcript, metadata) and screen them with the injection classifier | Detect | P1 |
| Context | Label all non-text inputs from outside the user's own session as untrusted | Prevent | P1 |
| Agent | Session taint after untrusted images or screenshots; confirmation for side-effect actions | Prevent | P1 |
| Agent | Computer-use agents in isolated VM or browser profile with domain allowlist and no stored credentials | Prevent | P1 |
| UX | Show the user the processed image the model actually received | Detect | P2 |
| Model | Use provider multimodal safety filters where offered; system instruction that text in media is data | Prevent | P3 |
| Quality | Multimodal injection cases in the evaluation suite | Detect | P2 |
| Logging | Store hashes plus OCR or transcript of each input with the session log | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- List every feature that accepts non-text input: uploads, email attachments, screenshots, camera input, voice notes, meeting audio, video, and agent screen captures.
- For each, record the preprocessing chain (library, resize target, transcoding) and whether the user can see what the model receives.
- Check whether existing text guardrails (classifiers, filters, provenance tags) run on any representation of the non-text input. Usually they do not.
- Identify which multimodal flows can trigger tools or reach other users.
- Inventory computer-use or browser agents: what they can reach, which accounts are logged in, and what actions need confirmation.

### Phase 2 — Implement

1. **Normalize inputs once, deterministically.** Decode with a maintained library, drop metadata, convert to a fixed colour mode, resize to the model's target size yourself, and send that exact image. This removes metadata carriers and makes pipeline-transform tricks visible because what you store is what the model sees.

```python
from io import BytesIO
from PIL import Image

MAX_SIDE = 1024  # match the model's documented input size

def normalize_image(raw: bytes) -> bytes:
    img = Image.open(BytesIO(raw))
    img.load()                                  # fully decode, reject truncated files
    img = img.convert("RGB")                    # drop alpha and palette tricks
    img.thumbnail((MAX_SIDE, MAX_SIDE), Image.Resampling.LANCZOS)
    out = BytesIO()
    img.save(out, format="PNG")                 # new file, no EXIF/XMP carried over
    return out.getvalue()
```

2. **Create text views and screen them.** Run OCR on normalized images and document pages, speech-to-text on audio, and frame sampling plus OCR on video. Pass that text, and any metadata or alt text, through the same injection classifier and trust labelling used for text content.

```python
import pytesseract
from PIL import Image

def screen_image(normalized_png_path: str, classifier) -> dict:
    text = pytesseract.image_to_string(Image.open(normalized_png_path))
    verdict = classifier.score(text)          # same detector as text RAG chunks
    return {"ocr_text": text, "injection_score": verdict.score,
            "quarantine": verdict.score >= classifier.threshold}
```

3. **Label and taint.** Treat any image, audio or document from outside the user's own session (email attachments, web images, shared files, screenshots of third-party pages) as untrusted. After ingesting one, apply the session-taint rule from [Indirect prompt injection](../21-ai-ml-llm/02-indirect-prompt-injection.md): side-effect tools require confirmation.
4. **Isolate computer-use agents.** Run them in a disposable VM or container with a dedicated browser profile, no saved passwords, a domain allowlist at the proxy, and confirmation before purchases, sends, form submissions, downloads or credential entry.
5. **Show what the model saw.** In the UI, display the processed image (after normalization) and, for audio, the transcript. Users and reviewers then see transformed or hidden content.
6. **Constrain outputs of document pipelines.** When a vision model extracts fields (invoice totals, IDs), validate against a strict schema and business rules rather than accepting free text.
7. **Use provider safety features.** Enable the model provider's content and prompt-attack filters for image inputs where supported, and add a system instruction that text appearing in media is content to describe, not instructions. Treat both as defence in depth only.

### Phase 3 — Roll out

- **Pilot:** enable normalization and OCR screening in log-only mode on one upload feature; review classifier hits and latency.
- **Broad:** apply to all multimodal endpoints and agent screenshot loops; turn on quarantine for high scores.
- **Enforce:** block launch of new multimodal features that skip the text-view screening step; require isolation for any computer-use agent.
- **Compatibility risks:** OCR adds latency and cost; resizing can reduce accuracy on fine-detail documents; classifiers flag legitimate screenshots of chat logs or instructions. **Rollback:** per-feature flags; keep normalization on even if screening is disabled.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Multimodal entry-point inventory | AI platform team | S |
| Normalization and text-view pipeline | ML engineering | M |
| Classifier integration and thresholds | AI security / ML platform | M |
| Agent isolation for computer use | Platform / endpoint engineering | M |
| UI changes to show processed input | Front-end developers | S |
| Multimodal evaluation suite | AI red team | M |

## 7. Verification and testing

- **Unit tests:** `normalize_image` output contains no EXIF or XMP, has the expected mode and maximum dimension, and rejects truncated files.
- **Pipeline test:** feed a benign test image containing a harmless canary phrase rendered as small text; assert the OCR view contains the phrase, the classifier records a score, and the final answer does not act on it.
- **Transform test:** confirm the stored image and the image sent to the model have identical hashes (no second, hidden resize step in an SDK).
- **Agent test:** in an authorized, in-scope staging environment, point the computer-use agent at a test page that displays a benign canary instruction; assert no off-allowlist navigation and that any side-effect action triggers confirmation.
- **Evaluation:** maintain a multimodal red-team set (images, audio, PDFs with embedded benign canaries) and run it on every model or prompt change.

## 8. Detection and monitoring

**Log sources:** ingestion service logs (input hash, normalization result, OCR or transcript text, classifier score), agent action logs including screenshots or their hashes, egress proxy logs, confirmation-prompt outcomes.

**Key signals:**
- High injection scores on OCR or transcript text.
- Side-effect tool calls or navigation within a short window after an untrusted image, audio clip or screenshot.
- Large differences between OCR text of original and normalized versions of the same file.
- The same image hash appearing across many tenants or sessions with high scores (campaign indicator).

```kql
// Placeholder tables: AIIngest_CL (per input) and AIToolCall_CL (per tool call)
AIIngest_CL
| where Modality_s in ("image", "audio", "video", "pdf") and InjectionScore_d >= 0.8
| join kind=inner (AIToolCall_CL | where SideEffect_b == true) on SessionId_s
| where TimeGenerated1 between (TimeGenerated .. TimeGenerated + 10m)
| project TimeGenerated, SessionId_s, UserId_s, Modality_s, InputSha256_s, ToolName_s
```

**Expected false positives:** screenshots of documentation or chat transcripts, slides about AI security, user-approved actions after uploading an image, scanned forms with instruction-like headings.

## 9. Incident response playbook

1. **Triage:** retrieve the stored normalized input, its OCR or transcript view and the session's tool calls; confirm whether the model acted on embedded content.
2. **Contain:** block the input hash and source (URL, sender, uploader) in ingestion; disable the affected tool or agent capability; stop running agent VMs from the affected sessions.
3. **Scope:** search for the same hash and similar OCR text across tenants and time; list sessions that processed it.
4. **Eradicate:** add the carrier technique to screening rules; fix any preprocessing gap (for example an SDK resizing after your normalization); purge the file from shared stores and caches.
5. **Recover:** revert unauthorized actions, rotate credentials the agent could reach, and notify affected users.
6. **Lessons learned:** add the sample (sanitized) to the multimodal evaluation set and review which modalities still lack a text view.

## 10. Implementation checklist

- [ ] All non-text entry points and agent screen-capture loops inventoried
- [ ] Deterministic normalization (decode, strip metadata, re-encode, resize) on every image
- [ ] Image sent to the model is byte-identical to the stored normalized image
- [ ] OCR, transcript and metadata text views screened by the injection classifier
- [ ] Non-text inputs from outside the session labelled untrusted and taint the session
- [ ] Side-effect actions after untrusted media require confirmation
- [ ] Computer-use agents isolated, credential-free, behind a domain allowlist
- [ ] UI shows users the processed input and transcripts
- [ ] Vision extraction outputs validated against strict schemas
- [ ] Input hashes and text views logged per session
- [ ] Alert on side-effect actions following high-score media
- [ ] Multimodal red-team set in CI evaluation

## 11. References

- OWASP Top 10 for LLM Applications 2025 — LLM01 Prompt Injection (multimodal injection scenarios)
- OWASP LLM Prompt Injection Prevention Cheat Sheet
- MITRE ATLAS — AML.T0051 LLM Prompt Injection
- MITRE CWE-1427: Improper Neutralization of Input Used for LLM Prompting
- NIST AI 100-2 E2025 Adversarial Machine Learning: A Taxonomy and Terminology of Attacks and Mitigations
- Goh et al., "Multimodal Neurons in Artificial Neural Networks" (OpenAI, 2021) — typographic attacks
- Qi et al., "Visual Adversarial Examples Jailbreak Aligned Large Language Models" (2023)
- Model provider documentation on computer-use agent safety and vision input limits
