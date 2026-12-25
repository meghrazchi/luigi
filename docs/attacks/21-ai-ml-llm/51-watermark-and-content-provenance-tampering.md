# Watermark and content-provenance tampering

> **Category:** AI, ML & LLM systems · **Part:** Part III — Specialized domains · **Severity:** Medium · **Related:** [AI-generated content abuse and deepfakes](../21-ai-ml-llm/12-ai-generated-content-abuse-and-deepfakes.md), [Overreliance and AI misinformation](../21-ai-ml-llm/24-overreliance-and-ai-misinformation.md), [Model theft and extraction](../21-ai-ml-llm/04-model-theft-and-extraction.md), [Fine-tuning abuse and safety alignment removal](../21-ai-ml-llm/20-fine-tuning-abuse-and-safety-alignment-removal.md), [Deepfake voice and video impersonation](../12-social-engineering/12-deepfake-voice-and-video-impersonation.md), [Business email compromise (BEC)](../12-social-engineering/08-business-email-compromise-bec.md)
> **Standards:** CWE-345 / MITRE ATLAS AML.T0088 / OWASP Top 10 for LLM Applications 2025 LLM09 Misinformation / NIST AI 100-4 Reducing Risks Posed by Synthetic Content

## 1. Summary

Watermark and content-provenance tampering is the removal, stripping, forgery or misattribution of the signals that identify content as AI-generated or record where it came from, such as invisible watermarks embedded by generators, C2PA content credentials and model fingerprints. Organisations increasingly rely on these signals to label synthetic media, trace leaked model outputs, prove the authenticity of their own published content and meet transparency obligations, yet each signal can be weakened by transformation, stripped in transit or copied onto content it does not describe. The control that matters most is to treat provenance signals as one layer of evidence, never as proof: sign your own content at the source, verify signatures cryptographically, preserve credentials through your pipelines, and pair any detection with process controls for high-risk decisions.

## 2. How the attack works

Provenance techniques fall into two families. **Embedded watermarks** hide a statistical or perceptual signal inside generated text, images, audio or video. **Attached provenance metadata**, such as C2PA content credentials, binds a signed manifest describing origin and edits to a file. Model fingerprints and output watermarks also help an owner show that a third party is serving or distilled from their model.

Attack classes, described conceptually:
- **Removal by transformation.** Watermarks must survive ordinary edits, but strong enough changes (paraphrasing text, re-encoding, resizing or regenerating media) can weaken or erase them. Zhang et al. ("Watermarks in the Sand", 2023) argued that strong watermarking is impossible against an adversary who can make quality-preserving changes with help from other models. NIST AI 100-4 (November 2024) likewise treats watermarking as complementary and not a complete solution.
- **Metadata stripping.** Content credentials live in file metadata, which many platforms, messaging apps and image pipelines remove when they recompress uploads. Stripping needs no skill; the content simply arrives without provenance.
- **Forgery and spoofing.** An attacker may try to make authentic content look synthetic (to discredit genuine evidence or a real recording) or make synthetic content look authentic by attaching credentials from another file or signing with a key from a compromised or untrustworthy tool.
- **Misattribution.** Content credentials prove which key signed a manifest, not that the claims inside are true. A manifest from a poorly governed signer, or a valid credential paired with misleading context, can lend false credibility.
- **Fingerprint removal from models.** Fine-tuning, distillation or quantisation of a stolen or leaked model can weaken ownership watermarks, complicating attribution in [model theft](../21-ai-ml-llm/04-model-theft-and-extraction.md) cases; safety-removal fine-tuning is covered in [Fine-tuning abuse](../21-ai-ml-llm/20-fine-tuning-abuse-and-safety-alignment-removal.md).

Why it matters: synthetic voices, images and documents drive fraud and [deepfake impersonation](../12-social-engineering/12-deepfake-voice-and-video-impersonation.md), and the broader abuse picture is covered in [AI-generated content abuse and deepfakes](../21-ai-ml-llm/12-ai-generated-content-abuse-and-deepfakes.md). Teams that treat "no watermark detected" as "authentic" will be fooled, and organisations whose official media can be stripped of credentials lose a tool for proving what they really published.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    G["Content generated or published with watermark or credentials"] --> T["Attacker transforms, strips or re-signs content"]
    T --> D["Content circulates without or with false provenance"]
    D --> H["Fraud, disinformation or false attribution"]
    S["Sign own content at source with governed keys"] -.blocks.-> T
    P["Preserve credentials through internal pipelines"] -.blocks.-> D
    V["Cryptographic verification and trust list of signers"] -.blocks.-> H
    PR["Out-of-band verification for high-risk decisions"] -.blocks.-> H
    D --> M["Provenance verification logs"]
    M --> AL["Alert on invalid, missing or untrusted credentials"]
```

## 4. Threat model

- **Preconditions:** the organisation relies on watermarks or credentials to label, accept or reject content; its pipelines strip metadata; detection results are treated as conclusive; signing keys are poorly protected; there is no out-of-band verification for high-risk requests.
- **Assets at risk / impact:** trust in the organisation's official media and statements; correctness of trust-and-safety labelling; fraud controls in finance and support processes that receive media; evidence integrity in investigations; ability to attribute leaked or stolen model outputs.
- **Affected environments:** generative AI products that watermark outputs, media and communications teams, user-generated content platforms, KYC and claims processing that accept photos or recordings, newsrooms and legal teams, and model owners tracking output misuse.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Signing | Attach C2PA credentials to official media at creation and export | Prevent | P1 |
| Keys | Signing keys in HSM or KMS with access control and rotation | Prevent | P1 |
| Pipeline | Preserve credentials through CMS, CDN and image processing; re-sign after edits | Prevent | P2 |
| Generation | Watermark outputs of in-house generators and attach credentials | Prevent | P2 |
| Verification | Verify signatures against a trust list; treat absence as unknown, not authentic | Detect | P1 |
| Process | Out-of-band verification for payments, account changes and evidence | Prevent | P1 |
| Detection | Multiple independent synthetic-media detectors, used as signals only | Detect | P3 |
| Model | Ownership watermarks or fingerprints for released models where feasible | Detect | P3 |
| Logging | Record verification results and signer identity per item | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- List where the organisation creates official content (press, marketing, executive video, product images) and whether it carries credentials today.
- List where the organisation accepts external media in decisions (KYC, insurance claims, support, HR, investigations).
- Trace content pipelines (CMS, DAM, CDN, social publishing tools) and test whether they keep or strip metadata.
- Inventory in-house generative features and whether outputs are watermarked or labelled.
- Review policies that rely on detection results and whether any decision treats "no watermark" as authentic.

### Phase 2 — Implement

1. **Sign at the source.** Configure cameras, editing tools or the export step to attach C2PA credentials, and keep signing keys in a managed key service.
2. **Preserve and re-sign.** Configure image processing and CDN transforms to keep manifests, or re-sign derived assets with your key and reference the original as an ingredient.
3. **Verify with a trust list.** Validate signatures, certificate chains and manifest hashes against an allowlist of signers you trust; record the result.

```python
from dataclasses import dataclass

TRUSTED_SIGNERS = {"cn=media.example.org", "cn=camera-vendor-ca"}   # placeholder names

@dataclass
class Verdict:
    status: str      # "verified", "invalid", "untrusted_signer", "absent"
    signer: str | None

def classify(manifest) -> Verdict:            # manifest from a C2PA SDK validation call
    if manifest is None:
        return Verdict("absent", None)         # unknown, never "authentic"
    if not manifest.signature_valid or not manifest.hash_match:
        return Verdict("invalid", manifest.signer)
    if manifest.signer not in TRUSTED_SIGNERS:
        return Verdict("untrusted_signer", manifest.signer)
    return Verdict("verified", manifest.signer)
```

4. **Decide by policy, not by detector.** Map verdicts to actions: "verified" can skip some checks; "absent" and "untrusted_signer" go through normal verification; "invalid" triggers review. Never approve a payment, account change or claim based on media alone.
5. **Label your own generated outputs.** Watermark in-house generator outputs where the vendor supports it and attach credentials that state the content is AI-generated.
6. **Model attribution.** For models you release, record fingerprints or ownership watermarks and keep evaluation sets that can help show derivation if misuse is suspected.
7. **Publish verification guidance.** Tell customers and partners how to verify your official media and which channels you use.

### Phase 3 — Roll out

- **Pilot:** sign press and executive media for one quarter; test survival through each publishing channel.
- **Broad:** add verification to intake workflows (claims, KYC, investigations) as a logged signal.
- **Enforce:** policy requires credentials on official media and out-of-band verification for high-risk requests regardless of provenance.
- **Compatibility risks:** many platforms still strip metadata; older tools cannot read credentials; detectors have false positives on authentic content. **Rollback:** keep verification as advisory if it causes wrong rejections.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Content creation and intake inventory | Communications / trust and safety | S |
| Signing setup and key management | Security engineering / PKI | M |
| Pipeline preservation and re-signing | Web and media engineering | M |
| Verification service and policy mapping | Trust and safety / fraud | M |
| Generator watermarking and labelling | AI product team | S |
| Out-of-band verification procedures | Finance and support operations | S |

## 7. Verification and testing

- **Survival tests:** publish a signed test asset through each channel and verify whether the credential survives; record channels that strip it.
- **Verifier unit tests:** absent manifests never return "verified"; tampered hashes return "invalid"; unknown signers return "untrusted_signer".

```python
def test_absent_manifest_is_not_authentic():
    assert classify(None).status == "absent"

def test_unknown_signer_flagged(make_manifest):
    m = make_manifest(signer="cn=unknown", valid=True, hash_ok=True)
    assert classify(m).status == "untrusted_signer"
```

- **Key controls:** confirm signing keys are non-exportable and that signing events are logged.
- **Process test:** run a tabletop where a convincing, credential-free recording requests an urgent payment and confirm the out-of-band step is followed.
- **Detector calibration:** measure detector false-positive rates on your own authentic content before using scores in triage.

## 8. Detection and monitoring

**Log sources:** verification service logs, intake workflow decisions, signing service audit logs, brand monitoring for impersonating media, takedown and abuse reports.

**Key signals:**
- Media claiming to be official but lacking valid credentials from your signer.
- Invalid manifests (hash mismatch) on submitted evidence or claims.
- Signing events outside expected tools, users or hours.
- Spikes of "untrusted_signer" verdicts from one source.

```kql
// Placeholder table: ProvenanceVerify_CL written by the verification service
ProvenanceVerify_CL
| where TimeGenerated > ago(1d)
| summarize total = count(), invalid = countif(Status_s == "invalid"), untrusted = countif(Status_s == "untrusted_signer") by Source_s
| where invalid > 0 or untrusted > 10
```

**Expected false positives:** legitimate content from platforms that strip or re-encode metadata, older devices, and partners not yet signing.

## 9. Incident response playbook

1. **Triage:** obtain the original file, run verification, record the verdict and signer, and identify where the content circulated.
2. **Contain:** if impersonation of official media, publish the authentic signed version and verification guidance; request takedowns; pause any decision based on the item.
3. **Scope:** search intake systems and brand monitoring for related items from the same source or signer.
4. **Eradicate:** if your signing key or tool was misused, revoke the certificate, rotate keys and investigate access.
5. **Recover:** re-sign affected official assets; reverse decisions made on forged or misattributed content.
6. **Lessons learned:** update the trust list, pipeline preservation and verification policy; brief staff on the case.

## 10. Implementation checklist

- [ ] Inventory of official content creation and external media intake
- [ ] C2PA credentials attached to official media at creation
- [ ] Signing keys in HSM or KMS, non-exportable, with audit logs
- [ ] Publishing pipelines preserve or re-sign credentials
- [ ] Verification against a trust list; absence treated as unknown
- [ ] Out-of-band verification for payments, account changes and evidence
- [ ] In-house generator outputs watermarked and labelled
- [ ] Detector scores used only as signals, calibrated on authentic content
- [ ] Verification results logged with signer identity
- [ ] Public guidance on verifying official media

## 11. References

- NIST AI 100-4 — Reducing Risks Posed by Synthetic Content: An Overview of Technical Approaches to Digital Content Transparency (November 2024)
- C2PA (Coalition for Content Provenance and Authenticity) technical specification
- OWASP Top 10 for LLM Applications 2025 — LLM09 Misinformation
- MITRE ATLAS AML.T0088 Generate Deepfakes
- MITRE CWE-345 Insufficient Verification of Data Authenticity
- Zhang et al., "Watermarks in the Sand: Impossibility of Strong Watermarking for Generative Models" (2023)
- NIST AI 600-1 — Artificial Intelligence Risk Management Framework: Generative AI Profile
