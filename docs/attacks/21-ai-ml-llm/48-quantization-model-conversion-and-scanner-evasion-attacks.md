# Quantization, model conversion and scanner-evasion attacks

> **Category:** AI, ML & LLM systems · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Malicious model files and ML supply chain](../21-ai-ml-llm/10-malicious-model-files-and-ml-supply-chain.md), [Backdoored and trojaned models](../21-ai-ml-llm/19-backdoored-and-trojaned-models.md), [Fine-tuning abuse and safety alignment removal](../21-ai-ml-llm/20-fine-tuning-abuse-and-safety-alignment-removal.md), [Hardware fault and runtime model tampering](../21-ai-ml-llm/52-hardware-fault-and-runtime-model-tampering.md), [Compromised build system or artifact tampering](../23-supply-chain-cicd/09-compromised-build-system-or-artifact-tampering.md), [Insecure deserialization](../08-web-application/15-insecure-deserialization.md)
> **Standards:** CWE-502 / CWE-693 / MITRE ATLAS AML.T0076, AML.T0018, AML.T0010.003 / OWASP Top 10 for LLM Applications 2025 LLM03 Supply Chain / OWASP Machine Learning Security Top 10 ML06 AI Supply Chain Attacks

## 1. Summary

Quantization, model conversion and scanner-evasion attacks exploit the transformations a model goes through between publication and deployment (quantizing to lower precision, converting between formats such as PyTorch checkpoints, safetensors, GGUF or ONNX, and scanning for malicious content) so that a model that looked clean when evaluated behaves maliciously, or carries code, in the form actually deployed. Research has shown models that are benign in full precision but malicious after common quantization, and real malicious uploads that evaded hub scanners by corrupting the file format. The control that matters most is to evaluate and scan the exact artefact you deploy: perform quantization and conversion yourself in a controlled pipeline from a verified source, hash and sign the output, and run behavioural acceptance tests on the deployed precision and format.

## 2. How the attack works

Most teams do not run a model exactly as published. They download a checkpoint, convert it, quantize it to fit their hardware, and load it in an inference engine. Each step is a place where behaviour or content can diverge from what was reviewed. Code execution in model files is covered in [Malicious model files and ML supply chain](../21-ai-ml-llm/10-malicious-model-files-and-ml-supply-chain.md) and hidden triggers in weights in [Backdoored and trojaned models](../21-ai-ml-llm/19-backdoored-and-trojaned-models.md); this plan covers the gaps created by transformation and scanning.

In depth:
- **Quantization-conditioned behaviour.** Egashira et al. ("Exploiting LLM Quantization", NeurIPS 2024) showed that an attacker can produce a model whose full-precision weights behave benignly on evaluations, but which exhibits attacker-chosen behaviour (for example generating insecure code or refusing tasks) once quantized with widely used methods. A follow-up ("Mind the Gap", ICML 2025) extended the approach to GGUF quantization used by popular local inference tools. A model hub's evaluation of the full-precision upload therefore says little about the quantized build users actually run.
- **Untrusted pre-quantized and converted uploads.** Community re-uploads of popular models in quantized or alternative formats are convenient and widely used, but their provenance is often only a name. A re-upload may contain different weights from the original it claims to be (AML.T0018 Manipulate AI Model Artifact).
- **Conversion services and pipelines.** Automated conversion services run untrusted input with trusted credentials. HiddenLayer's 2024 research on the Hugging Face safetensors conversion service showed how a malicious model submitted for conversion could compromise the conversion process and influence the output submitted back to legitimate repositories. Internal conversion jobs that load pickle checkpoints to export safetensors have the same exposure.
- **Scanner evasion.** Model scanners parse files differently from the libraries that load them. ReversingLabs' 2025 "nullifAI" disclosure described models on a public hub whose pickle data was deliberately broken and packed in an unexpected compression format, so the hub's scanner failed to flag them while the payload at the start of the stream could still execute during loading (AML.T0076 Corrupt AI Model Files to Impair Scanning). Parser differentials, nested archives and unusual opcodes are recurring evasion classes.
- **Format-level code paths.** Some formats and runtimes support custom operators, embedded templates or metadata that is interpreted at load time. Converting into such a format, or trusting its metadata, can reintroduce code execution that weights-only formats were meant to remove.

Why it matters: quantized local models are now a default way to run open-weight LLMs on laptops, edge devices and private servers. The security review is usually done once, on the original, while what runs in production is a derived artefact produced by someone else or by an unguarded pipeline.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker publishes model or derived build"] --> B["Hub scan and evaluation on original format"]
    B --> C["Quantize or convert, often by a third party"]
    C --> D["Deployed artefact differs from evaluated one"]
    D --> E["Malicious behaviour or code at load time"]
    SRC["Verified source and pinned revision"] -.blocks.-> A
    OWN["In-house quantization in isolated pipeline"] -.blocks.-> C
    SCAN["Multiple scanners plus strict loader parse"] -.blocks.-> B
    EVAL["Acceptance tests on the deployed precision"] -.blocks.-> D
    SIG["Hash and sign derived artefacts"] -.blocks.-> E
    D --> LOG["Registry log of lineage and hashes"]
    LOG --> AL["Alert on unsigned or mismatched artefacts"]
```

## 4. Threat model

- **Preconditions:** the organisation deploys quantized or converted models; builds come from third-party uploads or from a conversion pipeline that loads untrusted checkpoints; acceptance testing runs only on the original format; scanners are trusted as the sole check.
- **Assets at risk / impact:** integrity of model outputs (insecure code suggestions, biased decisions, refusals), the hosts that load and convert models (code execution), credentials held by conversion pipelines, and every downstream system trusting the model.
- **Affected environments:** local LLM runners on developer machines, edge and mobile inference, self-hosted inference servers using quantized weights, MLOps pipelines that convert and optimise models, internal model registries, and organisations consuming community quantized builds.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Sourcing | Use original models from verified publishers; pin revisions by commit hash | Prevent | P1 |
| Pipeline | Quantize and convert in-house, in an isolated job without production credentials | Prevent | P1 |
| Pipeline | Load source checkpoints only via weights-only loaders inside the sandbox | Prevent | P1 |
| Scanning | Multiple scanners plus a strict parse that rejects malformed or unexpected archives | Detect | P1 |
| Evaluation | Behavioural acceptance tests on each deployed precision and format | Detect | P1 |
| Evaluation | Differential testing between full-precision and quantized outputs | Detect | P2 |
| Integrity | Hash and sign derived artefacts; record lineage in the registry | Prevent | P1 |
| Runtime | Inference servers load only signed artefacts from the internal registry | Prevent | P1 |
| Formats | Disable custom operators and load-time templates unless reviewed | Prevent | P2 |
| Governance | Policy banning unreviewed community quantized builds on managed devices | Prevent | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory deployed models with format, precision, origin (original publisher, community re-upload, internal build) and who performed quantization or conversion.
- Map conversion and optimisation pipelines: inputs, loaders used, credentials available and where outputs are published.
- Check which scanners run, on which formats, and what happens when a file fails to parse (allow or block).
- Review acceptance tests: are they run on the deployed artefact or only on the original?

### Phase 2 — Implement

1. **Pin and verify sources.** Download originals from verified organisations, pin by revision hash, and record the hash.
2. **Build derived artefacts yourself.** Run quantization and conversion in an ephemeral, network-restricted job with no access to production secrets, using weights-only loading for inputs.
3. **Fail closed on parse errors.** Treat any file that a scanner cannot fully parse, uses an unexpected compression or archive layout, or contains unexpected entries as rejected.

```python
import zipfile

ALLOWED_SUFFIXES = (".safetensors", ".gguf", ".json", ".txt", ".model")

def precheck_artifact(path: str) -> None:
    if not path.endswith(ALLOWED_SUFFIXES):
        raise ValueError(f"format not allowed: {path}")
    if path.endswith(".safetensors"):
        with open(path, "rb") as fh:
            header_len = int.from_bytes(fh.read(8), "little")
            if header_len <= 0 or header_len > 100_000_000:
                raise ValueError("malformed safetensors header")
    if zipfile.is_zipfile(path):
        raise ValueError("unexpected archive container")
```

4. **Test the deployed form.** Run the acceptance suite (task accuracy, safety canaries, secure-code checks, refusal rates) on every precision and format you ship, and compare outputs against the full-precision reference on a fixed prompt set; fail on significant behavioural divergence beyond normal quantization noise.
5. **Sign and record lineage.** Hash each derived artefact, sign it, and store source hash, tool versions, parameters and test results in the registry.

```bash
sha256sum model-q4.gguf > model-q4.gguf.sha256
cosign sign-blob --yes --output-signature model-q4.gguf.sig model-q4.gguf
```

6. **Enforce at load time.** Configure inference servers to pull only from the internal registry and verify signatures before loading.
7. **Restrict formats.** Disable custom operators, remote code and load-time template execution in runtimes unless a reviewed exception exists.
8. **Set device policy.** On managed endpoints, allow local model runners to load models only from the internal registry or an approved list.

### Phase 3 — Roll out

- **Pilot:** rebuild the top deployed quantized models in-house and compare with the community builds in use.
- **Broad:** move all deployments to signed internal artefacts; enable fail-closed scanning in the registry.
- **Enforce:** block unsigned artefacts at inference servers and on managed devices.
- **Compatibility risks:** in-house quantization takes compute and expertise; some community optimisations will lag; strict parsing may reject unusual but legitimate files. **Rollback:** allow a reviewed exception for a specific hash rather than disabling signature checks.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Deployed model and lineage inventory | ML platform team | S |
| Isolated quantization and conversion pipeline | ML engineering / platform | M |
| Fail-closed scanning in the registry | ML platform / AppSec | S |
| Deployed-precision acceptance and differential tests | ML evaluation team | M |
| Signing and load-time verification | Platform engineering | M |
| Endpoint policy for local model runners | Endpoint / IT team | S |

## 7. Verification and testing

- **Unit tests:** the precheck rejects disallowed formats and archives.

```python
def test_pickle_checkpoint_rejected(tmp_path):
    p = tmp_path / "model.bin"
    p.write_bytes(b"\x80\x04")
    with pytest.raises(ValueError):
        precheck_artifact(str(p))
```

- **Signature enforcement:** attempt to load an unsigned artefact in staging and confirm the server refuses it.
- **Differential evaluation:** for each release, run the fixed prompt set on full precision and every quantized build; review any category where outputs diverge beyond the agreed threshold, with special attention to code security and refusal behaviour.
- **Scanner regression:** keep a set of malformed benign test files (corrupted headers, unexpected compression) and confirm the registry rejects each.
- **Pipeline isolation check:** verify the conversion job has no network egress except the source hub and no production credentials.

## 8. Detection and monitoring

**Log sources:** model registry events (upload, scan result, signature, lineage), inference server load logs, endpoint telemetry for local model runners, conversion pipeline job logs.

**Key signals:**
- Inference servers loading artefacts not present in the registry or with signature failures.
- Scanner parse errors or rejected files on upload.
- Managed devices downloading model files from public hubs directly.
- Conversion jobs making unexpected network connections or spawning shells.

```kql
// Placeholder table: ModelLoad_CL emitted by inference servers on every model load
ModelLoad_CL
| where TimeGenerated > ago(7d)
| where SignatureValid_b == false or RegistryMatch_b == false
| project TimeGenerated, Host_s, ModelName_s, Sha256_s, Source_s, SignatureValid_b
```

**Expected false positives:** developers testing new models in sandboxes, registry outages causing fallback loads, and key rotation periods.

## 9. Incident response playbook

1. **Triage:** identify the artefact, its lineage and where it is deployed; determine whether the issue is behavioural divergence or code execution.
2. **Contain:** stop serving the artefact, block its hash, and isolate hosts that loaded it if code execution is suspected.
3. **Scope:** list systems and devices that downloaded or ran the artefact; review outputs it produced, such as code suggestions merged during the window.
4. **Eradicate:** rebuild from a verified original in the isolated pipeline; rotate credentials reachable by any compromised conversion job.
5. **Recover:** redeploy the signed rebuild after acceptance tests pass; review and fix code or decisions influenced by the bad model.
6. **Lessons learned:** add the divergence or evasion pattern to scanner and evaluation regression sets and report malicious uploads to the hosting hub.

## 10. Implementation checklist

- [ ] Deployed models inventoried with format, precision and lineage
- [ ] Originals from verified publishers, pinned by revision hash
- [ ] Quantization and conversion done in-house in an isolated pipeline
- [ ] Weights-only loading of source checkpoints in the pipeline
- [ ] Scanners fail closed on malformed or unexpected files
- [ ] Acceptance tests run on every deployed precision and format
- [ ] Differential tests between full precision and quantized builds
- [ ] Derived artefacts hashed, signed and lineage recorded
- [ ] Inference servers load only signed registry artefacts
- [ ] Custom operators and load-time code disabled by default
- [ ] Managed devices restricted to approved model sources

## 11. References

- Egashira et al., "Exploiting LLM Quantization" (NeurIPS 2024)
- "Mind the Gap", attack on GGUF quantization (ICML 2025)
- ReversingLabs, "nullifAI" malicious models using broken pickle files to evade scanning (2025)
- HiddenLayer research on hijacking the Hugging Face safetensors conversion service (2024)
- MITRE ATLAS — AML.T0076 Corrupt AI Model Files to Impair Scanning, AML.T0018 Manipulate AI Model Artifact, AML.T0010.003 Supply Chain Compromise: Model Repository
- OWASP Top 10 for LLM Applications 2025 — LLM03 Supply Chain
- OWASP Machine Learning Security Top 10 — ML06 AI Supply Chain Attacks
- NIST AI 100-2 E2025 — Adversarial Machine Learning (Section 4.2.4 Quantized Models)
- Sigstore cosign documentation
- MITRE CWE-502 Deserialization of Untrusted Data; CWE-693 Protection Mechanism Failure
