# Malicious model files and ML supply chain

> **Category:** AI, ML & LLM systems · **Part:** Part III — Specialized domains · **Severity:** Critical · **Related:** [Training data poisoning](../21-ai-ml-llm/03-training-data-poisoning.md), [Insecure deserialization](../08-web-application/15-insecure-deserialization.md), [Malicious package / typosquatting](../17-other/02-malicious-package-typosquatting.md), [Dependency confusion](../23-supply-chain-cicd/01-dependency-confusion.md), [Repository and package takeover (repojacking)](../23-supply-chain-cicd/08-repository-and-package-takeover-repojacking.md), [CI/CD secret theft](../23-supply-chain-cicd/03-ci-cd-secret-theft.md), [Quantization, model conversion and scanner-evasion attacks](../21-ai-ml-llm/48-quantization-model-conversion-and-scanner-evasion-attacks.md)
> **Standards:** CWE-502 / CWE-494 / MITRE ATLAS AML.T0010 ML Supply Chain Compromise / OWASP Top 10 for LLM Applications 2025 LLM03 Supply Chain

## 1. Summary

Machine learning models are frequently distributed in serialization formats that can execute code when loaded, most notably Python pickle (used by classic PyTorch `.pt`/`.bin` checkpoints, joblib and many scikit-learn artifacts). Loading an untrusted model file can therefore compromise the data scientist's laptop, the training cluster or the inference server. The wider ML supply chain adds poisoned or backdoored weights, typosquatted model repositories, malicious "remote code" in model repos and compromised ML libraries. The control that matters most is to load only weights-only formats such as safetensors from vetted, pinned sources, and to never execute model-supplied code.

## 2. How the attack works

The ML ecosystem shares artifacts at enormous scale through public model hubs, dataset hubs and package registries, and practitioners routinely download and load them with one line of code.

In depth:
- **Code execution on load.** Pickle reconstructs objects by calling functions named in the file, so a crafted pickle runs arbitrary code during deserialization. Formats built on pickle inherit this. Keras models with `Lambda` layers can carry serialized Python code, and some formats embed custom operators. This is classic insecure deserialization (CWE-502) in a new place.
- **Remote code in model repositories.** Libraries such as Hugging Face Transformers can load custom model classes from the repository when `trust_remote_code=True`, which runs repository-supplied Python.
- **Backdoored weights.** A model can behave normally on benchmarks yet respond to a hidden trigger with attacker-chosen output. This cannot be found by scanning for code because it lives in the weights.
- **Impersonation and takeover.** Typosquatted or look-alike organization names on model hubs, deleted-and-reclaimed namespaces, and compromised maintainer accounts lead users to pull the wrong artifact.
- **Library and tooling compromise.** ML frameworks, notebook extensions and packages are ordinary software dependencies; a malicious PyPI package targeting ML users (for example a dependency-confusion attack on a nightly-build dependency) has precedent.

Why it matters: ML infrastructure often has GPUs, broad data-lake access and cloud credentials, making it a high-value target. Security researchers have repeatedly found models on public hubs containing pickle payloads, which led hubs to add automated pickle scanning and to promote the safetensors format.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker publishes or tampers with a model artifact"] --> B["User discovers model on a hub or registry"]
    B --> C["Artifact downloaded into environment"]
    C --> D["Loader deserializes file or runs repo code"]
    D --> E["Code execution on workstation or server"]
    C --> F["Backdoored weights deployed"]
    E --> G["Credential theft and lateral movement"]
    F --> H["Triggered malicious model behavior"]
    AL["Approved sources and internal model registry"] -.blocks.-> B
    PIN["Pin by commit hash and verify digest"] -.blocks.-> C
    SCAN["Model scanner in intake pipeline"] -.blocks.-> C
    ST["Safetensors and weights_only loading"] -.blocks.-> D
    RC["trust_remote_code disabled"] -.blocks.-> D
    SB["Sandboxed loading with no secrets"] -.blocks.-> G
    EV["Behavioral evaluation before promotion"] -.blocks.-> F
    D --> DET["EDR alerts on child processes from Python loaders"]
```

## 4. Threat model

- **Preconditions:** users or pipelines load model files from public or unvetted sources; loaders accept pickle-based formats or execute repository code; loading environments hold credentials or network access; no provenance or integrity checks exist.
- **Assets at risk / impact:** data scientist workstations, training clusters and GPUs, cloud credentials and data lakes, production inference services, and the integrity of model outputs (backdoors).
- **Affected environments:** PyTorch, TensorFlow/Keras, scikit-learn/joblib, Hugging Face Transformers and Hub, MLflow and other model registries, Jupyter environments, and LLM serving stacks that pull weights at deploy time.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Format | Use safetensors or other weights-only formats; ban pickle from untrusted sources | Prevent | P1 |
| Loader | `torch.load(..., weights_only=True)`; Keras `safe_mode=True`; `trust_remote_code=False` | Prevent | P1 |
| Intake | Internal model registry as the only source for production; approval workflow | Prevent | P1 |
| Intake | Automated model scanning (pickle opcodes, Lambda layers) before admission | Detect | P1 |
| Integrity | Pin model revisions by commit hash and verify file digests or signatures | Prevent | P1 |
| Runtime | Load and convert untrusted models in a sandbox without credentials or egress | Prevent | P2 |
| Quality | Behavioral and backdoor evaluation before promotion | Detect | P2 |
| Dependencies | Lock and scan ML Python dependencies; private index with allowlist | Prevent | P2 |
| Inventory | AI bill of materials (model, dataset, library provenance) | Detect | P2 |
| Monitoring | EDR rules for shells and network from Python model loaders | Detect | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory every model in use: source (hub, vendor, internal), format (`.pt`, `.bin`, `.pkl`, `.joblib`, `.h5`, `.keras`, `.safetensors`, `.gguf`, `.onnx`), and where it is loaded.
- Search code for unsafe loaders: `pickle.load`, `joblib.load`, `torch.load` without `weights_only=True`, `trust_remote_code=True`, `keras.models.load_model` with `safe_mode=False`, `from_pretrained` without a pinned `revision`.
- Identify which environments loading models hold cloud credentials, data-lake access or production network reach.
- Check whether developers can pull arbitrary models from public hubs inside the corporate network.

### Phase 2 — Implement

1. **Prefer safetensors.** Store and load weights with safetensors; convert approved legacy checkpoints once, inside a sandbox.

```python
from safetensors.torch import load_file, save_file

state_dict = load_file("model.safetensors", device="cpu")  # tensors only, no code
model.load_state_dict(state_dict)
```

2. **Restrict legacy loaders.** Where pickle-based checkpoints remain, use weights-only loading (default in recent PyTorch releases, but set it explicitly).

```python
import torch
state_dict = torch.load("checkpoint.pt", map_location="cpu", weights_only=True)
```

3. **Pin and disable remote code.** Load hub models by immutable commit hash and keep remote code disabled.

```python
from transformers import AutoModelForCausalLM

model = AutoModelForCausalLM.from_pretrained(
    "example-org/approved-model",
    revision="3f2c9a1e7b...",       # placeholder: full commit hash from the registry
    trust_remote_code=False,
    use_safetensors=True,
)
```

4. **Internal model registry.** Mirror approved models into an internal registry (for example an MLflow Model Registry, an artifact repository, or an internal hub) and block production pipelines from pulling directly from the internet.
5. **Scan on intake.** Run a model scanner (for example the open-source ModelScan or picklescan tools, plus the hub's own scan results) in CI before admitting an artifact; fail on dangerous pickle imports or Lambda layers.

```yaml
# CI job excerpt: scan candidate models before registry admission
model-intake:
  stage: verify
  script:
    - pip install --require-hashes -r tools/scanner-requirements.txt
    - modelscan -p incoming/          # fails the job on findings
    - sha256sum incoming/* > digests.txt
  artifacts:
    paths: [digests.txt]
```

6. **Sandbox untrusted loading.** Evaluate or convert new models in an isolated container with no credentials, no egress and a read-only root filesystem.
7. **Sign and verify.** Record SHA-256 digests in the registry; sign artifacts (for example with Sigstore-based model signing) and verify before deployment.
8. **Behavioral gate.** Before promotion, run task benchmarks, safety evaluations and trigger-detection tests; compare against a trusted baseline.
9. **Lock ML dependencies.** Use hash-pinned lock files and a private package index proxy to prevent dependency confusion on framework packages.

### Phase 3 — Roll out

- **Pilot:** turn on scanning in report mode for the model registry and fix findings; convert top models to safetensors.
- **Broad:** require registry-only loading in production; add lint rules for unsafe loaders in all ML repos.
- **Enforce:** block egress from training and serving clusters to public hubs; fail CI on unsafe loader patterns.
- **Compatibility risks:** some models are only published in pickle formats or require custom code; weights-only loading can fail for checkpoints containing optimizer objects. **Rollback:** allow a documented exception reviewed by security that loads in the sandbox and re-exports to safetensors.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Model and loader inventory | ML engineering | S |
| Safetensors conversion | ML engineering | M |
| Internal registry and egress controls | ML platform / network | M |
| Intake scanning and signing pipeline | MLOps / AppSec | M |
| Behavioral evaluation gate | Data science | M |
| EDR detections on ML hosts | SOC / detection engineering | S |

## 7. Verification and testing

- **Static checks:** a Semgrep or grep rule in CI finds no `pickle.load`, unpinned `from_pretrained`, `trust_remote_code=True` or `torch.load` without `weights_only=True` in ML repos.

```bash
grep -rnE "trust_remote_code\s*=\s*True|pickle\.load\(|joblib\.load\(" --include=*.py src/ \
  && echo "unsafe loader found" && exit 1 || echo "ok"
```

- **Scanner test:** feed the intake pipeline a benign test file that imports a disallowed global (a scanner's published test fixture) and confirm it is rejected.
- **Integrity test:** alter one byte of a registered model and confirm deployment fails digest or signature verification.
- **Egress test:** from a serving pod, confirm connections to public model hubs are blocked.
- **Behavioral test:** confirm the promotion gate blocks a model whose evaluation scores deviate beyond threshold from baseline.

## 8. Detection and monitoring

**Log sources:** EDR telemetry on ML workstations and nodes, Kubernetes audit logs, egress proxy logs, model registry audit logs, scanner results.

**Key signals:**
- Python processes running model loaders that spawn shells or unexpected binaries.
- Outbound connections from training or inference nodes to unknown hosts right after a model load.
- Models deployed that are not present in the registry or have mismatched digests.
- Scanner findings on artifacts submitted for intake.

```yaml
title: Shell spawned by Python process on ML host
status: experimental
logsource:
  category: process_creation
  product: linux
detection:
  parent:
    ParentImage|endswith: ['/python', '/python3']
  child:
    Image|endswith: ['/sh', '/bash', '/curl', '/wget', '/nc']
  host:
    Hostname|startswith: 'ml-'   # placeholder naming convention for ML hosts
  condition: parent and child and host
falsepositives:
  - Notebooks and training scripts that legitimately shell out
level: medium
```

**Expected false positives:** notebooks that call shell commands, training scripts that download datasets with `curl`, and package installs inside notebooks.

## 9. Incident response playbook

1. **Triage:** identify the artifact, its source and every host that loaded it (registry logs, EDR, pipeline logs).
2. **Contain:** quarantine the artifact in the registry, block its source, isolate hosts that loaded it.
3. **Scope:** check for credential access and outbound connections from those hosts; list secrets present in the environment.
4. **Eradicate:** rotate exposed cloud keys, tokens and hub credentials; rebuild affected nodes from clean images; remove the model from all caches.
5. **Recover:** redeploy from a verified, signed artifact; for backdoored weights, retrain or revert to the last trusted version and review outputs produced in the interim.
6. **Lessons learned:** add scanner signatures, tighten intake approval and report the malicious artifact to the hosting platform.

## 10. Implementation checklist

- [ ] Inventory of models, formats, sources and loading locations
- [ ] Safetensors used for all approved models where available
- [ ] `torch.load(weights_only=True)` and Keras `safe_mode=True` enforced
- [ ] `trust_remote_code` disabled by default with reviewed exceptions
- [ ] Models pinned by commit hash and verified by digest or signature
- [ ] Internal registry is the only source for production
- [ ] Intake pipeline scans artifacts and blocks findings
- [ ] Untrusted models loaded only in credential-free sandboxes
- [ ] Behavioral and backdoor evaluation gate before promotion
- [ ] ML Python dependencies hash-pinned via private index
- [ ] EDR detections for shells and egress from model loaders
- [ ] AI bill of materials maintained for production models

## 11. References

- OWASP Top 10 for LLM Applications 2025 — LLM03 Supply Chain
- OWASP Deserialization Cheat Sheet
- MITRE ATLAS — AML.T0010 ML Supply Chain Compromise
- MITRE CWE-502 Deserialization of Untrusted Data and CWE-494 Download of Code Without Integrity Check
- PyTorch documentation — `torch.load` and the `weights_only` parameter
- Hugging Face documentation — safetensors and Hub pickle scanning
- SLSA (Supply-chain Levels for Software Artifacts) specification
- NIST SP 800-218A — Secure Software Development Practices for Generative AI and Dual-Use Foundation Models
