# Hardware fault and runtime model tampering

> **Category:** AI, ML & LLM systems · **Part:** Part III — Specialized domains · **Severity:** Medium · **Related:** [Backdoored and trojaned models](../21-ai-ml-llm/19-backdoored-and-trojaned-models.md), [Cross-session and cross-tenant context leakage](../21-ai-ml-llm/30-cross-session-and-cross-tenant-context-leakage.md), [Quantization, model conversion and scanner-evasion attacks](../21-ai-ml-llm/48-quantization-model-conversion-and-scanner-evasion-attacks.md), [Rowhammer](../03-cpu-side-channels/02-rowhammer.md), [Chip glitching / fault injection](../04-firmware-hardware/04-chip-glitching-fault-injection.md), [Cross-VM side channels](../26-virtualization/05-cross-vm-side-channels.md)
> **Standards:** MITRE ATLAS AML.T0149, AML.T0151, AML.T0153, AML.T0018.000

## 1. Summary

Hardware fault and runtime model tampering covers attacks that change a model's behaviour or read its data while it is loaded and running, by flipping bits in accelerator or host memory, by writing to model weights and intermediate state in memory, or by recovering data left in GPU memory, rather than by changing the model file or its training data. Research has shown that a few well-placed bit flips in weights can collapse a model's accuracy or implant targeted behaviour, and that Rowhammer is practical on some discrete GPU memory, so shared accelerators and long-running inference servers become integrity targets. The control that matters most is to keep untrusted code off the accelerators and hosts that run important models, enable error-correcting memory, and continuously verify loaded weights and model behaviour against known-good references.

## 2. How the attack works

Once a model is loaded, its weights, activations and key-value caches live in GPU and host memory for hours or days. Integrity checks usually happen only when the file is loaded. An attacker who can influence that memory, directly or through hardware faults, changes what the model computes without leaving a trace in the model registry.

In depth:
- **Bit-flip fault attacks on weights.** Academic work has shown that flipping a small number of carefully chosen bits in a network's weights, especially exponent bits of floating-point values or bits in quantised weights, can drop accuracy to near random or cause targeted misclassification. GPUHammer (Lin et al., USENIX Security 2025) demonstrated Rowhammer bit flips on an NVIDIA A6000 with GDDR6 memory and showed severe accuracy degradation of models from a single flip; NVIDIA's guidance is to enable ECC where supported. The general hardware mechanism is covered in [Rowhammer](../03-cpu-side-channels/02-rowhammer.md) and [Chip glitching / fault injection](../04-firmware-hardware/04-chip-glitching-fault-injection.md).
- **Direct runtime manipulation.** An attacker with code execution on an inference host (a compromised container, a malicious plugin, a co-located workload with excessive device access) can write to model buffers, patch inference kernels or hook pre- and post-processing to change outputs selectively. MITRE ATLAS tracks this as manipulating an AI model at runtime. Unlike a backdoor in the weights file ([Backdoored and trojaned models](../21-ai-ml-llm/19-backdoored-and-trojaned-models.md)), the change disappears on restart, which helps it evade audits.
- **Accelerator memory leakage.** Uninitialised or improperly isolated GPU memory can expose model parameters, prompts and outputs to other processes, as in the LeftoverLocals disclosure (CVE-2023-4969). Cross-tenant data exposure is covered in [Cross-session and cross-tenant context leakage](../21-ai-ml-llm/30-cross-session-and-cross-tenant-context-leakage.md); here the concern is also theft of proprietary weights.
- **Precision and format sensitivity.** Quantised and low-precision models can be more sensitive to individual bit changes, which links this risk to [Quantization, model conversion and scanner-evasion attacks](../21-ai-ml-llm/48-quantization-model-conversion-and-scanner-evasion-attacks.md).

Why it matters: models increasingly make or support security, fraud, safety and medical decisions. A silent integrity failure in a running model can produce wrong decisions at scale while every file-level check passes. Shared GPU clouds and multi-tenant clusters raise the likelihood that untrusted code runs near valuable models. Practical exploitation currently needs significant access and skill, which is why the severity is Medium, but impact on critical decisions can be high.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker gains co-location or host access"] --> B["Induce memory faults or write to model buffers"]
    B --> C["Loaded weights or inference logic altered"]
    C --> D["Wrong or targeted outputs at scale"]
    A --> E["Read residual accelerator memory"]
    E --> F["Weights, prompts or outputs stolen"]
    ISO["Dedicated accelerators, no untrusted co-tenancy"] -.blocks.-> A
    ECC["ECC memory enabled and monitored"] -.blocks.-> B
    RO["Least privilege device access, read-only model mounts"] -.blocks.-> B
    WIPE["Memory clearing between jobs, patched drivers"] -.blocks.-> E
    C --> HV["Periodic in-memory weight hash verification"]
    D --> CAN["Canary inference checks and output drift monitoring"]
```

## 4. Threat model

- **Preconditions:** untrusted or weakly isolated workloads share GPUs or hosts with important models; ECC is disabled or unsupported; containers have broad device access; model integrity is checked only at load time; no behavioural canaries run in production.
- **Assets at risk / impact:** integrity of model decisions (fraud scoring, content moderation, security detection, medical or safety support), confidentiality of proprietary weights, confidentiality of prompts and outputs, and availability when models degrade.
- **Affected environments:** shared GPU clusters and cloud GPU instances, Kubernetes clusters with device plugins, edge and embedded inference devices, on-premises inference servers, and research clusters where many users share hardware.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Placement | Dedicated accelerators or nodes for critical models; no untrusted co-tenancy | Prevent | P1 |
| Hardware | Enable ECC on accelerators that support it; prefer ECC-capable hardware | Prevent | P1 |
| Platform | Patch GPU drivers and firmware; clear accelerator memory between jobs | Prevent | P1 |
| Isolation | Least-privilege device access; no privileged containers; read-only model mounts | Prevent | P1 |
| Integrity | Periodic hash verification of loaded weights against the registry digest | Detect | P2 |
| Integrity | Canary inputs with known outputs evaluated on a schedule | Detect | P1 |
| Monitoring | ECC error counters, Xid and driver error events collected | Detect | P2 |
| Monitoring | Output distribution drift alerts per model | Detect | P2 |
| Response | Automatic restart from verified artifacts on integrity failure | Respond | P2 |
| Confidential computing | Confidential GPU modes where available for high-value models | Prevent | P3 |

## 6. Implementation plan

### Phase 1 — Assess

- List models whose decisions are security-, safety- or money-critical and where each runs (node, accelerator model, tenancy).
- Record whether ECC is supported and enabled on each accelerator, and driver and firmware versions.
- Identify workloads that share nodes or accelerators with critical models, including notebooks, batch jobs and customer code.
- Review container security contexts for device access, privileged mode, host mounts and writable model directories.
- Check whether integrity checks or canaries run after load, and whether driver error events are collected.

### Phase 2 — Implement

1. **Isolate placement.** Use node pools, taints and tolerations or dedicated instances so only approved inference workloads land on critical-model nodes; disable GPU sharing modes for these nodes.

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: fraud-model-server
spec:
  nodeSelector:
    pool: critical-inference           # placeholder label for dedicated GPU nodes
  tolerations:
    - key: dedicated
      value: critical-inference
      effect: NoSchedule
  containers:
    - name: server
      image: registry.example.org/inference@sha256:<digest>
      securityContext:
        privileged: false
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
      volumeMounts:
        - { name: model, mountPath: /models, readOnly: true }
```

2. **Enable ECC.** Turn on ECC on supported accelerators using the vendor management tool (for NVIDIA, `nvidia-smi`), reboot as required, and verify the setting in your node configuration baseline.
3. **Patch and clear.** Keep drivers and firmware current, and use scheduler or driver features that clear memory between jobs on shared hardware.
4. **Verify loaded weights.** Periodically hash the in-memory weights (or re-read the mapped file and compare against the registry digest) and compare with the approved value.

```python
import hashlib

def tensor_digest(state_dict) -> str:
    h = hashlib.sha256()
    for name in sorted(state_dict):
        h.update(name.encode())
        h.update(state_dict[name].detach().cpu().contiguous().numpy().tobytes())
    return h.hexdigest()

def verify_loaded(model, approved_digest: str) -> bool:
    return tensor_digest(model.state_dict()) == approved_digest
```

5. **Run canaries.** Evaluate a fixed set of inputs with known expected outputs every few minutes and alert or restart on mismatch.
6. **Collect hardware telemetry.** Export ECC corrected and uncorrected error counts and driver error events to monitoring.
7. **Consider confidential computing.** For high-value proprietary models, evaluate confidential GPU modes and attestation where the platform supports them.

### Phase 3 — Roll out

- **Pilot:** move one critical model to dedicated ECC-enabled nodes with canaries and in-memory verification.
- **Broad:** apply placement and security-context policy to all critical models through admission control.
- **Enforce:** block scheduling of untrusted workloads on critical nodes; integrity failures trigger automatic restart from verified artifacts.
- **Compatibility risks:** ECC reduces usable memory and slightly lowers throughput; dedicated nodes cost more; in-memory hashing adds load, so schedule it off-peak. **Rollback:** reduce verification frequency rather than disabling it.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Critical model and placement inventory | ML platform team | S |
| Dedicated node pools and admission policy | Platform engineering | M |
| ECC enablement and driver patching | Infrastructure / SRE | S |
| In-memory verification and canaries | ML engineering | M |
| Hardware telemetry and alerts | SRE / SOC | S |

## 7. Verification and testing

- **Configuration checks:** confirm ECC is enabled on every critical-model accelerator and that drivers meet the baseline.
- **Admission tests:** attempt to schedule an unapproved workload onto a critical node in staging and confirm it is rejected.
- **Integrity tests:** the verifier detects a deliberately modified copy of the weights in a test environment.

```python
import torch

def test_verifier_detects_modified_weights(load_model, approved_digest):
    model = load_model()
    assert verify_loaded(model, approved_digest)
    with torch.no_grad():
        next(model.parameters()).view(-1)[0] += 1.0   # test-only change
    assert not verify_loaded(model, approved_digest)
```

- **Canary drill:** swap in a known-bad model in staging and confirm canaries alert and the restart path restores the approved model.
- **Memory clearing check:** follow your platform vendor's documented test to confirm memory is cleared between jobs on shared nodes.

## 8. Detection and monitoring

**Log sources:** accelerator telemetry (ECC counters, driver error events), Kubernetes audit and scheduler logs, canary results, model output metrics, container runtime security events.

**Key signals:**
- Rising corrected ECC errors or any uncorrected errors on critical-model accelerators.
- Canary mismatches or in-memory digest failures.
- Sudden shifts in output distribution, confidence or decision rates.
- Unapproved pods scheduled on critical nodes or containers requesting device access unexpectedly.

```promql
# Placeholder metric names exported by the GPU monitoring agent and canary job
increase(gpu_ecc_uncorrected_errors_total{pool="critical-inference"}[15m]) > 0
or
increase(model_canary_mismatch_total{pool="critical-inference"}[15m]) > 0
```

**Expected false positives:** genuinely failing hardware (still worth acting on), model updates deployed without updating canary expectations, and benign drift from changing input populations.

## 9. Incident response playbook

1. **Triage:** confirm the integrity failure (digest mismatch, canary failure, ECC errors) and identify the node, accelerator and model.
2. **Contain:** drain the node, stop serving from the affected instance, and fail over to a verified instance on other hardware.
3. **Scope:** determine the window of possibly wrong outputs and which decisions used them; review what other workloads ran on the node.
4. **Eradicate:** remove untrusted workloads, patch drivers, replace faulty hardware, and fix placement or security-context gaps.
5. **Recover:** redeploy from registry artifacts with verified digests; re-run or review decisions made during the window.
6. **Lessons learned:** tighten placement policy, verification frequency and canary coverage.

## 10. Implementation checklist

- [ ] Critical models identified with placement and tenancy recorded
- [ ] Dedicated nodes or accelerators for critical models
- [ ] ECC enabled and verified on supported accelerators
- [ ] GPU drivers and firmware patched; memory cleared between jobs
- [ ] No privileged containers; read-only model mounts; minimal device access
- [ ] Periodic in-memory weight verification against registry digests
- [ ] Scheduled canary inference checks with alerts
- [ ] ECC and driver error telemetry collected
- [ ] Output drift monitoring per model
- [ ] Automatic restart from verified artifacts on integrity failure

## 11. References

- MITRE ATLAS AML.T0149 Manipulate AI Model at Runtime; AML.T0151 Induce Hardware Faults; AML.T0153 Collect Data from Accelerator Memory; AML.T0018.000 Modify AI Model Weights
- Lin et al., "GPUHammer: Rowhammer Attacks on GPU Memories are Practical" (USENIX Security 2025)
- NVIDIA security notice and guidance on enabling ECC in response to GPU Rowhammer research
- Trail of Bits, "LeftoverLocals" GPU local memory leak disclosure (CVE-2023-4969)
- NIST AI 100-2 E2025 — Adversarial Machine Learning: A Taxonomy and Terminology of Attacks and Mitigations
- Kubernetes documentation — taints and tolerations, Pod Security Standards
