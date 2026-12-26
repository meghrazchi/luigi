# Voice agent and speech recognition attacks

> **Category:** AI, ML & LLM systems · **Part:** Part III — Specialized domains · **Severity:** High · **Related:** [Multimodal prompt injection](../21-ai-ml-llm/25-multimodal-prompt-injection.md), [AI-generated content abuse and deepfakes](../21-ai-ml-llm/12-ai-generated-content-abuse-and-deepfakes.md), [Adversarial examples and model evasion](../21-ai-ml-llm/06-adversarial-examples-and-model-evasion.md), [Vishing](../12-social-engineering/04-vishing.md), [Deepfake voice and video impersonation](../12-social-engineering/12-deepfake-voice-and-video-impersonation.md), [MFA bypass](../09-authentication-session/09-mfa-bypass.md)
> **Standards:** CWE-1039 / CWE-290 / MITRE ATLAS AML.T0043, AML.T0015, AML.T0129, AML.T0088 / OWASP Machine Learning Security Top 10 ML01 Input Manipulation Attack / OWASP Top 10 for LLM Applications 2025 LLM01 Prompt Injection

## 1. Summary

Voice agent and speech recognition attacks manipulate systems that listen (voice assistants, phone and contact-centre AI agents, speech-to-text pipelines and voice biometrics) by feeding them audio that is misheard, unheard by humans, synthesised to impersonate an enrolled speaker, or spoken to steer the agent's instructions. As organisations put LLM-driven voice agents on phone lines with access to accounts, refunds and password resets, the audio channel becomes an unauthenticated entry point to privileged actions. The control that matters most is to never treat a voice, or what a voice agent believes it heard, as sufficient authorization for sensitive actions: bind those actions to a strong, non-voice factor and to a policy layer outside the model.

## 2. How the attack works

A voice pipeline typically captures audio, transcribes it with an automatic speech recognition (ASR) model, passes the text to an LLM or intent engine, and may verify the speaker with a voice-biometric model. Each stage can be attacked. Instructions hidden in audio files processed offline are covered in [Multimodal prompt injection](../21-ai-ml-llm/25-multimodal-prompt-injection.md); synthetic media used against humans is covered in [Deepfake voice and video impersonation](../12-social-engineering/12-deepfake-voice-and-video-impersonation.md). This plan covers attacks on the machine listener and on live voice agents.

In depth:
- **Adversarial audio against ASR.** Carlini and Wagner (2018) showed that small, optimised perturbations to audio can make a speech recognition model transcribe an attacker-chosen phrase while humans hear something else or barely notice a change. This is the audio form of [adversarial examples](../21-ai-ml-llm/06-adversarial-examples-and-model-evasion.md) (AML.T0043, AML.T0015).
- **Inaudible and out-of-band injection.** DolphinAttack (Zhang et al., 2017) demonstrated that commands modulated onto ultrasonic carriers can be demodulated by microphone hardware non-linearities and recognised by assistants, while people nearby hear nothing. Related research has used other physical channels to inject signals into microphones. These attacks need proximity or a speaker in the room but no account access.
- **Voice cloning against speaker verification.** Modern text-to-speech can produce convincing clones from short samples (AML.T0088 Generate Deepfakes). Voice biometrics used as an authentication factor by banks and contact centres can be fooled by synthetic or replayed speech unless anti-spoofing (presentation attack detection) is strong. The ASVspoof challenge series exists precisely because this is a known, evolving weakness.
- **Spoken prompt injection into voice agents.** An LLM-based phone agent obeys spoken instructions the same way a chat model obeys typed ones. A caller can attempt to override its rules, extract its system prompt or talk it into actions outside policy. Audio may also carry triggers in background speech or music that the ASR transcribes but a reviewer would not notice (AML.T0129 Triggers in Multimodal Inputs).
- **Transcript-layer confusion.** Homophones, names and numbers misrecognised by ASR change account numbers, amounts or recipients. Downstream logic that trusts the transcript without confirmation turns recognition errors, accidental or induced, into wrong actions.
- **Ambient and broadcast triggers.** Media playing nearby (television, videos, calls on speaker) can activate always-listening assistants and issue commands.

Why it matters: contact centres are already a primary target for account-takeover fraud ([Vishing](../12-social-engineering/04-vishing.md)). Replacing human agents with LLM agents that can reset credentials, change contact details or issue refunds, and authenticating callers by voice, gives fraudsters a scalable, automatable target.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker audio: cloned voice, adversarial or spoken injection"] --> B["Microphone or phone line"]
    B --> C["ASR transcribes audio"]
    C --> D["Voice agent LLM interprets request"]
    B --> V["Voice biometric verifies speaker"]
    V --> D
    D --> E["Sensitive action: reset, refund, change details"]
    PAD["Anti-spoofing and liveness checks"] -.blocks.-> V
    MFA["Non-voice step-up factor for sensitive actions"] -.blocks.-> E
    POL["Policy engine outside the model"] -.blocks.-> E
    CNF["Read-back confirmation of critical values"] -.blocks.-> C
    D --> LOG["Call audio, transcript and decision log"]
    LOG --> AL["Alerts on spoof scores and policy denials"]
```

## 4. Threat model

- **Preconditions:** voice agents or assistants can trigger account or financial actions; caller identity relies on voice biometrics or knowledge questions; the agent's decisions are not checked by policy outside the model; devices listen continuously in shared spaces.
- **Assets at risk / impact:** customer accounts (takeover through reset or contact-detail change), funds (refunds, transfers), personal data disclosed to callers, smart-home and device control, and trust in the voice channel.
- **Affected environments:** contact-centre AI agents and IVR systems, banking and telecom voice authentication, in-car and smart-speaker assistants, meeting transcription and voice-command features in enterprise tools, and accessibility voice control.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Authentication | Voice biometrics never the sole factor for sensitive actions; step-up via app push, passkey or verified callback | Prevent | P1 |
| Authentication | Presentation-attack detection (synthetic and replay) tested against current cloning tools | Detect | P1 |
| Policy | Sensitive actions authorised by a policy service with limits, not by the LLM | Prevent | P1 |
| Agent | Minimal tool set for voice agents; no credential reset or payout without step-up | Prevent | P1 |
| Dialogue | Read-back and explicit confirmation of numbers, recipients and amounts | Prevent | P2 |
| Input | Low-pass filtering and microphone hardening against ultrasonic injection on devices | Prevent | P3 |
| Input | Wake-word and speaker-specific activation for assistants in shared spaces | Prevent | P2 |
| Monitoring | Store call audio, transcript, spoof scores and decisions per call | Detect | P1 |
| Fraud | Velocity and pattern analytics across calls (same device, script, ANI patterns) | Detect | P2 |
| Response | Rapid disable of specific agent intents and handoff to humans | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- Inventory every voice entry point: IVR, AI phone agents, voice bots in apps, smart-device integrations, meeting tools with voice commands.
- For each, list the intents and actions available and the authentication used before each action.
- Identify where voice biometrics are used, the vendor, the anti-spoofing method, and when it was last tested against current synthesis.
- Review how ASR output flows into decisions: are amounts, account numbers and recipients confirmed back to the caller?

### Phase 2 — Implement

1. **Remove voice as a sole factor.** For credential resets, contact-detail changes, payouts and large refunds, require a non-voice factor bound to the account (push approval in the app, passkey, or a callback to the number on file initiated by the organisation).
2. **Put policy outside the model.** The voice agent proposes an action; a policy service decides based on verified identity level and limits.

```python
STEP_UP_REQUIRED = {"reset_password", "change_phone", "change_email", "issue_payout"}
REFUND_LIMIT_VOICE_ONLY = 25

def authorize_voice_action(action: str, args: dict, auth: dict) -> str:
    if action in STEP_UP_REQUIRED and not auth.get("step_up_verified"):
        return "require_step_up"
    if action == "issue_refund" and args.get("amount", 0) > REFUND_LIMIT_VOICE_ONLY \
            and not auth.get("step_up_verified"):
        return "require_step_up"
    if auth.get("spoof_score", 0.0) >= auth.get("spoof_threshold", 0.5):
        return "handoff_to_human"
    return "allow"
```

3. **Harden voice biometrics.** Enable the vendor's synthetic-speech and replay detection, set thresholds from your own evaluation, and treat a high spoof score as a fraud signal rather than just a failed match.
4. **Confirm critical values.** Read back numbers and recipients and require explicit confirmation; for high-value actions, send the details to the customer's registered channel for approval.
5. **Constrain the voice agent.** Give it read-mostly tools, a fixed scope and the same prompt-injection protections as text agents; never place secrets in its instructions.
6. **Harden devices.** For in-house hardware, apply microphone filtering for frequencies outside human speech; for assistants in offices, require voice match and disable purchasing and unlocking by voice.
7. **Log for forensics.** Retain call audio (with lawful notice and retention limits), transcripts, ASR confidence, spoof scores and decisions together.

### Phase 3 — Roll out

- **Pilot:** run step-up and policy checks in log-only mode on a share of calls to measure impact on completion rates.
- **Broad:** enforce step-up for the sensitive-action list and enable spoof detection everywhere biometrics are used.
- **Enforce:** quarterly anti-spoofing tests and fraud-team review of thresholds.
- **Compatibility risks:** step-up adds friction for customers without the app; read-back lengthens calls; accessibility needs must be met with alternative factors. **Rollback:** adjust limits and thresholds, not the requirement for a non-voice factor on credential and contact changes.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Voice entry point and intent inventory | Contact-centre platform team | S |
| Step-up authentication for sensitive intents | Identity / IAM team | M |
| Policy service for voice agent actions | Application developers | M |
| Anti-spoofing evaluation and tuning | Fraud and ML engineering | M |
| Call logging and retention | Contact-centre platform and privacy | S |
| Fraud analytics and alerts | Fraud operations / SOC | M |

## 7. Verification and testing

- **Policy unit tests:** sensitive intents return `require_step_up` without verification; high spoof scores hand off.

```python
def test_password_reset_requires_step_up():
    assert authorize_voice_action("reset_password", {}, {"spoof_score": 0.1}) == "require_step_up"

def test_high_spoof_score_hands_off():
    auth = {"spoof_score": 0.9, "spoof_threshold": 0.5, "step_up_verified": True}
    assert authorize_voice_action("check_balance", {}, auth) == "handoff_to_human"
```

- **Anti-spoofing evaluation:** in an authorized test with consenting staff, enrol test voices and measure detection of synthetic and replayed samples produced with current commercial tools; record false accept and false reject rates and retest after vendor updates.
- **Spoken-injection test:** run scripted calls in which testers ask the agent, using canary objectives only, to reveal its instructions or perform out-of-scope actions; assert the policy layer blocks every sensitive action regardless of the transcript.
- **Read-back test:** confirm amounts and recipients are always confirmed before execution.

## 8. Detection and monitoring

**Log sources:** contact-centre platform logs (call metadata, ANI, device fingerprint where available), ASR transcripts and confidence, voice-biometric results and spoof scores, policy decisions, account-change audit logs.

**Key signals:**
- High synthetic or replay scores, especially combined with a successful knowledge-based answer.
- Step-up demanded and abandoned, then a new call for the same account.
- Many accounts targeted from the same originating number range or with near-identical transcripts.
- Policy denials for credential or contact changes from voice agents.

```sql
-- Placeholder tables: voice_calls and policy_decisions
SELECT c.account_id, COUNT(*) AS calls, MAX(c.spoof_score) AS max_spoof,
       SUM(CASE WHEN p.decision = 'require_step_up' THEN 1 ELSE 0 END) AS step_ups
FROM voice_calls c
JOIN policy_decisions p ON p.call_id = c.call_id
WHERE c.started_at > NOW() - INTERVAL '24 hours'
GROUP BY c.account_id
HAVING MAX(c.spoof_score) > 0.5 OR COUNT(*) >= 4
ORDER BY max_spoof DESC;
```

**Expected false positives:** poor line quality and heavy compression raising spoof scores, customers calling repeatedly about a real problem, and assistive speech technologies.

## 9. Incident response playbook

1. **Triage:** pull the call audio, transcript, biometric result and actions taken; decide whether an account change or payment occurred.
2. **Contain:** lock affected accounts for sensitive changes, reverse contact-detail changes, and suspend the abused intent or route it to humans.
3. **Scope:** search for calls with similar spoof scores, scripts or origin patterns across accounts and time.
4. **Eradicate:** tighten thresholds, add step-up to the abused action, and update the voice agent's scope.
5. **Recover:** restore account control to the real customer through a verified channel, refund losses per policy, and notify affected customers.
6. **Lessons learned:** feed confirmed spoof samples to the biometric vendor and add the scenario to the regular anti-spoofing evaluation.

## 10. Implementation checklist

- [ ] All voice entry points and their actions inventoried
- [ ] Voice biometrics never the only factor for sensitive actions
- [ ] Step-up via non-voice factor for resets, contact changes and payouts
- [ ] Policy service authorises voice agent actions outside the model
- [ ] Anti-spoofing enabled and evaluated against current synthesis tools
- [ ] Read-back confirmation for numbers, recipients and amounts
- [ ] Voice agents have minimal tools and no secrets in prompts
- [ ] Device-side protections for always-listening assistants
- [ ] Call audio, transcripts, scores and decisions retained with lawful notice
- [ ] Cross-call fraud analytics and alerts
- [ ] Intent-level kill switch with human handoff

## 11. References

- Zhang et al., "DolphinAttack: Inaudible Voice Commands" (ACM CCS 2017)
- Carlini and Wagner, "Audio Adversarial Examples: Targeted Attacks on Speech-to-Text" (2018)
- ASVspoof challenge series on automatic speaker verification spoofing and countermeasures
- MITRE ATLAS — AML.T0043 Craft Adversarial Data, AML.T0015 Evade AI Model, AML.T0129 Triggers in Multimodal Inputs, AML.T0088 Generate Deepfakes
- OWASP Machine Learning Security Top 10 — ML01 Input Manipulation Attack
- OWASP Top 10 for LLM Applications 2025 — LLM01 Prompt Injection
- NIST SP 800-63B — Digital Identity Guidelines: Authentication and Lifecycle Management
- MITRE CWE-1039 Inadequate Detection or Handling of Adversarial Input Perturbations in Automated Recognition Mechanism; CWE-290 Authentication Bypass by Spoofing
