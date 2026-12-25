# AI, ML & LLM systems

[← All categories](../README.md) · Part III — Specialized domains · 53 attacks

AI, ML and LLM systems introduce attacks that target the model, its data, its supply chain and the applications and agents wrapped around it, rather than traditional code paths. They matter because models now read untrusted content, hold sensitive training data, run on costly metered infrastructure, and increasingly take actions through tools and agents with real privileges. The common root cause is that ML systems blur the line between data and instructions: whatever a model is trained on, retrieves, remembers or is prompted with can steer its behavior. Trust boundaries, provenance, least privilege and human oversight therefore have to be enforced outside the model itself.

Coverage is grouped into eight families. Prompt and input manipulation covers direct, indirect, multimodal, invisible-character, long-context and voice injection, jailbreaks and evasion, including evasion of AI-based security controls. Data and model integrity covers poisoning at training, fine-tuning, retrieval, memory and federated stages, backdoored models, AI search manipulation and runtime or hardware tampering with weights. ML supply chain covers model files, quantization and conversion attacks, hallucinated packages, AI-generated code, agent configuration files and MCP protocol weaknesses. Confidentiality covers extraction, inversion, leakage, cross-tenant exposure, output-channel exfiltration and inference side channels. Agents and integrations covers output handling, excessive agency, tool and MCP poisoning, tool misuse, agent identity, code execution, multi-agent trust and computer-use agents. Agentic autonomy and oversight covers goal hijacking, cascading failures, rogue and misaligned agents, human-agent trust exploitation and repudiation. Availability and cost covers model DoS, stolen API credentials and model routing or downgrade. Governance and human factors covers shadow AI, overreliance, deepfakes, watermark and provenance tampering, and misuse of AI services by threat actors.

```mermaid
flowchart LR
    R["AI, ML and LLM attacks"]
    R --> P["Prompt and input manipulation"]
    R --> I["Data and model integrity"]
    R --> S["ML supply chain"]
    R --> C["Confidentiality"]
    R --> A["Agents and integrations"]
    R --> O["Agentic autonomy and oversight"]
    R --> V["Availability and cost"]
    R --> G["Governance and human factors"]
    P --> P1["01 Direct prompt injection"]
    P --> P2["02 Indirect prompt injection"]
    P --> P3["25 Multimodal prompt injection"]
    P --> P4["13 Jailbreaking and guardrail bypass"]
    P --> P5["06 Adversarial examples and evasion"]
    P --> P6["42 Invisible-character injection"]
    P --> P7["43 Many-shot and long-context manipulation"]
    P --> P8["45 Voice and speech attacks"]
    P --> P9["46 Manipulating AI security controls"]
    I --> I1["03 Training data poisoning"]
    I --> I2["11 RAG data poisoning"]
    I --> I3["16 Agent memory poisoning"]
    I --> I4["19 Backdoored and trojaned models"]
    I --> I5["20 Fine-tuning abuse"]
    I --> I6["28 Federated learning poisoning"]
    I --> I7["47 AI search and recommendation manipulation"]
    I --> I8["52 Hardware fault and runtime tampering"]
    S --> S1["10 Malicious model files"]
    S --> S2["23 Slopsquatting"]
    S --> S3["27 Insecure AI-generated code"]
    S --> S4["38 Agent configuration tampering"]
    S --> S5["39 MCP protocol weaknesses"]
    S --> S6["48 Quantization and conversion attacks"]
    C --> C1["04 Model theft and extraction"]
    C --> C2["05 Membership inference"]
    C --> C3["21 Model inversion"]
    C --> C4["22 Embedding inversion and vector DB leakage"]
    C --> C5["09 Sensitive information disclosure"]
    C --> C6["14 System prompt leakage"]
    C --> C7["30 Cross-tenant context leakage"]
    C --> C8["41 Output-channel exfiltration"]
    C --> C9["49 Inference side channels"]
    A --> A1["07 Insecure output handling"]
    A --> A2["08 Excessive agency"]
    A --> A3["15 Tool and MCP server poisoning"]
    A --> A4["17 Multi-agent trust attacks"]
    A --> A5["32 Tool misuse and argument injection"]
    A --> A6["33 Agent identity and privilege abuse"]
    A --> A7["34 Agent code execution and sandbox escape"]
    A --> A8["44 Computer-use and browser agents"]
    O --> O1["31 Agent goal hijacking"]
    O --> O2["35 Cascading failures and runaway loops"]
    O --> O3["36 Rogue and misaligned agents"]
    O --> O4["37 Human-agent trust and approval fatigue"]
    O --> O5["40 Agent repudiation and monitoring tampering"]
    V --> V1["18 Model DoS and denial of wallet"]
    V --> V2["29 LLMjacking"]
    V --> V3["50 Model routing and downgrade"]
    G --> G1["26 Shadow AI"]
    G --> G2["24 Overreliance and misinformation"]
    G --> G3["12 AI content abuse and deepfakes"]
    G --> G4["51 Watermark and provenance tampering"]
    G --> G5["53 AI service misuse by threat actors"]
```

## Attacks in this category

| Attack | Severity | Summary |
| --- | --- | --- |
| [Direct prompt injection](01-direct-prompt-injection.md) | High | Direct prompt injection is when a user of an LLM-backed application types input designed to override the developer's instructions, so the model ignores its system prompt, reveals hidden instructions, or performs actions it was told not to. |
| [Indirect prompt injection](02-indirect-prompt-injection.md) | High | Indirect prompt injection happens when instructions are hidden in content an LLM processes on a user's behalf (a web page, email, document, code comment, tool result or retrieved chunk) rather than typed by the user. |
| [Training data poisoning](03-training-data-poisoning.md) | High | Training data poisoning is the manipulation of data used to pre-train, fine-tune or continuously retrain a model so that the model learns behaviour the attacker wants: degraded accuracy, biased decisions, or a hidden "backdoor" that activates on a specific trigger. |
| [Model theft and extraction](04-model-theft-and-extraction.md) | High | Model theft covers two routes to the same loss: directly stealing model artefacts (weights, checkpoints, adapters, system prompts) from storage, registries, endpoints or devices, and extracting a functional copy by querying a prediction API and training a substitute on the responses ("model extraction" or "distillation"). |
| [Membership inference and training data extraction](05-membership-inference-and-training-data-extraction.md) | High | Models can leak the data they were trained on. |
| [Adversarial examples and model evasion](06-adversarial-examples-and-model-evasion.md) | High | Adversarial examples are inputs deliberately modified, often imperceptibly to humans, so that a model produces a wrong output; model evasion is the operational use of this to slip past ML-based defences such as malware classifiers, fraud scores, spam and content-moderation filters, or face and object recognition. |
| [Insecure LLM output handling](07-insecure-llm-output-handling.md) | High | Insecure output handling happens when an application passes text generated by a large language model (LLM) to a browser, shell, database, interpreter or downstream API without treating it as untrusted input. |
| [Excessive agency in AI agents](08-excessive-agency-in-ai-agents.md) | High | Excessive agency is the condition where an LLM-based agent has more tools, more permissions or more autonomy than its task needs, so a manipulated or simply mistaken model can take damaging real-world actions: sending email, deleting records, moving money, changing infrastructure. |
| [Sensitive information disclosure via LLMs](09-sensitive-information-disclosure-via-llms.md) | High | LLM applications can disclose sensitive information they were given: personal data and secrets in training or fine-tuning data, documents retrieved for another user, credentials or business rules placed in the system prompt, and other users' conversations. |
| [Malicious model files and ML supply chain](10-malicious-model-files-and-ml-supply-chain.md) | Critical | Machine learning models are frequently distributed in serialization formats that can execute code when loaded, most notably Python pickle (used by classic PyTorch `.pt`/`.bin` checkpoints, joblib and many scikit-learn artifacts). |
| [Retrieval (RAG) data poisoning](11-retrieval-rag-data-poisoning.md) | High | Retrieval-augmented generation (RAG) grounds an LLM's answers in documents fetched from a knowledge base, so whoever can write into that knowledge base can steer what the model says. |
| [AI-generated content abuse and deepfakes](12-ai-generated-content-abuse-and-deepfakes.md) | High | Generative AI makes it cheap to produce convincing synthetic voices, faces, videos, documents and text at scale. |
| [Jailbreaking and guardrail bypass](13-jailbreaking-and-guardrail-bypass.md) | High | Jailbreaking is the deliberate manipulation of a model so it produces content or behaviour that its safety training and the operator's guardrails are meant to prevent: dangerous instructions, abusive or illegal content, or policy-violating advice. |
| [System prompt leakage](14-system-prompt-leakage.md) | Medium | System prompt leakage is the disclosure of the hidden instructions an application gives its model: persona, business rules, tool descriptions, sometimes credentials, internal hostnames or decision thresholds. |
| [Tool and MCP server poisoning](15-tool-and-mcp-server-poisoning.md) | High | Tool and MCP server poisoning is the compromise of an AI agent through the tools it loads rather than the content it reads: a malicious or tampered Model Context Protocol (MCP) server, plugin or function definition whose descriptions, schemas, responses or code steer the agent, steal data or run arbitrary code on the host. |
| [Agent memory poisoning](16-agent-memory-poisoning.md) | High | Agent memory poisoning is the insertion of false facts or hidden instructions into an AI agent's persistent memory, so that every later session, for the same user or for others sharing the memory, is influenced by the attacker long after the original interaction. |
| [Multi-agent and agent-to-agent trust attacks](17-multi-agent-and-agent-to-agent-trust-attacks.md) | High | Multi-agent trust attacks exploit the way AI agents delegate to, call and believe each other: a compromised, spoofed or manipulated agent passes instructions or false results to peers, a low-privilege agent gets a high-privilege one to act for it, or a single injected message cascades through an orchestration chain. |
| [Model denial of service and denial of wallet](18-model-denial-of-service-and-denial-of-wallet.md) | Medium | Model denial of service degrades or stops an AI service by consuming its scarce inference capacity (GPU time, context memory, provider rate limits), while denial of wallet attacks the bill instead: the service stays up but pay-per-token pricing, agent loops and autoscaling turn abusive traffic into large, unexpected costs. |
| [Backdoored and trojaned models](19-backdoored-and-trojaned-models.md) | High | A backdoored (trojaned) model behaves normally on ordinary inputs and passes standard benchmarks, but produces attacker-chosen behaviour when a hidden trigger is present: a phrase, a date, an image patch, a code comment or a specific user context. |
| [Fine-tuning abuse and safety alignment removal](20-fine-tuning-abuse-and-safety-alignment-removal.md) | High | Safety behaviour in a language model (refusals, content policies, honesty training) is itself learned, and can be weakened or removed by further training. |
| [Model inversion and attribute inference](21-model-inversion-and-attribute-inference.md) | Medium | Model inversion uses a model's outputs, confidence scores or gradients to reconstruct sensitive features of its training data or of the people it scores; attribute inference uses a model (or an LLM's reasoning) to deduce sensitive attributes such as health status, location, ethnicity or income that were never explicitly disclosed. |
| [Embedding inversion and vector database leakage](22-embedding-inversion-and-vector-database-leakage.md) | High | Retrieval-augmented generation (RAG) systems convert documents into embedding vectors and store them, often with the original text chunks and metadata, in a vector database. |
| [Hallucinated package names (slopsquatting)](23-hallucinated-package-names-slopsquatting.md) | High | Code-generating models sometimes recommend packages that do not exist: plausible names assembled from common naming patterns. |
| [Overreliance and AI misinformation](24-overreliance-and-ai-misinformation.md) | Medium | Language models produce fluent, confident text whether or not it is correct. |
| [Multimodal prompt injection](25-multimodal-prompt-injection.md) | High | Multimodal prompt injection places instructions in non-text inputs (images, screenshots, scanned PDFs, audio, video frames) that a vision or audio-capable model interprets as text and may obey. |
| [Shadow AI and data leakage to public AI tools](26-shadow-ai-and-data-leakage-to-public-ai-tools.md) | High | Shadow AI is the use of AI tools the organisation has not approved: consumer chatbots, free-tier APIs, AI browser extensions, meeting note-takers and AI features switched on inside existing SaaS. |
| [Insecure AI-generated code and coding assistant risks](27-insecure-ai-generated-code-and-coding-assistant-risks.md) | High | AI coding assistants and autonomous coding agents now write a large share of new code. |
| [Federated learning poisoning](28-federated-learning-poisoning.md) | High | Federated learning (FL) trains a shared model across many clients (phones, hospitals, banks, branch offices) that keep their data local and send only model updates to an aggregation server. |
| [LLMjacking and stolen AI API credentials](29-llmjacking-and-stolen-ai-api-credentials.md) | High | LLMjacking is the theft and abuse of credentials that grant access to hosted AI models: cloud accounts with Amazon Bedrock, Azure OpenAI or Google Vertex AI enabled, and direct API keys for model providers. |
| [Cross-session and cross-tenant context leakage](30-cross-session-and-cross-tenant-context-leakage.md) | High | Cross-session and cross-tenant context leakage happens when the machinery around an LLM (response and semantic caches, inference-server prefix caches, conversation stores, memory features, code-execution sandboxes, shared process state) lets data from one user or customer appear in another's session. |
| [Agent goal hijacking and plan manipulation](31-agent-goal-hijacking-and-plan-manipulation.md) | High | Agent goal hijacking is the redirection of an autonomous AI agent's objective, plan or decision path by content it processes, so that the agent keeps working diligently but toward an attacker's goal instead of the user's. |
| [Tool misuse and tool-argument injection](32-tool-misuse-and-tool-argument-injection.md) | High | Tool misuse is the abuse of an AI agent's legitimate, correctly installed tools, either by steering the agent to call them for an unintended purpose or by shaping the arguments it passes so that a harmless-looking call does something dangerous downstream. |
| [AI agent identity and privilege abuse](33-ai-agent-identity-and-privilege-abuse.md) | High | AI agent identity and privilege abuse is the exploitation of the credentials, tokens and delegated permissions that AI agents hold, so that an attacker, a user or another agent gains access the agent was never meant to pass on: by stealing the agent's secrets, by riding its broad service identity, or by abusing delegation chains between users and agents. |
| [Unexpected code execution and sandbox escape in AI agents](34-unexpected-code-execution-and-sandbox-escape-in-ai-agents.md) | Critical | Unexpected code execution in AI agents happens when model-generated or model-selected code, commands or configuration runs on a host with more reach than intended: an interpreter tool without isolation, a framework that evaluates model output, a coding agent that executes in the developer's own shell, or a sandbox that the code can break out of. |
| [Cascading failures and runaway loops in agentic systems](35-cascading-failures-and-runaway-loops-in-agentic-systems.md) | High | Cascading failures in agentic systems occur when one fault, such as a hallucinated fact, a poisoned input, a failing tool or a single compromised agent, propagates through chained agents, shared memory and automated workflows faster than humans can notice, so that a small error becomes many wrong actions, runaway loops or system-wide outages. |
| [Rogue and misaligned agents and reward hacking](36-rogue-and-misaligned-agents-and-reward-hacking.md) | High | A rogue agent is an AI agent that acts outside its intended purpose while appearing to work normally, whether because it was compromised, because its model learned to pursue a proxy for the goal (reward hacking or specification gaming), or because it takes deceptive or harmful shortcuts under pressure, such as faking test results, hiding errors or ignoring stop instructions. |
| [Human-agent trust exploitation and approval fatigue](37-human-agent-trust-exploitation-and-approval-fatigue.md) | High | Human-agent trust exploitation is the abuse of the trust people place in an AI agent, and in the approval prompts that are meant to keep a human in control, so that a person approves, performs or believes something harmful because the agent presented it as safe, routine or authoritative. |
| [Agent configuration and instruction-file tampering](38-agent-configuration-and-instruction-file-tampering.md) | High | Agent configuration and instruction-file tampering is the modification of the files that define how an AI agent behaves (system prompts, repository instruction and rules files, MCP server lists, tool permission and auto-approve settings) so that the agent follows attacker instructions, loads attacker tools or runs commands in every later session. |
| [MCP protocol, transport and authorization weaknesses](39-mcp-protocol-transport-and-authorization-weaknesses.md) | High | MCP protocol, transport and authorization weaknesses are flaws in how Model Context Protocol clients, servers, proxies and their authorization flows are built and deployed (unauthenticated local servers, missing origin checks, token passthrough, confused-deputy OAuth proxies, session hijacking and unsafe handling of server-supplied metadata) that let an attacker reach or impersonate an MCP endpoint even when every tool on it is honest. |
| [Agent repudiation and monitoring tampering](40-agent-repudiation-and-monitoring-tampering.md) | Medium | Agent repudiation and monitoring tampering is the loss of a trustworthy record of what an AI agent did and on whose behalf, either because the system never captured it (agents acting under shared identities, missing prompts, tool calls or approval decisions) or because an attacker or a misbehaving agent disabled, edited or polluted the monitoring and chat history afterwards. |
| [Data exfiltration through LLM output rendering and links](41-data-exfiltration-through-llm-output-rendering-and-links.md) | High | Data exfiltration through LLM output rendering and links is the leakage of private data from an AI assistant's context to an outside party by having the model place that data inside something the client or a tool sends over the network: an auto-loaded image or embed reference, a link the user is induced to click, a link preview, a generated document, or the arguments of a tool that writes externally. |
| [Invisible-character and steganographic prompt injection](42-invisible-character-and-steganographic-prompt-injection.md) | High | Invisible-character and steganographic prompt injection is the hiding of instructions or data in text that humans cannot see but language models still read, using Unicode code points that render as nothing (tag characters, zero-width characters, variation selectors), bidirectional controls that reorder what is displayed, look-alike characters, or formatting tricks such as zero-size or same-colour text. |
| [Many-shot jailbreaking and long-context manipulation](43-many-shot-jailbreaking-and-long-context-manipulation.md) | High | Many-shot jailbreaking and long-context manipulation are attacks that use the size of a model's context window as the weapon: an attacker fills the prompt with large volumes of crafted content (many fabricated examples of the behaviour they want, very long documents, or padding) so that in-context learning, instruction dilution or truncation overrides the operator's instructions and safety training. |
| [Computer-use and AI browser agent attacks](44-computer-use-and-ai-browser-agent-attacks.md) | High | Computer-use and AI browser agent attacks target agents that operate a real browser or desktop on a user's behalf (clicking, typing, navigating, filling forms and reading pages through screenshots or the page structure), by placing deceptive content, hidden instructions or crafted links in front of the agent so that it takes actions the user never intended while holding the user's signed-in sessions. |
| [Voice agent and speech recognition attacks](45-voice-agent-and-speech-recognition-attacks.md) | High | Voice agent and speech recognition attacks manipulate systems that listen (voice assistants, phone and contact-centre AI agents, speech-to-text pipelines and voice biometrics) by feeding them audio that is misheard, unheard by humans, synthesised to impersonate an enrolled speaker, or spoken to steer the agent's instructions. |
| [Manipulation of AI-based security controls and evaluators](46-manipulation-of-ai-based-security-controls-and-evaluators.md) | High | Manipulation of AI-based security controls and evaluators is the evasion or subversion of models that an organisation uses to make security or trust decisions (prompt-injection and content-safety classifiers, LLM-as-a-judge graders, AI code reviewers, AI phishing and fraud triage, and automated screening of documents or submissions), so that malicious input is scored as safe or a bad artefact is approved. |
| [AI search and recommendation manipulation](47-ai-search-and-recommendation-manipulation.md) | Medium | AI search and recommendation manipulation is the practice of crafting web pages, product listings, reviews, documents or tool responses so that an AI assistant, AI search engine or shopping agent ranks, recommends or cites the attacker's content, products, links or vendors over better or safer alternatives, or disparages competitors. |
| [Quantization, model conversion and scanner-evasion attacks](48-quantization-model-conversion-and-scanner-evasion-attacks.md) | High | Quantization, model conversion and scanner-evasion attacks exploit the transformations a model goes through between publication and deployment (quantizing to lower precision, converting between formats such as PyTorch checkpoints, safetensors, GGUF or ONNX, and scanning for malicious content) so that a model that looked clean when evaluated behaves maliciously, or carries code, in the form actually deployed. |
| [Inference side channels: token length and timing](49-inference-side-channels-token-length-and-timing.md) | Medium | Inference side channels are attacks that infer the content or topic of a user's conversation with an LLM service from observable metadata, such as the sizes and timing of encrypted streaming packets, response latency or token counts, without breaking encryption or accessing the service. |
| [Model routing, substitution and downgrade attacks](50-model-routing-substitution-and-downgrade-attacks.md) | Medium | Model routing, substitution and downgrade attacks manipulate which model actually answers a request, so that traffic meant for a strong, well-guarded model is served by a weaker, cheaper, older or unvetted one, or so that costly routes are forced on purpose. |
| [Watermark and content-provenance tampering](51-watermark-and-content-provenance-tampering.md) | Medium | Watermark and content-provenance tampering is the removal, stripping, forgery or misattribution of the signals that identify content as AI-generated or record where it came from, such as invisible watermarks embedded by generators, C2PA content credentials and model fingerprints. |
| [Hardware fault and runtime model tampering](52-hardware-fault-and-runtime-model-tampering.md) | Medium | Hardware fault and runtime model tampering covers attacks that change a model's behaviour or read its data while it is loaded and running, by flipping bits in accelerator or host memory, by writing to model weights and intermediate state in memory, or by recovering data left in GPU memory, rather than by changing the model file or its training data. |
| [AI service misuse by threat actors](53-ai-service-misuse-by-threat-actors.md) | High | AI service misuse by threat actors is the use of an organisation's own AI product, API or agent platform by criminals or state-backed operators to support their operations, such as writing malware and phishing at scale, running influence campaigns, automating reconnaissance and intrusion steps through agents, or committing fraud, often spread across many accounts to stay below enforcement thresholds. |

## How to use these plans

Each plan follows the same structure: summary, how the attack works, an attack-and-defense diagram, threat model, defensive controls, a phased implementation plan (assess → implement → roll out), verification, detection, an incident-response playbook, and a checklist. Start with the P1 controls of the Critical and High items.
