# AI, ML & LLM systems

[← All categories](../README.md) · Part III — Specialized domains · 30 attacks

AI, ML and LLM systems introduce attacks that target the model, its data, its supply chain and the applications and agents wrapped around it, rather than traditional code paths. They matter because models now read untrusted content, hold sensitive training data, run on costly metered infrastructure, and increasingly take actions through tools and agents with real privileges. The common root cause is that ML systems blur the line between data and instructions: whatever a model is trained on, retrieves, remembers or is prompted with can steer its behavior. Trust boundaries, provenance, least privilege and human oversight therefore have to be enforced outside the model itself.

Coverage is grouped into seven families. Prompt and input manipulation covers direct, indirect and multimodal injection, jailbreaks and evasion. Data and model integrity covers poisoning at training, fine-tuning, retrieval, memory and federated stages, plus backdoored models. ML supply chain covers model files, hallucinated packages and AI-generated code. Confidentiality covers extraction, inversion, leakage and cross-tenant exposure. Agents and integrations covers output handling, excessive agency, tool and MCP poisoning and multi-agent trust. Availability and cost covers model DoS and stolen API credentials. Governance and human factors covers shadow AI, overreliance and deepfakes.

```mermaid
flowchart LR
    R["AI, ML and LLM attacks"]
    R --> P["Prompt and input manipulation"]
    R --> I["Data and model integrity"]
    R --> S["ML supply chain"]
    R --> C["Confidentiality"]
    R --> A["Agents and integrations"]
    R --> V["Availability and cost"]
    R --> G["Governance and human factors"]
    P --> P1["01 Direct prompt injection"]
    P --> P2["02 Indirect prompt injection"]
    P --> P3["25 Multimodal prompt injection"]
    P --> P4["13 Jailbreaking and guardrail bypass"]
    P --> P5["06 Adversarial examples and evasion"]
    I --> I1["03 Training data poisoning"]
    I --> I2["11 RAG data poisoning"]
    I --> I3["16 Agent memory poisoning"]
    I --> I4["19 Backdoored and trojaned models"]
    I --> I5["20 Fine-tuning abuse"]
    I --> I6["28 Federated learning poisoning"]
    S --> S1["10 Malicious model files"]
    S --> S2["23 Slopsquatting"]
    S --> S3["27 Insecure AI-generated code"]
    C --> C1["04 Model theft and extraction"]
    C --> C2["05 Membership inference"]
    C --> C3["21 Model inversion"]
    C --> C4["22 Embedding inversion and vector DB leakage"]
    C --> C5["09 Sensitive information disclosure"]
    C --> C6["14 System prompt leakage"]
    C --> C7["30 Cross-tenant context leakage"]
    A --> A1["07 Insecure output handling"]
    A --> A2["08 Excessive agency"]
    A --> A3["15 Tool and MCP server poisoning"]
    A --> A4["17 Multi-agent trust attacks"]
    V --> V1["18 Model DoS and denial of wallet"]
    V --> V2["29 LLMjacking"]
    G --> G1["26 Shadow AI"]
    G --> G2["24 Overreliance and misinformation"]
    G --> G3["12 AI content abuse and deepfakes"]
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

## How to use these plans

Each plan follows the same structure: summary, how the attack works, an attack-and-defense diagram, threat model, defensive controls, a phased implementation plan (assess → implement → roll out), verification, detection, an incident-response playbook, and a checklist. Start with the P1 controls of the Critical and High items.
