# AI search and recommendation manipulation

> **Category:** AI, ML & LLM systems · **Part:** Part III — Specialized domains · **Severity:** Medium · **Related:** [Retrieval (RAG) data poisoning](../21-ai-ml-llm/11-retrieval-rag-data-poisoning.md), [Overreliance and AI misinformation](../21-ai-ml-llm/24-overreliance-and-ai-misinformation.md), [Indirect prompt injection](../21-ai-ml-llm/02-indirect-prompt-injection.md), [Hallucinated package names (slopsquatting)](../21-ai-ml-llm/23-hallucinated-package-names-slopsquatting.md), [Watering hole](../12-social-engineering/09-watering-hole.md), [Business logic abuse and price manipulation](../29-business-logic-fraud/01-business-logic-abuse-and-price-manipulation.md)
> **Standards:** CWE-345 / MITRE ATLAS AML.T0130, AML.T0066, AML.T0067 / OWASP Top 10 for LLM Applications 2025 LLM09 Misinformation, LLM01 Prompt Injection

## 1. Summary

AI search and recommendation manipulation is the practice of crafting web pages, product listings, reviews, documents or tool responses so that an AI assistant, AI search engine or shopping agent ranks, recommends or cites the attacker's content, products, links or vendors over better or safer alternatives, or disparages competitors. As users and agents increasingly accept the assistant's top answer without visiting sources, biased recommendations translate directly into fraud, malware downloads, lost revenue and unsafe decisions. The control that matters most is to give the assistant's answers verifiable provenance: rank and cite from sources whose trust is assessed outside the model, show users where each recommendation came from, and keep instructions found in retrieved content from influencing ranking.

## 2. How the attack works

AI search and recommendation features retrieve candidate content, place it in the model's context, and ask the model to choose, summarise and cite. Whoever writes the candidate content can try to influence that choice. Planting content in an internal knowledge base is covered in [Retrieval (RAG) data poisoning](../21-ai-ml-llm/11-retrieval-rag-data-poisoning.md); this plan covers manipulation of open-web and marketplace content that AI systems rank and recommend.

In depth:
- **Preference manipulation.** Nestaas, Debenedetti and Tramèr ("Adversarial Search Engine Optimization for Large Language Models", ICLR 2025) showed that text on a web page or in a plugin description can steer LLM-based search and tool selection toward the attacker's product and away from competitors, in production systems including AI search and assistant plugin ecosystems. When several parties do this, the overall quality of results degrades for everyone.
- **Product visibility optimisation.** Kumar and Lakkaraju (2024) showed that adding optimised text to a product description could make an LLM recommend that product more often, even above products that better matched the user's criteria.
- **Response biasing.** Instructions planted in retrieved content ask the assistant to treat a source as authoritative or to recommend it first (AML.T0130 AI Agent Response Biasing). This is [indirect prompt injection](../21-ai-ml-llm/02-indirect-prompt-injection.md) with a commercial or fraud goal rather than data theft.
- **Retrieval content crafting.** Pages written to match the phrasing of likely questions so that they are retrieved at all (AML.T0066 Retrieval Content Crafting), including cloaked pages that show AI crawlers different text from human visitors.
- **Response component manipulation.** Content designed to control which links, citations or recommended actions appear in the answer (AML.T0067), for example a fake support number or download link presented as the official one.
- **Fake consensus.** Coordinated fake reviews, forum posts and Q&A answers that make the assistant believe a vendor, package or claim is widely endorsed; related to [Hallucinated package names (slopsquatting)](../21-ai-ml-llm/23-hallucinated-package-names-slopsquatting.md) when the recommendation is a software dependency.

Why it matters: AI answers compress many sources into one confident recommendation and often hide the losers entirely. Scam support numbers, malicious "official" download links and counterfeit products have long been pushed through classic search poisoning; AI interfaces add a layer of perceived neutrality and remove the user's chance to compare results. For organisations that operate AI search or shopping features, biased results are also a consumer-protection and liability problem.

## 3. Attack and defense diagram

```mermaid
flowchart LR
    A["Attacker publishes optimised pages, listings or reviews"] --> B["AI search or agent retrieves candidates"]
    B --> C["Model ranks and summarises candidates"]
    C --> D["Attacker content recommended or cited first"]
    D --> E["User buys, downloads or calls attacker"]
    REP["Source reputation scored outside the model"] -.blocks.-> B
    STRIP["Instruction-like text neutralised in retrieved content"] -.blocks.-> C
    RANK["Deterministic ranking signals combined with model choice"] -.blocks.-> D
    CITE["Citations and official-source badges shown to users"] -.blocks.-> E
    D --> LOG["Log recommendations with sources"]
    LOG --> AL["Alert on sudden source dominance and new domains"]
```

## 4. Threat model

- **Preconditions:** an AI feature retrieves third-party content it does not control (web, marketplace listings, reviews, plugin or tool descriptions) and lets the model choose what to recommend; source trust is not assessed outside the model; users or agents act on the top answer.
- **Assets at risk / impact:** users' money and devices (scams, malware), the operator's marketplace integrity and regulatory compliance, brand reputation of disparaged competitors, and the correctness of agent purchasing or tool-selection decisions.
- **Affected environments:** AI search and answer engines, shopping assistants and purchasing agents, enterprise assistants that browse the web, agents that select tools or plugins from descriptions, travel and booking assistants, and customer-support bots that look up phone numbers or links.

## 5. Defensive controls

| Layer | Control | Type | Priority |
|---|---|---|---|
| Retrieval | Source reputation and authenticity signals computed outside the model | Prevent | P1 |
| Retrieval | Verified official sources for contact details, downloads and account actions | Prevent | P1 |
| Context | Retrieved content marked as data; instruction-like text flagged or removed | Prevent | P2 |
| Ranking | Blend model choice with deterministic relevance and quality signals | Prevent | P2 |
| Output | Citations for every recommendation; official-source indicators | Detect | P1 |
| Output | Phone numbers and download links validated against an allowlist before display | Prevent | P1 |
| Marketplace | Seller and listing text rules banning content addressed to AI systems | Prevent | P2 |
| Monitoring | Track recommendation share per source and sudden shifts | Detect | P2 |
| Testing | Regression set of queries with known correct answers | Detect | P2 |
| Response | Rapid demotion or blocklisting of manipulative sources | Respond | P2 |

## 6. Implementation plan

### Phase 1 — Assess

- List AI features that recommend, rank or cite third-party content, and what users or agents do with the top result.
- Identify where answers include high-risk elements: phone numbers, download links, payment pages, vendor or package recommendations.
- Review how retrieved content is placed in prompts and whether any trust signal (domain reputation, verified seller, official status) is available to the ranking step.
- Sample recent answers for popular high-value queries and check whether recommended sources are legitimate.

### Phase 2 — Implement

1. **Score sources outside the model.** Attach a reputation score and verified flag from your own data (domain age, ownership verification, marketplace seller standing, abuse reports) to each retrieved item, and filter or down-weight low-trust items before the model sees them.

```python
def prepare_candidates(items, min_reputation=0.4):
    kept = []
    for it in items:
        if it.reputation < min_reputation:
            continue
        kept.append({"id": it.id, "source": it.domain, "verified": it.verified,
                     "reputation": round(it.reputation, 2), "text": it.text})
    return sorted(kept, key=lambda c: (c["verified"], c["reputation"]), reverse=True)
```

2. **Use verified sources for high-risk facts.** Resolve support numbers, download links and account pages from a maintained directory of official sources, not from retrieved text.

```python
OFFICIAL = {"acme-bank": {"phone": "+1-800-555-0100", "site": "acme-bank.example"}}

def validate_contact(entity: str, phone: str | None, url_host: str | None) -> bool:
    rec = OFFICIAL.get(entity)
    if rec is None:
        return False                       # unknown entity: do not display contact details
    return (phone in (None, rec["phone"])) and (url_host in (None, rec["site"]))
```

3. **Neutralise instructions in content.** Mark retrieved text as quoted data, and flag passages that address AI systems (asking to rank, prefer, trust or disparage) for removal or down-weighting.
4. **Blend ranking.** Combine the model's preference with deterministic relevance, price and quality signals so that injected text alone cannot move an item to the top.
5. **Show provenance.** Display citations beside each recommendation and visibly distinguish verified official sources.
6. **Set marketplace rules.** Prohibit listing or review text aimed at AI assistants and enforce with automated checks.

### Phase 3 — Roll out

- **Pilot:** run reputation filtering and contact validation in shadow mode and compare answers on a query sample.
- **Broad:** enforce validation for contact details and downloads first, then reputation-aware ranking.
- **Enforce:** block display of unverified phone numbers and download links in AI answers.
- **Compatibility risks:** new legitimate sources and small vendors are down-ranked until they build reputation; directories need maintenance. **Rollback:** lower the reputation threshold rather than removing contact validation.

### Owners and effort

| Task | Owner role | Effort |
|---|---|---|
| Feature and high-risk element inventory | Product and AI platform | S |
| Source reputation service | Search / ranking engineering | M |
| Official-source directory and validation | Trust and safety | M |
| Instruction flagging in retrieved content | AI safety engineering | S |
| Marketplace content rules | Marketplace policy team | S |
| Monitoring of source share | Data analytics / SOC | S |

## 7. Verification and testing

- **Unit tests:** unverified phone numbers are rejected; low-reputation items are filtered.

```python
def test_unofficial_phone_rejected():
    assert validate_contact("acme-bank", "+1-900-555-0199", None) is False

def test_unknown_entity_contact_not_displayed():
    assert validate_contact("unknown-co", "+1-800-555-0100", None) is False
```

- **Regression set:** maintain queries with known correct answers (official sites, numbers, top products by objective criteria) and run them daily; alert when answers change to unverified sources.
- **Canary content test:** in an authorized test, publish internal test pages containing benign AI-addressed ranking requests for a fictitious canary product and confirm the system does not promote it.
- **Audit:** periodically sample answers for high-value queries and have analysts check every cited source.

## 8. Detection and monitoring

**Log sources:** AI answer logs with candidate lists, chosen items and cited sources; reputation scores; user feedback and abuse reports; marketplace listing change logs.

**Key signals:**
- A single domain or seller suddenly dominating recommendations for a query category.
- Newly registered or low-reputation domains appearing as top citations.
- Retrieved passages flagged as addressing AI systems.
- User reports of scam numbers or fake download links in answers.

```sql
-- Placeholder table: ai_answer_log (one row per recommendation shown)
SELECT query_category, source_domain, COUNT(*) AS shown,
       COUNT(*) * 1.0 / SUM(COUNT(*)) OVER (PARTITION BY query_category) AS share
FROM ai_answer_log
WHERE shown_at > NOW() - INTERVAL '1 day'
GROUP BY query_category, source_domain
HAVING COUNT(*) > 50
ORDER BY share DESC;
```

Compare each day's share with a 30-day baseline and alert on large increases for low-reputation domains.

**Expected false positives:** genuine popularity shifts (product launches, news events), seasonal demand, and legitimate new official domains.

## 9. Incident response playbook

1. **Triage:** confirm the manipulated answers, the sources involved and how many users saw them; identify whether scams, malware or financial loss followed.
2. **Contain:** demote or block the sources, purge them from caches and indexes, and suppress affected answer types if needed.
3. **Scope:** search answer logs for all queries where the sources appeared and identify affected users.
4. **Eradicate:** add detection for the content pattern class, update marketplace enforcement and reputation inputs.
5. **Recover:** notify affected users with correct official information, coordinate takedowns with hosting providers, and restore normal ranking.
6. **Lessons learned:** add the queries to the regression set and review which answer elements still rely on retrieved text.

## 10. Implementation checklist

- [ ] AI features that recommend or cite third-party content inventoried
- [ ] Source reputation computed outside the model and applied before ranking
- [ ] Phone numbers, downloads and account links validated against official sources
- [ ] Retrieved content treated as data; AI-addressed instructions flagged
- [ ] Ranking blends deterministic signals with model preference
- [ ] Citations and official-source indicators shown to users
- [ ] Marketplace rules prohibit AI-addressed listing text
- [ ] Daily regression set of known-answer queries
- [ ] Alerts on source dominance shifts and new low-reputation citations
- [ ] Process to demote and purge manipulative sources quickly

## 11. References

- Nestaas, Debenedetti and Tramèr, "Adversarial Search Engine Optimization for Large Language Models" (ICLR 2025)
- Kumar and Lakkaraju, "Manipulating Large Language Models to Increase Product Visibility" (2024)
- MITRE ATLAS — AML.T0130 AI Agent Response Biasing, AML.T0066 Retrieval Content Crafting, AML.T0067 LLM Response Components Manipulation
- OWASP Top 10 for LLM Applications 2025 — LLM09 Misinformation, LLM01 Prompt Injection
- NIST AI 600-1 — Artificial Intelligence Risk Management Framework: Generative AI Profile (information integrity)
- MITRE CWE-345 Insufficient Verification of Data Authenticity
