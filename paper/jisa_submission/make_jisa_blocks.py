#!/usr/bin/env python3
"""Build paper/jisa_submission/jisa_blocks.json for the JISA submission.

Source: the Applied Intelligence alternative manuscript block source
(main_blocks_ai.json, HEAD 8624702 of alt/applied-intelligence).

Changes (JISA reframing, 2026-12-24):
  * Title: LLM-Based -> Large Language Model-Based.
  * Abstract rewritten (<=250 words) to lead with the information-security
    evaluation protocol / design procedure framing.
  * Introduction and contributions reframed; recent JISA citations added.
  * New Section 2.6 on recent JISA work; old 2.6 -> 2.7.
  * All [n] citations converted to author-year; reference list converted to
    Elsevier name-date style, alphabetical, 4 JISA references added (35).
  * Statements restructured to Elsevier Declarations; the Declaration of
    Generative AI ... placed immediately before the References.
  * Data Availability wording kept (Option C, public repository).
  * No experimental number, table cell or figure is otherwise changed.
"""
import copy, json, os, re, sys

BASE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(BASE, 'main_blocks_source.json')


def load_src():
    with open(SRC, encoding='utf-8') as f:
        return json.load(f)


NEW_ABSTRACT = (
    "Adaptive defenses increasingly place large language models (LLMs) inside authentication "
    "and API monitoring to counter AI-driven attacks, yet security practice lacks a procedure for "
    "deciding when a verdict must exist, how far a defense reaches as attacker capability "
    "rises, and which detector an attack definition requires. This paper contributes an "
    "information-security evaluation protocol and design procedure for adaptive defenses, "
    "not a new AI model. Using a reproducible local testbed (Ollama; Qwen2.5-Coder-14B, "
    "DeepSeek-Coder-v2-16B, hosted GPT-5 reference), we measure policy-enforcement timing, "
    "an account-takeover (ATO) capability ladder, cross-model pairing, and detection of "
    "signature-free API business-logic attacks. Synchronous enforcement blocked every "
    "replayed SQL injection (0/12) without user friction, whereas asynchronous enforcement "
    "exposed floor(L × RPS) + 1 requests before policy applied, growing with latency and "
    "request rate. Defenses that stopped password-only attackers (L1) failed against "
    "hijacked-session attackers (L3): all five were penetrated in ≥83% of campaigns with a "
    "deterministic defender (60–67% for three probabilistic ones), and cross-model only a "
    "DeepSeek defender held L3, at 2.5–12× latency. Autonomous agents in an isolated virtual "
    "machine over-reported success, refuted by target logs; signature-free attacks fell only "
    "to authorization context. On an independent-agent blind holdout, hand-written rules "
    "overfitted (13/18) while a context-aware LLM reached 17/18 (not significant at n = 18), "
    "and hosted GPT-5 reached 16/18 at zero false positives; on 50 CSIC-2010 attacks, LLMs "
    "detected 14–18 against 1 for signature rules (McNemar p < 0.001). Conclusions are "
    "conditional on model, difficulty and cost; we recommend a context-aware rule–LLM "
    "cascade with provenance-verified evidence."
)

NEW_TITLE = ("Adaptive Large Language Model-Based Defense Against AI-Driven Attacks: "
             "Enforcement Timing, Capability Ladders, and the Signature–Context Dichotomy")

NEW_KEYWORDS = ("Large language models, Adaptive defense architecture, Account takeover, "
                "Policy enforcement timing, API business-logic attacks, "
                "Authentication and access control")

NEW_BIO = (
    "Jongjae Lee is an Independent Researcher in Seoul, Republic of Korea, working in "
    "information security and privacy. His research interests include large language model "
    "defense against adaptive, AI-driven attacks; policy-enforcement timing in authentication "
    "and API security; account-takeover and API business-logic attacks; and provenance-verified "
    "security evaluation. He develops reproducible testbeds and evidence chains for adaptive "
    "defenses."
)

NEW_HIGHLIGHTS = [
    "Evaluation protocol and design procedure for adaptive LLM defenses, not a new model",
    "Asynchronous enforcement exposes floor(L × RPS) + 1 requests before policy applies",
    "All five defenses failed at L3 hijacked-session attacks (at least 83% penetration)",
    "Signature-free business-logic API attacks fell only to authorization context",
    "Blind holdout and SHA-256 evidence chain verify claims against target logs",
]

# ---------------------------------------------------------------- block edits

NEW_INTRO_1 = (
    "Artificial intelligence is changing both sides of cyber defense: attackers use large "
    "language models (LLMs) to generate adaptive, automated intrusions, while defenders place "
    "LLMs inside detection pipelines. Recent work in this area surveys the security concerns "
    "of LLMs (Li and Fung, 2025), generates attack–defense graphs in real time (Saint-Hilaire et "
    "al., 2025), threat-models AI-agent protocols (Anbiaee et al., 2026), and proposes a "
    "quantitative assurance framework for securing LLMs (Stamnes Karlsen et al., 2026). These "
    "studies map threats or assess assurance; none measures when a defensive verdict must exist. "
    "Turning these models into a dependable adaptive defense is an information-security design "
    "problem: the system must decide which layer (a deterministic rule or an LLM reasoning over "
    "authorization context) should judge a request, and how far enforcement can be deferred "
    "before the attack succeeds (Quaye et al., 2026). LLM-based intrusion detection studies "
    "(Al-Hammouri et al., 2025; Sun et al., 2025; Huang et al., 2025) focus on detection "
    "accuracy. The influence of inference latency, model choice, and attack difficulty on the "
    "outcome of a deployed defense has not been measured across conditions."
)

NEW_CONTRIBUTIONS = (
    "The contribution is an information-security evaluation protocol and design procedure for "
    "adaptive defenses against AI-driven attacks, not a new AI model and not the routine "
    "application of an existing model to a standard security dataset. Four reusable outputs make "
    "up the procedure. (C1) A capability-ladder evaluation protocol with a condition-by-condition "
    "measurement grid across enforcement timing, attacker capability and model pairing (Qwen, "
    "DeepSeek, Llama, GPT-5) in a reproducible local environment. (C2) An enforcement-timing "
    "model, stated as a design rule for when synchronous enforcement is required, that predicts "
    "the asynchronous exposure window of floor(L × RPS) + 1 requests (inference latency L, "
    "request rate RPS). (C3) A detector-selection procedure for adaptive defense architectures "
    "based on the signature–context dichotomy: signature-defined attacks fall to rules, while "
    "authorization-context attacks require LLMs, and this principle holds for the autonomous "
    "attacks we made succeed. The procedure gives the design rule for a rule–LLM cascade: rules "
    "absorb crisp signatures, and only ambiguous or unseen traffic reaches an LLM that receives "
    "authorization context. (C4) A provenance procedure for defensive evaluation that mitigates "
    "author circularity and verifies claims outside the author’s data: three external autonomous "
    "harnesses run in isolation, an independent-agent blind holdout and a public benchmark show "
    "why agent self-reports and weak LLM judges must be verified against ground truth, and that "
    "the LLM advantage is model-dependent rather than general. External-harness and autonomy "
    "numbers are tied to a SHA-256 evidence chain (Section 4.4). C2–C4 carry the primary "
    "information-security contribution: timing, detector selection and verifiable evidence for "
    "defensive architecture."
)

NEW_ROADMAP = (
    "Section 2 positions the work against related research, including recent studies in this "
    "area; Sections 3 and 4 describe the threat model, system design and experimental setup. "
    "Section 5 presents measured results only, and Section 6 distinguishes recommendations from "
    "measurements and states threats to validity. The Supplementary material (Sections S1–S14, "
    "Tables S1–S11) carries the detailed tables and analyses cited in the text."
)

NEW_JISA_H2 = "2.6 Recent Work on LLM Security Assurance and Evaluation"

NEW_JISA_P1 = (
    "Recent work in this area maps the security problem that this paper measures. Li and Fung "
    "(2025) survey security concerns for large language models and categorize threats into "
    "inference-time prompt manipulation, training-time attacks, misuse by malicious actors and "
    "the inherent risks of autonomous LLM agents, together with defenses and their limitations. "
    "Saint-Hilaire et al. (2025) generate attack–defense graphs automatically in real time from "
    "monitored alerts, using a vulnerability ontology and countermeasure selection to instantiate "
    "incident-response actions, and evaluate the approach on industrial infrastructure scenarios. "
    "Anbiaee et al. (2026) develop a structured threat model and a qualitative risk-assessment "
    "framework for four emerging AI-agent communication protocols (MCP, A2A, Agora and ANP), "
    "with a measurement-driven MCP case study. Stamnes Karlsen et al. (2026) propose a "
    "quantitative security assurance framework for LLM applications that maps security "
    "requirements and vulnerabilities to measurable scores and five assurance levels."
)

NEW_JISA_P2 = (
    "These studies establish the threat landscape, model agentic protocols, or quantify "
    "assurance. They do not measure when a defensive verdict must exist relative to the request "
    "it judges, the attacker-capability level at which a defense fails, or which detector class "
    "a given attack definition requires. The present study addresses that gap as an "
    "information-security evaluation and design procedure: an asynchronous exposure-window model "
    "floor(L × RPS) + 1 (Section 3.3), a declared capability ladder (Section 3.1), a "
    "signature–context detector-selection procedure (Section 5.3), and a provenance procedure "
    "that combines isolated autonomous harnesses, independent-agent blind holdouts, a public "
    "benchmark and a SHA-256 evidence chain (Section 4.4). It is complementary to assurance and "
    "threat-modeling frameworks: those specify what to assess, whereas this procedure specifies "
    "when, where and with which model a defensive control must run, and how the claim is "
    "verified against target-side ground truth."
)

NEW_CONCLUSION_LAST = (
    "The design implication for information-security architecture is a division of labour rather "
    "than a single model. Deterministic rules and structural controls keep the common path fast "
    "and predictable. An LLM is reserved for requests whose meaning depends on authorization or "
    "semantic context, and it is given that context explicitly. Enforcement timing is chosen to "
    "match the speed of the attack. Every success or failure is verified against the system’s "
    "own records. These elements form a reusable procedure: an exposure-window rule for "
    "enforcement timing, a signature–context rule for detector selection, and a provenance "
    "protocol for verifying the evidence. Because the evidence comes from a synthetic testbed "
    "with small per-cell samples (n = 12 in the capability-ladder and cross-model cells; 18 "
    "attacks and 12 benign sessions in the blind holdout) and one to two model families, these "
    "conclusions are offered as conditional design guidance to be validated on production "
    "traffic. They are not a general ranking of AI defenses."
)

# Declarations (replaces blocks 112..121)
NEW_DECLARATIONS = [
    ('h1', 'Declarations'),
    ('p', "Declaration of competing interest: The author declares that he has no known competing "
          "financial interests or personal relationships that could have appeared to influence "
          "the work reported in this paper."),
    ('p', "Funding: The author received no specific funding for this work."),
    ('p', "CRediT authorship contribution statement: Jongjae Lee: Conceptualization, Methodology, "
          "Software, Investigation, Formal analysis, Writing – original draft, Writing – review & "
          "editing. As sole and corresponding author, Jongjae Lee conceptualized the study, "
          "designed the testbed, implemented the experiments, analyzed the results, and wrote the "
          "manuscript. Affiliation: Independent Researcher, Seoul, Republic of Korea. ORCID: "
          "0009-0001-2693-1482. E-mail: privat@naver.com."),
    ('p', "Data availability: Code, inputs, result JSON files, seeds, run metadata, supplementary "
          "material (Sections S1–S14), the evidence folder with its SHA-256 provenance chain "
          "(evidence/SHA256SUMS, evidence/PROVENANCE.md; items E1–E10 in Supplementary Table S10) "
          "and the CSIC-2010 fetch-and-verify scripts are publicly available at "
          "https://github.com/leeyonsei78/llm-adaptive-defense/tree/artifact-v1 (release tag artifact-v1). "
          "CSIC-2010 request data are not redistributed (the mirror states no licence); the "
          "repository records the mirror revision (562d5c13), file hashes and a download-and-verify "
          "script."),
    ('p', "Ethics statement: Not applicable. This study did not involve human participants, human "
          "data or animals; all attacks ran against synthetic targets in isolated local "
          "environments or an isolated virtual machine, and the published material is limited to "
          "defense-side code, synthetic data and attack-evaluation methodology."),
    ('p', "Acknowledgements: Not applicable."),
    ('h1', 'Declaration of Generative AI and AI-assisted technologies in the manuscript preparation process'),
    ('p', "During the preparation of this work the author used Anthropic Claude Opus 5.5, accessed "
          "through Claude Code (Anthropic), to assist with experiment runs and script edits for "
          "re-runs, evidence-folder assembly, translation, copy-editing and drafting of the "
          "manuscript text. Two blind holdouts (Section 4.4) were written by separate Claude Code "
          "subagents running Anthropic Claude Opus 4.8 (claude-opus-4-8) without the context of "
          "the detector-building session, and OpenAI Codex edited experiment scripts. Redacted "
          "session-log excerpts from both tools are in the evidence folder (item E5 in "
          "Supplementary Table S10). After using these tools, the author reviewed and edited the "
          "content as needed and takes full responsibility for the content of the published "
          "article. The evaluated models (Qwen2.5-Coder-14B, DeepSeek-Coder-v2-16B, Llama 3.1 8B, "
          "GPT-5) are objects of study, not tools used to write up this work. The author designed "
          "the study, directed all AI-assisted work, verified all code, results, figures and "
          "text, and takes full responsibility for the article. No AI tool is credited as an "
          "author."),
]

# ------------------------------------------------------------ references (35)
# Elsevier name-date style; keyed by the original Springer number 1..31.
REFS_OLD = {
    1: "Quaye, S., Dawson, M., Hoxha, E., 2026. A Taxonomy of Intelligent Intrusion Detection Systems for Cybersecurity Using Large Language Models and Agent-Based Artificial Intelligence. Knowledge-Based Organization 32 (3). https://doi.org/10.2478/kbo-2026-0076",
    2: "Al-Hammouri, M.F., et al., 2025. Hybrid LLM-Enhanced Intrusion Detection for Zero-Day Threats in IoT Networks. arXiv:2507.07413. https://doi.org/10.48550/arXiv.2507.07413",
    3: "Sun, D., Zhang, J., Xu, J., Zheng, Y., Tian, Y., 2025. From Alerts to Intelligence: A Novel LLM-Aided Framework for Host-based Intrusion Detection. arXiv:2507.10873. https://doi.org/10.48550/arXiv.2507.10873",
    4: "Huang, Y., Ma, M., Raymond, W.J.K., Chow, C.-O., 2025. An Explainable and Adaptive Internet of Things Intrusion Detection System Supported by Large Language Models. Engineering Applications of Artificial Intelligence 163, 112911. https://doi.org/10.1016/j.engappai.2025.112911",
    5: "Lee, I.-Y., Cho, J.-I., Cho, K.-H., Moon, J.-S., 2008. A Study on the Effective SQL Injection Attack Detection Method Using SQL Query Attribute Value Removal. Journal of the Korea Institute of Information Security and Cryptology 18 (5), 135–148.",
    6: "Rou, H.-G., Kim, G.-Y., 2020. A Study on Detection Method of Web Attack Using Machine Learning. The Journal of Korean Institute of Communications and Information Sciences 45 (9), 1642–1650. https://doi.org/10.7840/kics.2020.45.9.1642",
    7: "Kim, D., Lee, S., 2025. A Novel Multi-stage Attack Scenario Detection Technique Based on a Large Language Model and Prompt Engineering. Journal of Convergence Security 25 (3), 87–97. https://doi.org/10.33778/kcsa.2025.25.3.087",
    8: "Ahn, S., et al., 2024. An LLM-Based Intrusion Detection Model for Smart Building Environments. Journal of Software Assessment and Valuation 20 (4), 303–314. https://doi.org/10.29056/jsav.2024.12.30",
    9: "Zheng, A., Zhu, T., 2026. ZERO-APT: A Closed-Loop Adversarial Framework for LLM-Driven Automated Penetration Testing under Intelligent Defense. arXiv:2606.05567. https://doi.org/10.48550/arXiv.2606.05567",
    10: "Olukola, O., Rahimi, N., 2026. AMDS: Attack-Aware Multi-Stage Defense System for Network Intrusion Detection with Two-Stage Adaptive Weight Learning. arXiv:2603.00859. https://doi.org/10.48550/arXiv.2603.00859",
    11: "Deng, G., Liu, Y., Mayoral-Vilches, V., et al., 2024. PentestGPT: Evaluating and Harnessing Large Language Models for Automated Penetration Testing. In: Proceedings of the USENIX Security Symposium. https://doi.org/10.48550/arXiv.2308.06782",
    12: "da Silva, G.J.C., Westphall, C.B., 2024. A Survey of Large Language Models in Cybersecurity. arXiv:2402.16968. https://doi.org/10.48550/arXiv.2402.16968",
    13: "Greshake, K., Abdelnabi, S., Mishra, S., Endres, C., Holz, T., Fritz, M., 2023. Not What You Signed Up For: Compromising Real-World LLM-Integrated Applications with Indirect Prompt Injection. In: Proceedings of the ACM Workshop on Artificial Intelligence and Security (AISec). https://doi.org/10.48550/arXiv.2302.12173",
    14: "Liu, Y., et al., 2023. Prompt Injection Attack against LLM-Integrated Applications (HouYi). arXiv:2306.05499. https://doi.org/10.48550/arXiv.2306.05499",
    15: "Liu, Y., Jia, Y., Geng, R., Jia, J., Gong, N.Z., 2024. Formalizing and Benchmarking Prompt Injection Attacks and Defenses. In: Proceedings of the USENIX Security Symposium. https://doi.org/10.48550/arXiv.2310.12815",
    16: "OWASP Foundation, 2023. OWASP API Security Top 10 — 2023. https://owasp.org/API-Security/",
    17: "Kaur, B., 2026. Broken Object Level Authorization in the Wild: An Empirical Taxonomy from 100+ Bug Bounty Disclosures. arXiv:2605.25865. https://doi.org/10.48550/arXiv.2605.25865",
    18: "Wu, Y., et al., 2025. Rethinking Broken Object Level Authorization Attacks under Zero Trust Principle (Bolaz). arXiv:2507.02309. https://doi.org/10.48550/arXiv.2507.02309",
    19: "Thales Group, 2025. Imperva API Threat Report: The API Battleground. https://www.imperva.com/resources/resource-library/reports/imperva-api-threat-report/",
    20: "Gu, J., et al., 2024. A Survey on LLM-as-a-Judge. arXiv:2411.15594. https://doi.org/10.48550/arXiv.2411.15594",
    21: "Norman, J.D., Rivera, M.U., Hughes, D.A., 2026. Reliability without Validity: A Systematic, Large-Scale Evaluation of LLM-as-a-Judge Models Across Agreement, Consistency, and Bias. arXiv:2606.19544. https://doi.org/10.48550/arXiv.2606.19544",
    22: "Ye, J., et al., 2024. Justice or Prejudice? Quantifying Biases in LLM-as-a-Judge (CALM). arXiv:2410.02736. https://doi.org/10.48550/arXiv.2410.02736",
    23: "Huang, L., et al., 2023. A Survey on Hallucination in Large Language Models: Principles, Taxonomy, Challenges, and Open Questions. arXiv:2311.05232. https://doi.org/10.48550/arXiv.2311.05232",
    24: "Roh, S., Ryu, S., Park, S., Choi, D., 2026. A Gingerbread House for LLM Agents: Source-Planned Honeypots That Lure Autonomous Attackers into an Isolated Shadow. arXiv:2611.07611. https://doi.org/10.48550/arXiv.2611.07611",
    25: "Happe, A., Cito, J., 2026. Cochise: A Reference Harness for Autonomous Penetration Testing. In: Proceedings of the 41st IEEE/ACM International Conference on Automated Software Engineering (ASE), pp. 3635–3639. https://doi.org/10.1145/3832783.3834651",
    26: "Gioacchini, L., Delsanto, A., Drago, I., Mellia, M., Siracusano, G., 2025. AutoPenBench: A Vulnerability Testing Benchmark for Generative Agents. In: Proceedings of the EMNLP Industry Track. https://doi.org/10.48550/arXiv.2410.03225",
    27: "Wang, K.C., Reiter, M.K., 2019. Detecting Stuffing of a User’s Credentials at Her Own Accounts. arXiv:1912.11118. https://doi.org/10.48550/arXiv.1912.11118",
    28: "Torrano-Giménez, C., Pérez-Villegas, Á., Álvarez, G., 2010. The HTTP Dataset CSIC 2010. Information Security Institute, Spanish National Research Council (CSIC). https://www.isi.csic.es/dataset/",
    29: "Gniewkowski, M., Maciejewski, H., Surmacz, T., Walentynowicz, W., 2021. HTTP2vec: Embedding of HTTP Requests for Detection of Anomalous Traffic. arXiv:2108.01763. https://doi.org/10.48550/arXiv.2108.01763",
    30: "Russinovich, M., 2026. Fool’s Gold: Defensive Deception Against Safety-Removal Attacks on Open-Weight Models. arXiv:2608.17202. https://doi.org/10.48550/arXiv.2608.17202",
    31: "Microsoft Research, 2026. Small Model Edits Can Remove AI Refusal Behavior, but a Training-Based Defense Persists. https://www.microsoft.com/en-us/research/blog/small-model-edits-can-remove-ai-refusal-behavior-but-a-training-based-defense-persists/",
    32: "Li, M.Q., Fung, B.C.M., 2025. Security concerns for large language models: A survey. Journal of Information Security and Applications 95, 104284. https://doi.org/10.1016/j.jisa.2025.104284",
    33: "Saint-Hilaire, K.A., Neal, C., Cuppens, F., Boulahia-Cuppens, N., Bassi, F., Hadji, M., 2025. A real-time automated attack-defense graph generation approach. Journal of Information Security and Applications 94, 104266. https://doi.org/10.1016/j.jisa.2025.104266",
    34: "Anbiaee, Z., Rabbani, M., Mirani, M., Piya, G., Opushnyev, I., Ghorbani, A., Dadkhah, S., 2026. Security threat modeling for emerging AI-agent protocols: A comparative analysis of MCP, A2A, agora, and ANP. Journal of Information Security and Applications 103, 104645. https://doi.org/10.1016/j.jisa.2026.104645",
    35: "Stamnes Karlsen, S., Yamin, M.M., Hashmi, E., Katt, B., Ullah, M., 2026. Securing large language models: A quantitative assurance framework approach. Journal of Information Security and Applications 97, 104351. https://doi.org/10.1016/j.jisa.2025.104351",
}

# In-text citation replacements: exact original substring -> author-year text.
CITE_REPL = [
    ("before the attack succeeds [1].", "before the attack succeeds (Quaye et al., 2026)."),
    ("detection studies [2]–[4] focus", "detection studies (Al-Hammouri et al., 2025; Sun et al., 2025; Huang et al., 2025) focus"),
    ("attribute structure [5].", "attribute structure (Lee et al., 2008)."),
    ("SHIELD [3] applies", "SHIELD (Sun et al., 2025) applies"),
    ("EADL-IDS [4] couples", "EADL-IDS (Huang et al., 2025) couples"),
    ("Hybrid LLM detection [2] combines", "Hybrid LLM detection (Al-Hammouri et al., 2025) combines"),
    ("web-attack detection [6], multi-stage scenario detection [7] and smart-building intrusion detection [8] do not cross",
     "web-attack detection (Rou and Kim, 2020), multi-stage scenario detection (Kim and Lee, 2025) and smart-building intrusion detection (Ahn et al., 2024) do not cross"),
    ("ZERO-APT [9] reaches", "ZERO-APT (Zheng and Zhu, 2026) reaches"),
    ("AMDS [10] adapts", "AMDS (Olukola and Rahimi, 2026) adapts"),
    ("PentestGPT [11] evaluates", "PentestGPT (Deng et al., 2024) evaluates"),
    ("context loss [12].", "context loss (da Silva and Westphall, 2024)."),
    ("applications [13]–[15], reconfirmed", "applications (Greshake et al., 2023; Liu et al., 2023, 2024), reconfirmed"),
    ("2023 Top 10 [16].", "2023 Top 10 (OWASP Foundation, 2023)."),
    ("Kaur [17] classifies", "Kaur (2026) classifies"),
    ("Bolaz [18] tracks", "Bolaz (Wu et al., 2025) tracks"),
    ("limits miss [19].", "limits miss (Thales Group, 2025)."),
    ("A survey [20] organizes", "A survey (Gu et al., 2024) organizes"),
    ("evaluation [21] reports", "evaluation (Norman et al., 2026) reports"),
    ("CALM [22] quantifies", "CALM (Ye et al., 2024) quantifies"),
    ("surveys [23] discuss", "surveys (Huang et al., 2023) discuss"),
    ("SHIELD [3]", "SHIELD (Sun et al., 2025)"),
    ("AMDS [10]", "AMDS (Olukola and Rahimi, 2026)"),
    ("Hybrid LLM [2]", "Hybrid LLM (Al-Hammouri et al., 2025)"),
    ("ZERO-APT [9]", "ZERO-APT (Zheng and Zhu, 2026)"),
    ("Deception layer (analytical, for LLM agents [24]):", "Deception layer (analytical; for LLM agents, see Roh et al., 2026):"),
    ("Cochise [25], AutoPenBench [26], and a ctester run", "Cochise (Happe and Cito, 2026), AutoPenBench (Gioacchini et al., 2025), and a ctester run"),
    ("credential stuffing [27], mass assignment", "credential stuffing (Wang and Reiter, 2019), mass assignment"),
    ("CSIC 2010 [28], a standard benchmark", "CSIC 2010 (Torrano-Giménez et al., 2010), a standard benchmark"),
    ("e-commerce application [29].", "e-commerce application (Gniewkowski et al., 2021)."),
    ("undefended [30], [31].", "undefended (Russinovich, 2026; Microsoft Research, 2026)."),
    ("by design [30], whereas", "by design (Russinovich, 2026), whereas"),
]


# Prior-submission traces neutralized in every text field (links, paths, file names).
TRACE_REPL = [
    ("paper/analysis/ijis_r1_paired_stats.py", "paper/analysis/paired_stats.py"),
    ("figures_ijis/", "figures/"),
    ("tree/ijis-v1", "tree/artifact-v1"),
    ("release tag ijis-v1", "release tag artifact-v1"),
    ("ijis-v1", "artifact-v1"),
]


def apply_text_edits(s):
    for old, new in CITE_REPL + TRACE_REPL:
        s = s.replace(old, new)
    return s


def sort_key_ref(r):
    # alphabetical by surname, then initials/year (whole entry, case-insensitive)
    return r.lower()


def build():
    d = load_src()
    front = copy.deepcopy(d['front'])
    blocks = copy.deepcopy(d['blocks'])

    front['title'] = NEW_TITLE
    front['abstract'] = NEW_ABSTRACT
    front['keywords'] = NEW_KEYWORDS
    front['bio'] = NEW_BIO
    front['highlights'] = NEW_HIGHLIGHTS

    # targeted block edits (indices from the source dump)
    blocks[1]['text'] = NEW_INTRO_1
    blocks[4]['text'] = NEW_CONTRIBUTIONS
    blocks[5]['text'] = NEW_ROADMAP
    blocks[111]['text'] = NEW_CONCLUSION_LAST

    # old 2.6 heading becomes 2.7; insert new 2.6 after block 16
    assert blocks[17]['type'] == 'h2' and blocks[17]['text'].startswith('2.6 Positioning')
    blocks[17]['text'] = '2.7 Positioning and Research Gap'
    new_blocks = [
        {'type': 'h2', 'text': NEW_JISA_H2},
        {'type': 'p', 'text': NEW_JISA_P2 if False else NEW_JISA_P1},
        {'type': 'p', 'text': NEW_JISA_P2},
    ]
    blocks = blocks[:17] + new_blocks + blocks[17:]

    # rebuild declarations tail: find the 'Statements and Declarations' heading
    idx = None
    for i, b in enumerate(blocks):
        if b.get('type') == 'h1' and b.get('text') == 'Statements and Declarations':
            idx = i
            break
    assert idx is not None
    tail = [({'type': t, 'text': x}) for t, x in NEW_DECLARATIONS]
    blocks = blocks[:idx] + tail

    # convert remaining citations in all text-bearing fields
    for b in blocks:
        for k in ('text', 'caption'):
            if isinstance(b.get(k), str):
                b[k] = apply_text_edits(b[k])
        if isinstance(b.get('path'), str):
            b['path'] = b['path'].replace('figures_ijis/', 'figures/')
        if b['type'] == 'table':
            for row in b['rows']:
                for j, cell in enumerate(row):
                    row[j] = apply_text_edits(cell)

    # references: new list, alphabetical
    refs = [REFS_OLD[i] for i in range(1, 36)]
    refs = sorted(refs, key=sort_key_ref)

    out = {'front': front, 'blocks': blocks, 'references': refs}
    out_path = os.path.join(BASE, 'jisa_blocks.json')
    with open(out_path, 'w', encoding='utf-8') as f:
        json.dump(out, f, ensure_ascii=False, indent=1)

    # sanity checks
    joined = '\n'.join(
        [front['title'], front['abstract'], front['keywords'], front['bio']] +
        [b.get('text', '') or b.get('caption', '') or '' for b in blocks] +
        [' '.join(c for r in b.get('rows', []) for c in r) for b in blocks] +
        refs)
    left = re.findall(r'\[\d+\]', joined)
    print('wrote', out_path)
    print('blocks', len(blocks), 'refs', len(refs))
    print('leftover [n] citations:', left[:10], len(left))
    print('abstract words:', len(front['abstract'].split()))
    print('bio words:', len(front['bio'].split()))
    print('highlights:', [len(h) for h in front['highlights']])
    for w in ['Applied Intelligence', 'Springer', 'Yonsei', '연세', 'TBD', 'PLACEHOLDER', 'Online Resource', 'Electronic Supplementary']:
        if w.lower() in joined.lower():
            print('WARN forbidden-ish:', w)
    if re.search(r'\bAPIN\b', joined) or re.search(r'\bTDSC\b', joined):
        print('WARN APIN/TDSC token present')
    for w in ['IJIS', 'JISA', 'JISAS', 'KSII', 'TIIS']:
        if re.search(r'\b' + w + r'\b', joined):
            print('WARN prior-journal token present:', w)
    if 'ijis' in joined.lower() or 'figures_ijis' in joined:
        print('WARN legacy ijis path or link present')


if __name__ == '__main__':
    build()
