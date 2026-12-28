28 December 2026

The Editorial Office
Expert Systems
Wiley

Dear Editor,

I am pleased to submit the manuscript entitled “Adaptive Large Language Model-Based Defense Against Artificial-Intelligence-Driven Attacks: Enforcement Timing, Capability Ladders, and the Signature–Context Dichotomy” for consideration as an original research article in Expert Systems (Track 2: Artificial Intelligence and Practical Applications).

The manuscript addresses a problem for security practice: adaptive defenses that place large language models (LLMs) inside authentication and Application Programming Interface (API) monitoring need a procedure for deciding when a defensive verdict must exist, how far a defense reaches as attacker capability rises, and which detector class an attack definition requires. It is not a new AI model. Its contribution is an information-security evaluation protocol and design procedure for adaptive defenses, built around three results:

- An enforcement-timing model that predicts the asynchronous exposure window, floor(L × RPS) + 1 requests (inference latency L, request rate RPS), and states when synchronous enforcement is required. Synchronous enforcement blocked every replayed SQL injection (0/12) without user friction, whereas asynchronous enforcement left an exposure window that grew with inference latency and request rate.
- A signature–context detector-selection procedure for rule–LLM cascades: signature-defined attacks fell to deterministic rules, while signature-free API business-logic attacks required authorization context. On an independent-agent blind holdout, hand-written rules overfitted (13/18) while a context-aware LLM reached 17/18 (not significant at n = 18); on 50 CSIC-2010 attacks the LLMs detected 14–18 against 1 for signature rules (McNemar p < 0.001).
- A provenance procedure that combines isolated external autonomous harnesses, independent-agent blind holdouts, a public benchmark and a SHA-256 evidence chain, with every success claim verified against target-side logs.

The work fits Track 2 (Artificial Intelligence and Practical Applications) as an experimental evaluation of trustworthy AI, domain-specific LLM applications and AI forensics and provenance. It differs from the related studies it cites in its question and method: Li and Fung (2025) survey security concerns for LLMs; Saint-Hilaire et al. (2025) generate attack–defense graphs in real time; Anbiaee et al. (2026) threat-model emerging AI-agent protocols; and Stamnes Karlsen et al. (2026) propose a quantitative assurance framework for securing LLMs. These studies map threats, model agentic protocols or quantify assurance; the present manuscript measures enforcement timing, the attacker-capability level at which a defense fails, and the detector class each attack definition requires. The capability ladder, cross-model pairing and provenance chain are verified in a reproducible local testbed and are stated with their limits (synthetic targets, small per-cell samples of n = 12 and 18).

On 28 December 2026 I sent a pre-submission inquiry to the Expert Systems editorial office (EXSYeditorialoffice@wiley.com), and the office replied that the manuscript may be submitted with a cover letter if it fits the aims and scope, and that Expert Systems accepts Free Format submission. This submission therefore uses the Free Format route.

All code, inputs, result files, seeds, run metadata, the supplementary material and the SHA-256 evidence chain are publicly available at https://github.com/leeyonsei78/llm-adaptive-defense/tree/artifact-v1 (release tag artifact-v1). I am the sole author and an independent researcher (Independent Researcher, Seoul, Republic of Korea). I have no institutional affiliation, so I use a personal e-mail address (privat@naver.com) for correspondence. The work received no specific funding, and there are no competing interests to declare. The use of generative AI tools is disclosed in the manuscript. The manuscript is original, has not been published, and is not under consideration elsewhere. I request publication under the subscription model (no article publishing charge; not open access).

Thank you for considering this submission.

Sincerely,

Jongjae Lee
Independent Researcher, Seoul, Republic of Korea
ORCID: 0009-0001-2693-1482
E-mail: privat@naver.com
