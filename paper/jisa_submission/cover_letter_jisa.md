24 December 2026

The Editor-in-Chief
Journal of Information Security and Applications

Dear Editor,

I am pleased to submit the manuscript entitled “Adaptive Large Language Model-Based Defense Against AI-Driven Attacks: Enforcement Timing, Capability Ladders, and the Signature–Context Dichotomy” for consideration as a research article in the Journal of Information Security and Applications.

The manuscript addresses a problem for information-security practice: adaptive defenses that place large language models (LLMs) inside authentication and API monitoring need a procedure for deciding when a defensive verdict must exist, how far a defense reaches as attacker capability rises, and which detector class an attack definition requires. It is not a new AI model and not an application of an off-the-shelf model to a standard security dataset. Its contribution is an information-security evaluation protocol and design procedure for adaptive defenses, built around three results:

- An enforcement-timing model that predicts the asynchronous exposure window, floor(L × RPS) + 1 requests (inference latency L, request rate RPS), and states when synchronous enforcement is required. Synchronous enforcement blocked every replayed SQL injection (0/12) without user friction, whereas asynchronous enforcement left an exposure window that grew with inference latency and request rate.
- A signature–context detector-selection procedure for rule–LLM cascades: signature-defined attacks fell to deterministic rules, while signature-free API business-logic attacks required authorization context. On an independent-agent blind holdout, hand-written rules overfitted (13/18) while a context-aware LLM reached 17/18 (not significant at n = 18); on 50 CSIC-2010 attacks the LLMs detected 14–18 against 1 for signature rules (McNemar p < 0.001).
- A provenance procedure that combines isolated external autonomous harnesses, independent-agent blind holdouts, a public benchmark and a SHA-256 evidence chain, with every success claim verified against target-side logs.

The work differs from recent Journal of Information Security and Applications papers in its question and method. Li and Fung (2025) survey security concerns for LLMs; Saint-Hilaire et al. (2025) generate attack–defense graphs in real time; Anbiaee et al. (2026) threat-model emerging AI-agent protocols; and Stamnes Karlsen et al. (2026) propose a quantitative assurance framework for securing LLMs. These studies map threats, model agentic protocols or quantify assurance; the present manuscript measures enforcement timing, the attacker-capability level at which a defense fails, and the detector class each attack definition requires, and adds a reusable evaluation and design procedure to that body of work. The capability ladder, cross-model pairing and provenance chain are verified in a reproducible local testbed and are stated with their limits (synthetic targets, small per-cell samples of n = 12 and 18).

All code, inputs, result files, seeds, run metadata, the supplementary material and the SHA-256 evidence chain are publicly available at https://github.com/leeyonsei78/llm-adaptive-defense/tree/artifact-v1 (release tag artifact-v1), following Research Data Option C. I am the sole author and an independent researcher (Independent Researcher, Seoul, Republic of Korea). The work received no specific funding, and there are no competing interests to declare. The use of generative AI tools is disclosed in the manuscript. The manuscript is original, has not been published, and is not under consideration elsewhere.

I request publication under the subscription model (no article publishing charge; not open access). Thank you for considering this submission.

Sincerely,

Jongjae Lee
Independent Researcher, Seoul, Republic of Korea
ORCID: 0009-0001-2693-1482
E-mail: privat@naver.com
