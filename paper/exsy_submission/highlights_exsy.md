# Highlights

Manuscript: Adaptive Large Language Model-Based Defense Against Artificial-Intelligence-Driven Attacks: Enforcement Timing, Capability Ladders, and the Signature–Context Dichotomy

- Evaluation protocol and design procedure for adaptive LLM defenses, not a new model
- Asynchronous enforcement exposes floor(L × RPS) + 1 requests before policy applies
- All five defenses failed at L3 hijacked-session attacks (at least 83% penetration)
- Signature-free business-logic API attacks fell only to authorization context
- Blind holdout and SHA-256 evidence chain verify claims against target logs
