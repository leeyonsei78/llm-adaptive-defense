# Stage C Window/Timing Comparison

Formula: `floor(L * RPS) + 1`; `L` is the existing rate-sweep `first_analysis_seconds`.

- Completed rate-sweep rows: 15
- Formula vs logged expectation: 15/15 match
- Formula vs observed pre-patch requests: 14/15 match
- Observed mismatches: 1; retained in `window_timing_comparison.json` without adjustment.
- Existing local-study HTTP and decision latency context is retained in the same JSON.
