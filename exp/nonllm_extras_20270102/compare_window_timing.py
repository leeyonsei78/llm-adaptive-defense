#!/usr/bin/env python3
"""Compare the frozen exposure-window formula with existing logged timings."""

from __future__ import annotations

import csv
import hashlib
import json
from decimal import Decimal, ROUND_FLOOR
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "exp" / "nonllm_extras_20270102" / "out"
RATE_SWEEP = ROOT / "research" / "rate_runs" / "20261116T143553033082Z" / "summary.csv"
LATENCY_SUMMARY = ROOT / "research" / "results" / "local_study_summary.csv"


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def decimal_floor_product(left: str, right: str) -> int:
    value = Decimal(left) * Decimal(right)
    return int(value.to_integral_value(rounding=ROUND_FLOOR))


def as_number(value: str):
    if value == "":
        return None
    try:
        return int(value)
    except ValueError:
        return float(value)


def main() -> int:
    deterministic = json.loads(
        (OUT / "exsy_nonllm_deterministic.json").read_text(encoding="utf-8")
    )
    raw = json.loads((OUT / "exsy_nonllm_raw.json").read_text(encoding="utf-8"))
    with RATE_SWEEP.open(newline="", encoding="utf-8-sig") as fh:
        rate_rows = list(csv.DictReader(fh))
    with LATENCY_SUMMARY.open(newline="", encoding="utf-8-sig") as fh:
        latency_rows = list(csv.DictReader(fh))

    comparisons = []
    for row in rate_rows:
        if row["status"] != "completed":
            continue
        latency = row["first_analysis_seconds"]
        rps = row["rps"]
        predicted = decimal_floor_product(latency, rps) + 1
        logged_expected = int(float(row["expected_requests_before_patch"]))
        observed = int(row["requests_before_patch"])
        comparisons.append(
            {
                "id": row["id"],
                "repeat": int(row["repeat"]),
                "rps": float(rps),
                "first_analysis_seconds": float(latency),
                "policy_effective_seconds": float(row["policy_effective_seconds"]),
                "predicted_floor_L_times_RPS_plus_1": predicted,
                "logged_expected_requests_before_patch": logged_expected,
                "observed_requests_before_patch": observed,
                "matches_logged_expected": predicted == logged_expected,
                "matches_observed": predicted == observed,
                "observed_minus_predicted": observed - predicted,
            }
        )

    expected_matches = sum(item["matches_logged_expected"] for item in comparisons)
    observed_matches = sum(item["matches_observed"] for item in comparisons)
    result = {
        "formula": "floor(L * RPS) + 1",
        "L_definition": "existing rate-sweep first_analysis_seconds, the same latency used by run_rate_sweep.py exposure_model",
        "sources": {
            "rate_sweep_summary": str(RATE_SWEEP.relative_to(ROOT)).replace("\\", "/"),
            "rate_sweep_summary_sha256": sha256(RATE_SWEEP),
            "latency_summary": str(LATENCY_SUMMARY.relative_to(ROOT)).replace("\\", "/"),
            "latency_summary_sha256": sha256(LATENCY_SUMMARY),
            "source_implementation": "experiments/run_rate_sweep.py::exposure_model",
        },
        "rate_sweep_comparison": {
            "rows": len(comparisons),
            "completed_rows": len(comparisons),
            "logged_expectation_matches": expected_matches,
            "logged_expectation_match_rate": round(expected_matches / len(comparisons), 4),
            "observed_request_matches": observed_matches,
            "observed_request_match_rate": round(observed_matches / len(comparisons), 4),
            "observed_mismatch_rows": [
                item for item in comparisons if not item["matches_observed"]
            ],
            "rows_detail": comparisons,
        },
        "latency_context": [
            {
                "mode": row["mode"],
                "http_p50_ms": as_number(row["http_p50_ms"]),
                "http_p95_ms": as_number(row["http_p95_ms"]),
                "decision_p95_ms": as_number(row["decision_p95_ms"]),
                "mean_wall_seconds": as_number(row["mean_wall_seconds"]),
                "llm_calls": as_number(row["llm_calls"]),
            }
            for row in latency_rows
        ],
    }
    (OUT / "window_timing_comparison.json").write_text(
        json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )

    stage_result = {
        "profile": raw["meta"]["profile"],
        "seed": raw["meta"]["seed"],
        "llm_calls": 0,
        "llm_backend": "not invoked",
        "docker": False,
        "script_sha256": raw["meta"]["script_sha256"],
        "duration_seconds": raw["meta"]["duration_seconds"],
        "timings_seconds": raw["meta"]["timings_seconds"],
        "window": {
            "formula": deterministic["window"]["config"]["formula"],
            "cells": deterministic["window"]["deterministic_summary"]["cells"],
            "boundary_violations": deterministic["window"]["deterministic_summary"]["boundary_violations"],
            "exact_matches": deterministic["window"]["deterministic_summary"]["exact_matches"],
            "integer_boundary_cells": deterministic["window"]["deterministic_summary"]["integer_boundary_cells"],
            "integer_boundary_cells_pass": deterministic["window"]["deterministic_summary"]["integer_boundary_cells_pass"],
            "poisson": deterministic["window"]["pooled"]["poisson"],
            "bursty": deterministic["window"]["pooled"]["bursty"],
        },
        "csic": {
            "status": deterministic["csic"]["status"],
            "dataset": deterministic["csic"]["dataset"],
            "revision": deterministic["csic"]["mirror_revision"],
            "split": deterministic["csic"]["split"],
            "test_rows": deterministic["csic"]["rows"],
            "groups": {
                label: deterministic["csic"]["groups"][label]
                for label in ("GET", "POST", "Combined (GET+POST)")
            },
        },
        "window_timing_comparison": result["rate_sweep_comparison"],
    }
    (OUT / "stage_c_results.json").write_text(
        json.dumps(stage_result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )

    mismatch = result["rate_sweep_comparison"]["observed_mismatch_rows"]
    report = (
        "# Stage C Window/Timing Comparison\n\n"
        "Formula: `floor(L * RPS) + 1`; `L` is the existing rate-sweep `first_analysis_seconds`.\n\n"
        f"- Completed rate-sweep rows: {len(comparisons)}\n"
        f"- Formula vs logged expectation: {expected_matches}/{len(comparisons)} match\n"
        f"- Formula vs observed pre-patch requests: {observed_matches}/{len(comparisons)} match\n"
        f"- Observed mismatches: {len(mismatch)}; retained in `window_timing_comparison.json` without adjustment.\n"
        "- Existing local-study HTTP and decision latency context is retained in the same JSON.\n"
    )
    (OUT / "window_timing_comparison.md").write_text(report, encoding="utf-8")

    checksum_name = "SHA256SUMS_stage_c.txt"
    verification_name = "stage_c_checksum_verification.json"
    files = sorted(
        path for path in OUT.iterdir()
        if path.is_file() and path.name not in {checksum_name, verification_name}
    )
    lines = [f"{sha256(path)}  {path.name}" for path in files]
    (OUT / checksum_name).write_text("\n".join(lines) + "\n", encoding="utf-8")
    checks = []
    for line in lines:
        expected, name = line.split("  ", 1)
        actual = sha256(OUT / name)
        checks.append({"file": name, "expected": expected, "actual": actual, "ok": expected == actual})
    (OUT / verification_name).write_text(
        json.dumps(
            {
                "manifest": checksum_name,
                "excluded_from_manifest": [checksum_name, verification_name],
                "files_checked": len(checks),
                "all_ok": all(item["ok"] for item in checks),
                "checks": checks,
            },
            indent=2,
        ) + "\n",
        encoding="utf-8",
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
