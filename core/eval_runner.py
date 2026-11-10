#!/usr/bin/env python3
"""Golden Regression Eval Harness for Review Kit v3.

Runs the full deterministic pipeline (`diff_slicer` + `probe_runner` +
`spec_ingest` + `findings_verifier`) across curated golden cases for any
profile (e.g. `--profile default` for core cases, `--profile mint` for Mint parity).

Computes Precision, Recall, F1, F2 (weighting recall 2x), and False Positive
Rate (FPR). Under `--strict`, exits non-zero if Precision < 0.90 or Recall < 0.90.
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set

if str(Path(__file__).resolve().parent.parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core import context_pack, diff_slicer, findings_verifier, probe_runner, profile_loader as pl, rk_common as rk, spec_ingest


def evaluate_case(case_path: Path, default_rules: Dict[str, Any]) -> Dict[str, Any]:
    case = json.loads(case_path.read_text(encoding="utf-8"))
    rules = default_rules
    if case.get("profile"):
        rules = rk.load_rules(profile=str(case["profile"]))
    if isinstance(case.get("profile_overrides"), dict) and case["profile_overrides"]:
        rules = pl._deep_merge(rules, case["profile_overrides"])
    pr_inputs = [(p["meta"], p["diff"]) for p in case["prs"]]
    sliced = diff_slicer.slice_diff_texts(pr_inputs, rules)
    probed = probe_runner.run_probes(sliced, rules, enable_local_repo_grep=False)
    qual = probe_runner.run_quality_probes(sliced, rules)

    spec_data = None
    if case.get("spec_markdown") or case.get("spec_figma"):
        with tempfile.TemporaryDirectory() as td:
            docs: List[Path] = []
            if case.get("spec_markdown"):
                mp = Path(td) / "spec.md"
                mp.write_text(case["spec_markdown"], encoding="utf-8")
                docs.append(mp)
            if case.get("spec_figma"):
                fp = Path(td) / "figma-items.json"
                fp.write_text(json.dumps(case["spec_figma"], ensure_ascii=False), encoding="utf-8")
                docs.append(fp)
            spec_data = spec_ingest.ingest_specs(
                spec_id=case["id"],
                doc_paths=docs,
                inline_texts=[],
                slice_data=sliced,
                rules=rules,
                discover_external=False,
            )

    with tempfile.TemporaryDirectory() as td:
        dismissed_path = None
        if case.get("dismissed_records"):
            dismissed_path = Path(td) / "dismissed.jsonl"
            dismissed_path.write_text(
                "\n".join(json.dumps(r) for r in case["dismissed_records"]) + "\n",
                encoding="utf-8",
            )
        prev_board_path = None
        if isinstance(case.get("previous_board"), dict):
            prev_board_path = Path(td) / "prev-review.json"
            prev_board_path.write_text(json.dumps(case["previous_board"], ensure_ascii=False), encoding="utf-8")
        board = findings_verifier.verify_and_assemble(
            slice_data=sliced,
            probe_data=probed,
            rules=rules,
            quality_data=qual,
            spec_data=spec_data,
            lens_outputs=case.get("lens_outputs", []),
            judge_data=case.get("judge_data"),
            tier=case.get("tier", "auto"),
            dismissed_path=dismissed_path,
            bot_patterns_path=Path(td) / "none.md",
            previous_review_path=prev_board_path,
        )

    actual_rules: Set[str] = {str(f.get("rule_id", "")) for f in board["findings"]}
    expected_rules: Set[str] = set(case.get("expected_rules", []))
    forbidden_rules: Set[str] = set(case.get("forbidden_rules", []))
    allow_extra: Set[str] = set(case.get("allowed_extra_rules", []))

    tp_set = actual_rules & expected_rules
    fn_set = expected_rules - actual_rules
    fp_set = (actual_rules - expected_rules - allow_extra) | (actual_rules & forbidden_rules)

    extra_checks_ok = True
    extra_errors: List[str] = []
    if case.get("expect_verdict") and board["verdict"]["status"] != case["expect_verdict"]:
        extra_checks_ok = False
        extra_errors.append(
            f"verdict mismatch: got {board['verdict']['status']}, expected {case['expect_verdict']}"
        )
    if case.get("expect_biz_status") and board["scorecards"]["business_accuracy"]["status"] != case["expect_biz_status"]:
        extra_checks_ok = False
        extra_errors.append(
            f"biz_accuracy.status mismatch: got {board['scorecards']['business_accuracy']['status']}, expected {case['expect_biz_status']}"
        )
    if case.get("expect_min_suppressed") is not None:
        if len(board.get("suppressed_findings", [])) < int(case["expect_min_suppressed"]):
            extra_checks_ok = False
            extra_errors.append(
                f"expected >= {case['expect_min_suppressed']} suppressed findings, got {len(board.get('suppressed_findings', []))}"
            )
    if case.get("expect_max_spec_reqs") is not None and spec_data is not None:
        req_cnt = len(spec_data.get("requirements", []))
        if req_cnt > int(case["expect_max_spec_reqs"]):
            extra_checks_ok = False
            extra_errors.append(
                f"spec noise regression: got {req_cnt} requirements, expected <= {case['expect_max_spec_reqs']}"
            )
    if isinstance(case.get("expect_platform_check_planes"), list):
        got_planes = [str(pc.get("plane") or "") for pc in (board.get("blast_radius") or {}).get("platform_checks") or []]
        for ep in case["expect_platform_check_planes"]:
            if ep not in got_planes:
                extra_checks_ok = False
                extra_errors.append(f"missing platform_checks plane {ep!r}; got {got_planes}")
    if isinstance(case.get("expect_delta"), dict):
        ds = board.get("delta_summary") or {}
        for k, v in case["expect_delta"].items():
            if ds.get(k) != v:
                extra_checks_ok = False
                extra_errors.append(f"delta_summary.{k} mismatch: got {ds.get(k)!r}, expected {v!r}")
    if isinstance(case.get("expect_pack_conventions"), list):
        pack = context_pack.build_llm_pack(
            slice_data=sliced,
            rules=rules,
            probe_data=probed,
            quality_data=qual,
            spec_data=spec_data,
        )
        got_cids = [str(c.get("id") or "") for c in (pack.get("project_conventions") or [])]
        if sorted(got_cids) != sorted(case["expect_pack_conventions"]):
            extra_checks_ok = False
            extra_errors.append(
                f"llm-pack project_conventions mismatch: got {got_cids}, expected {case['expect_pack_conventions']}"
            )

    return {
        "id": case["id"],
        "description": case.get("description", ""),
        "profile": rules.get("id", "default"),
        "tp": len(tp_set),
        "fp": len(fp_set),
        "fn": len(fn_set),
        "expected": sorted(expected_rules),
        "actual": sorted(actual_rules),
        "missing": sorted(fn_set),
        "false_positives": sorted(fp_set),
        "suppressed_count": len(board.get("suppressed_findings", [])),
        "verdict": board["verdict"]["status"],
        "code_quality_grade": board["scorecards"]["code_quality"]["grade"],
        "business_accuracy_grade": board["scorecards"]["business_accuracy"]["grade"],
        "extra_checks_ok": extra_checks_ok,
        "extra_errors": extra_errors,
    }
