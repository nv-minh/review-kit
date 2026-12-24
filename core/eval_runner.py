#!/usr/bin/env python3
"""Golden Regression Eval Harness for Review Kit v3.

Runs the full deterministic pipeline (`diff_slicer` + `probe_runner` +
`spec_ingest` + `findings_verifier`) across curated golden cases for any
profile (e.g. `--profile default` for core cases, `--profile mint` for Mint parity).

Computes Precision, Recall, F1, F2 (weighting recall 2x), and the False
Discovery Rate (FDR = FP / (TP + FP) = 1 - Precision). The suite has no true
negatives, so a classic false positive rate is not defined.
Under `--strict`, exits non-zero if any case fails, Precision < 0.90 or Recall < 0.90.
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set

if str(Path(__file__).resolve().parent.parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core import context_pack, diff_slicer, findings_verifier, probe_runner, profile_loader as pl, rk_common as rk, spec_ingest


def finding_signature(f: Dict[str, Any]) -> str:
    """One readable line per finding, as listed in a case's `expected_findings`."""
    return f"{f.get('severity')} {f.get('rule_id')} {f.get('repo')}:{f.get('file')}:{f.get('line')}"


def evaluate_case(case_path: Path, default_rules: Dict[str, Any]) -> Dict[str, Any]:
    case = rk.load_json_object(case_path, "eval case")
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
    if isinstance(case.get("expected_findings"), list):
        got_findings = Counter(finding_signature(f) for f in board["findings"])
        want_findings = Counter(str(s) for s in case["expected_findings"])
        for sig in sorted((want_findings - got_findings).elements()):
            extra_checks_ok = False
            extra_errors.append(f"missing finding: {sig}")
        for sig in sorted((got_findings - want_findings).elements()):
            extra_checks_ok = False
            extra_errors.append(f"unexpected finding: {sig}")
    if case.get("expect_verdict") and board["verdict"]["status"] != case["expect_verdict"]:
        extra_checks_ok = False
        extra_errors.append(
            f"verdict mismatch: got {board['verdict']['status']} ({board['verdict']['headline']}), expected {case['expect_verdict']}"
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


def case_passed(r: Dict[str, Any]) -> bool:
    return r["fp"] == 0 and r["fn"] == 0 and bool(r["extra_checks_ok"])


def run_eval_suite(cases_dir: Path, rules: Dict[str, Any]) -> Dict[str, Any]:
    case_files = sorted(cases_dir.glob("*.json"))
    if not case_files:
        raise rk.ReviewKitError(f"no golden eval case JSON files found in {cases_dir}")
    results = [evaluate_case(p, rules) for p in case_files]
    tot_tp = sum(r["tp"] for r in results)
    tot_fp = sum(r["fp"] for r in results)
    tot_fn = sum(r["fn"] for r in results)
    precision = (tot_tp / (tot_tp + tot_fp)) if (tot_tp + tot_fp) > 0 else 1.0
    recall = (tot_tp / (tot_tp + tot_fn)) if (tot_tp + tot_fn) > 0 else 1.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    f2 = (5 * precision * recall / (4 * precision + recall)) if (4 * precision + recall) > 0 else 0.0
    false_discovery_rate = (tot_fp / (tot_tp + tot_fp)) if (tot_tp + tot_fp) > 0 else 0.0
    all_extra_ok = all(r["extra_checks_ok"] for r in results)

    return {
        "schema": "review-kit.eval-report.v1",
        "cases_dir": str(cases_dir),
        "profile": rules.get("id", "default"),
        "case_count": len(results),
        "totals": {"tp": tot_tp, "fp": tot_fp, "fn": tot_fn},
        "metrics": {
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1": round(f1, 4),
            "f2": round(f2, 4),
            "false_discovery_rate": round(false_discovery_rate, 4),
        },
        "all_extra_checks_ok": all_extra_ok,
        "failed_cases": [r["id"] for r in results if not case_passed(r)],
        "cases": results,
    }


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(description="Run Review Kit golden regression eval suite.")
    ap.add_argument(
        "--cases",
        default=str(rk.KIT_ROOT / "evals" / "core-cases"),
        help="Directory containing golden case JSON files",
    )
    ap.add_argument("--profile", help="Profile name or path to profile.json (default: default)")
    ap.add_argument("--rules", help="Legacy alias for --profile")
    ap.add_argument("--strict", action="store_true", help="Exit non-zero if any case fails, Precision < 0.90, Recall < 0.90, or extra checks fail")
    ap.add_argument("--min-precision", type=float, default=0.90)
    ap.add_argument("--min-recall", type=float, default=0.90)
    ap.add_argument("--out", help="Optional JSON report path")
    return ap.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    rules = rk.load_rules(
        Path(args.rules) if args.rules else None,
        profile=args.profile or "default",
    )
    report = run_eval_suite(Path(args.cases), rules)
    m = report["metrics"]
    t = report["totals"]

    print(f"Review Kit Golden Eval ({report['case_count']} cases, profile={report['profile']})")
    print("-" * 76)
    for r in report["cases"]:
        status = "PASS" if case_passed(r) else "FAIL"
        print(
            f"[{status}] {r['id']} | TP={r['tp']} FP={r['fp']} FN={r['fn']} "
            f"| Verdict={r['verdict']} CQ={r['code_quality_grade']} BIZ={r['business_accuracy_grade']}"
        )
        if r["missing"]:
            print(f"       missing expected rules: {r['missing']}")
        if r["false_positives"]:
            print(f"       unexpected/forbidden rules: {r['false_positives']}")
        for err in r["extra_errors"]:
            print(f"       extra check failed: {err}")
    print("-" * 76)
    print(
        f"TOTAL: TP={t['tp']} FP={t['fp']} FN={t['fn']} | "
        f"Precision={m['precision']*100:.1f}% Recall={m['recall']*100:.1f}% "
        f"F1={m['f1']*100:.1f}% F2={m['f2']*100:.1f}% FDR={m['false_discovery_rate']*100:.1f}%"
    )

    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    if args.strict:
        if report["failed_cases"]:
            print(f"STRICT: {len(report['failed_cases'])} failing case(s): {', '.join(report['failed_cases'])}")
            return 1
        if m["precision"] < args.min_precision or m["recall"] < args.min_recall or not report["all_extra_checks_ok"]:
            return 1
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except rk.ReviewKitError as exc:
        sys.stderr.write(f"error: {exc}\n")
        raise SystemExit(1)
