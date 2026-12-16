#!/usr/bin/env python3
"""Tests for the audit ledger (`core.audit_logger`) and `core.audit_report` KPI math."""

from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

KIT_ROOT = Path(__file__).resolve().parent.parent
if str(KIT_ROOT) not in sys.path:
    sys.path.insert(0, str(KIT_ROOT))

from core import audit_logger as al  # noqa: E402
from core import audit_report as ar  # noqa: E402
from core import rk_common as rk  # noqa: E402


def _ev(etype, rid, *, ts="2026-12-01T10:00:00Z", round_key="", **payload):
    p = dict(payload)
    if round_key:
        p["round_key"] = round_key
    return {"event_type": etype, "review_id": rid, "ts": ts, "profile_id": "default", "payload": p}


def _board(review_id="api-7", sha="aaa111", previous=""):
    board = {
        "schema": "review-kit.board.v1",
        "review_id": review_id,
        "profile_id": "default",
        "mode": "deterministic-baseline",
        "title": "t",
        "prs": [{"id": "api#7", "repo": "api", "number": 7, "sha": sha}],
        "findings": [],
        "summary": {},
        "verdict": {"status": "LOOKS_GOOD"},
    }
    if previous:
        board["delta_summary"] = {"previous_review_id": previous, "resolved_count": 0, "still_open_count": 0, "new_count": 0}
    return board


class KpiDedupTests(unittest.TestCase):
    def test_same_review_verified_in_two_modes_counts_once(self):
        events = [
            _ev("review_verified", "api-7", ts="2026-12-01T10:00:00Z", delta_active=True, mode="deterministic-baseline", prod_loc=10),
            _ev("review_verified", "api-7", ts="2026-12-01T11:00:00Z", delta_active=True, mode="verified-ai-review", prod_loc=10),
        ]
        k = ar._aggregate_core_kpis(events)
        self.assertEqual(k["total_reviews"], 1)
        self.assertEqual(k["delta_reviews"], 1)
        self.assertEqual(k["delta_pct"], 100.0)
        self.assertEqual(k["total_prod_loc"], 10)

    def test_prepare_only_reviews_are_counted_next_to_verified_ones(self):
        events = [
            _ev("prepare_completed", "api-7", prod_loc=5),
            _ev("review_verified", "api-7", prod_loc=5, code_quality_score=90),
            _ev("prepare_completed", "web-9", prod_loc=20),
        ]
        k = ar._aggregate_core_kpis(events)
        self.assertEqual(k["total_reviews"], 2)
        self.assertEqual(k["total_prod_loc"], 25)

    def test_round_two_is_a_separate_review(self):
        events = [
            _ev("review_verified", "api-7", round_key="r1", delta_active=False, prod_loc=10),
            _ev("review_verified", "api-7", round_key="r2", delta_active=True, prod_loc=4),
        ]
        k = ar._aggregate_core_kpis(events)
        self.assertEqual(k["total_reviews"], 2)
        self.assertEqual(k["delta_reviews"], 1)
        self.assertEqual(k["delta_pct"], 50.0)

    def test_scores_use_latest_verify_per_review_only(self):
        events = [
            _ev("review_verified", "api-7", ts="2026-12-01T10:00:00Z", code_quality_score=40),
            _ev("review_verified", "api-7", ts="2026-12-01T11:00:00Z", code_quality_score=80),
        ]
        self.assertEqual(ar._aggregate_core_kpis(events)["avg_code_quality_score"], 80.0)

    def test_build_report_runs_on_deduped_events(self):
        events = [
            _ev("review_verified", "api-7", delta_active=True, severity_counts={"BLOCKER": 1}, findings=[], suppressed=[]),
            _ev("review_verified", "api-7", ts="2026-12-01T12:00:00Z", delta_active=True, severity_counts={"BLOCKER": 1}, findings=[], suppressed=[]),
        ]
        report = ar.build_audit_report(events)
        self.assertEqual(report["kpis"]["total_reviews"], 1)
        self.assertEqual(report["kpis"]["blocker_crit_catches"], 1)


class EventIdentityTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="rk-audit-test-")).resolve()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        patcher = mock.patch.dict(os.environ, {"REVIEW_KIT_AUDIT_LOG": "1"})
        patcher.start()
        self.addCleanup(patcher.stop)

    def _read(self):
        events = ar._read_jsonl_events(sorted(self.tmp.glob("events-*.jsonl")))
        return events

    def test_round_two_does_not_overwrite_round_one(self):
        al.record_verify_event(_board(sha="aaa111"), audit_dir=self.tmp, ts="2026-12-01T10:00:00Z")
        al.record_verify_event(_board(sha="bbb222", previous="api-7"), audit_dir=self.tmp, ts="2026-12-02T10:00:00Z")
        events = self._read()
        self.assertEqual(len(events), 2)
        self.assertEqual(len({e["event_id"] for e in events}), 2)
        self.assertEqual(ar._aggregate_core_kpis(events)["total_reviews"], 2)

    def test_identical_rerun_is_idempotent(self):
        for _ in range(2):
            al.record_verify_event(_board(sha="aaa111"), audit_dir=self.tmp, ts="2026-12-01T10:00:00Z")
        self.assertEqual(len(self._read()), 1)


class WindowValidationTests(unittest.TestCase):
    def test_month_thirteen_is_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(rk.ReviewKitError):
                ar.load_window_events(Path(td), month="2026-13")
            with self.assertRaises(rk.ReviewKitError):
                ar.load_window_events(Path(td), month="2026-00")

    def test_valid_month_is_accepted(self):
        with tempfile.TemporaryDirectory() as td:
            ev, prev, label, _ = ar.load_window_events(Path(td), month="2026-12")
            self.assertEqual((ev, label), ([], "2026-12"))

    def test_last_accepts_plain_and_d_suffix(self):
        self.assertEqual(ar.parse_args(["summary", "--last", "30"]).last, 30)
        self.assertEqual(ar.parse_args(["summary", "--last", "30d"]).last, 30)

    def test_last_rejects_garbage(self):
        with self.assertRaises(SystemExit):
            ar.parse_args(["summary", "--last", "soon"])


if __name__ == "__main__":
    unittest.main()
