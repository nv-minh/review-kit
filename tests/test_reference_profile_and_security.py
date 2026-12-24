#!/usr/bin/env python3
"""Reference multi-repo profile parity + optimization & security regression tests."""

from __future__ import annotations

import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path

KIT_ROOT = Path(__file__).resolve().parent.parent
if str(KIT_ROOT) not in sys.path:
    sys.path.insert(0, str(KIT_ROOT))

from core import (  # noqa: E402
    clean_runs,
    context_pack,
    diff_slicer,
    render_board,
    review_action,
    rk_common as rk,
    spec_ingest,
)


def _minimal_png_bytes() -> bytes:
    return b"\x89PNG\r\n\x1a\n" + struct.pack(">I", 13) + b"IHDR" + b"\x00" * 17


class ReferenceProfileAndSecurityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.example = rk.load_rules(profile="example-microservices")

    def test_context_pack_language_gated_ssot_and_routing(self) -> None:
        diff_fe = (
            "diff --git a/src/containers/Billing/Panel.tsx b/src/containers/Billing/Panel.tsx\n"
            "new file mode 100644\n--- /dev/null\n+++ b/src/containers/Billing/Panel.tsx\n"
            "@@ -0,0 +1,4 @@\n+export const Panel = () => <div>ok</div>;\n"
        )
        sliced = diff_slicer.slice_diff_texts(
            [({"owner": "acme-cloud", "repo": "acme-web", "number": 100, "id": "acme-web#100", "title": "ACME-404 UI", "author": "alice"}, diff_fe)],
            self.example,
            perspective="peer",
            reviewer_login="bob",
        )
        pack = context_pack.build_llm_pack(slice_data=sliced, rules=self.example)
        self.assertEqual(pack["languages"], ["ts"])
        documents = [*pack["recommended_ssot_docs"], *pack.get("ssot_docs_not_found", [])]  # the example has no such files
        self.assertTrue(any("frontend-conventions.md" in d for d in documents))
        self.assertFalse(any("go-standards.md" in d for d in documents))
        self.assertIn("rk-brief", pack["routing"]["active_lenses"])
        self.assertNotIn("rk-impact", pack["routing"]["active_lenses"])

    def test_render_board_image_security_blocks_traversal_and_bad_magic(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            allowed = Path(td) / "allowed"
            outside = Path(td) / "outside"
            allowed.mkdir()
            outside.mkdir()

            good_png = allowed / "good.png"
            good_png.write_bytes(_minimal_png_bytes())
            fake_png = allowed / "fake.png"
            fake_png.write_text("SECRET_TEXT_NOT_PNG", encoding="utf-8")
            outside_png = outside / "secret.png"
            outside_png.write_bytes(_minimal_png_bytes())

            board = {
                "schema": "review-kit.board.v1",
                "review_id": "sec-test",
                "generated_at": "2026-12-16T00:00:00Z",
                "title": "Sec Test",
                "verdict": {"status": "LOOKS_GOOD", "highest_severity": "CLEAN", "headline": "ok"},
                "prs": [],
                "summary": {},
                "impact_vector": [],
                "reading_tour": [],
                "findings": [],
                "ticket_brief": {
                    "schema": "review-kit.brief.v1",
                    "perspective": "peer",
                    "biz_summary": {
                        "ui_figma_highlights": [
                            {"screen": "S1", "node": "1:1", "url": "https://figma.com/design/abc/x?node-id=1-1", "screenshot_path": str(good_png)},
                            {"screen": "S2", "node": "1:2", "url": "https://figma.com/design/abc/x?node-id=1-2", "screenshot_path": str(fake_png)},
                            {"screen": "S3", "node": "1:3", "url": "https://figma.com/design/abc/x?node-id=1-3", "screenshot_path": str(outside_png)},
                        ]
                    },
                },
            }
            html, _ = render_board.render_html(board, rules=self.example, allowed_image_roots=[allowed])
            self.assertIn("data:image/png;base64,", html)
            self.assertNotIn("SECRET_TEXT_NOT_PNG", html)
            self.assertEqual(html.count("data:image/png;base64,"), 1)

    def test_review_action_http422_guard_and_idempotency(self) -> None:
        review = {
            "schema": "review-kit.board.v1",
            "review_id": "demo-42",
            "review_perspective": "peer",
            "prs": [{"id": "api#42", "repo": "api", "number": 42, "sha": "abc123", "url": "https://github.com/acme/api/pull/42"}],
            "reading_tour": [
                {
                    "stop_no": 1,
                    "layer_id": "L3",
                    "title": "Domain",
                    "est_minutes": 2.0,
                    "files": [{"repo": "api", "filename": "a.go", "patch_preview": "@@ -1,2 +1,4 @@\n+line1\n+line2\n+line3\n+line4\n"}],
                }
            ],
            "findings": [
                {"id": "F-1", "rule_id": "QUAL-GO-ERR-EQ", "category": "QUALITY", "severity": "HIGH", "repo": "api", "pr_id": "api#42", "file": "a.go", "line": 2, "title": "in diff", "draft_comment": "Use errors.Is"},
                {"id": "F-2", "rule_id": "QUAL-GO-ERR-EQ", "category": "QUALITY", "severity": "HIGH", "repo": "api", "pr_id": "api#42", "file": "a.go", "line": 999, "title": "outside diff", "draft_comment": "Outside hunk"},
                {"id": "F-3", "rule_id": "RK-STALE-BASE", "category": "IMPACT", "severity": "BLOCKER", "repo": "api", "pr_id": "api#42", "file": "a.go", "line": 1, "title": "dirty", "draft_comment": "Rebase please"},
            ],
        }
        decisions = {
            "schema": "review-kit.decisions.v1",
            "review_id": "demo-42",
            "overall_action": "request_changes",
            "items": [
                {"id": "F-1", "disposition": "comment"},
                {"id": "F-2", "disposition": "question"},
                {"id": "F-3", "disposition": "comment"},
                {"id": "F-1", "disposition": "dismiss", "note": "intentional"},
            ],
        }
        plan = review_action.build_action_plan(review, decisions)
        dr = plan["draft_reviews"][0]
        self.assertNotIn("event", dr["payload"])
        self.assertEqual(dr["owner"], "acme")
        self.assertEqual(len(dr["payload"]["comments"]), 1)
        self.assertEqual(dr["payload"]["comments"][0]["line"], 2)
        self.assertIn("a.go:999", dr["payload"]["body"])
        self.assertIn("Rebase please", dr["payload"]["body"])

        with tempfile.TemporaryDirectory() as td:
            out_dir = Path(td) / "out"
            fb_dir = Path(td) / "fb"
            review_action.execute_plan(plan, out_dir=out_dir, feedback_dir=fb_dir, review_data=review, decisions_data=decisions, rules=self.example)
            review_action.execute_plan(plan, out_dir=out_dir, feedback_dir=fb_dir, review_data=review, decisions_data=decisions, rules=self.example)
            metrics = json.loads((fb_dir / "metrics.json").read_text(encoding="utf-8"))
            self.assertEqual(metrics["schema"], "review-kit.rule-metrics.v1")
            self.assertEqual(metrics["recorded_reviews"], ["demo-42"])
            dismiss_lines = (fb_dir / "dismissed.jsonl").read_text(encoding="utf-8").strip().splitlines()
            self.assertEqual(len(dismiss_lines), 1)

    def test_spec_ingest_col_role_and_clean_runs_safety(self) -> None:
        md = (
            "# Spec\n\n"
            "| Section | Notes |\n|---|---|\n| Auth | Check role before deleting records |\n\n"
            "```sql\n-- | Fake | Table |\n```\n"
        )
        spec = spec_ingest.ingest_specs(
            spec_id="t1", doc_paths=[], inline_texts=[md], slice_data=None, rules=self.example, discover_external=False
        )
        self.assertEqual(spec["schema"], "review-kit.spec.v1")
        self.assertEqual(spec["field_mappings"], [])

        with tempfile.TemporaryDirectory() as td:
            runs = Path(td) / "runs"
            for name in ("r1", "r2", "r3"):
                d = runs / name
                d.mkdir(parents=True)
                (d / "slice.json").write_text("{}", encoding="utf-8")
            dry = clean_runs.apply_run_cleanup(runs, keep=1, protect=["r1"], apply=False)
            self.assertEqual(len(dry["prune_candidates"]), 1)
            self.assertTrue((runs / "r2").is_dir())
            applied = clean_runs.apply_run_cleanup(runs, keep=1, protect=["r1"], apply=True)
            self.assertEqual(len(applied["deleted"]), 1)
            self.assertTrue((runs / "r1").is_dir())


if __name__ == "__main__":
    unittest.main()
