"""What a person does in the cockpit must act on the finding that they look at. Needs `node`."""

from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Optional

from core import render_board
from test_multi_pr import change, finding, pr, review

PAGE = Path(__file__).with_name("cockpit_page.js")


@unittest.skipUnless(shutil.which("node"), "node is not installed")
class CockpitActionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        entries = [(pr(1), change("svc/a.py", 10, "y = 1")), (pr(2), change("svc/a.py", 200, "k = 1") + change("svc/b.py", 10, "k = 1"))]
        found = [
            finding("svc/a.py", 11, id="F-1", title="First", severity="HIGH"),
            finding("svc/a.py", 201, id="F-2", title="Second", severity="MEDIUM"),
            finding("svc/b.py", 11, id="F-3", title="Third", severity="MEDIUM"),
        ]
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.html = Path(cls.tmp.name) / "cockpit.html"
        cls.html.write_text(render_board.render_html(review(entries, found))[0], encoding="utf-8")

    def play(self, *scenarios: list, html: Optional[Path] = None) -> list:
        run = subprocess.run(["node", str(PAGE), str(html or self.html), json.dumps(scenarios)], capture_output=True, text=True, timeout=60)
        self.assertEqual(run.returncode, 0, run.stderr[-1500:])
        return json.loads(run.stdout)

    def check_decisions(self, *cases: tuple) -> None:
        """Each case: the steps, and the decisions that must be sent afterwards."""
        for (steps, expected), result in zip(cases, self.play(*(steps for steps, _ in cases))):
            self.assertEqual({item["id"]: item["disposition"] for item in result["items"]}, expected, steps)

    def test_a_key_acts_on_the_finding_in_focus(self) -> None:
        j, d = ("key", "j"), ("key", "d")
        self.check_decisions(
            ([j, j, d], {"F-2": "dismiss"}),
            # a filter keeps the focus on the finding, or drops it with the finding
            ([j, j, ("click", "MEDIUM"), d], {"F-2": "dismiss"}),
            ([j, j, ("type", "second"), d], {"F-2": "dismiss"}),
            ([j, ("click", "MEDIUM"), d], {}),
            ([j, ("type", "third"), d], {}),
            # a link to a finding moves the focus there
            ([j, ("click", "↗ F-3"), d], {"F-3": "dismiss"}),
            ([("type", "first"), ("click", "↗ F-3"), d], {"F-3": "dismiss"}),
        )

    def test_findings_and_files_belong_to_their_pr(self) -> None:
        card, second, first = self.play(
            [("key", "j"), ("key", "j")],
            [("type", "second"), ("click", "Xem trong Tour")],
            [("type", "first"), ("click", "Xem trong Tour")],
        )
        self.assertIn("app#2 · svc/a.py:201", card["shown"]["text"])
        self.assertRegex(second["shown"]["text"], r"app#2 / svc/a\.py.*k = 1")
        self.assertRegex(first["shown"]["text"], r"app#1 / svc/a\.py.*y = 1")

    def test_a_removed_sql_comment_keeps_the_line_numbers(self) -> None:
        patch = "@@ -10,3 +10,4 @@\n SELECT 1;\n--- old comment\n+-- new comment\n+++ x;\n SELECT 2;\n"
        diff = f"diff --git a/db/q.sql b/db/q.sql\n--- a/db/q.sql\n+++ b/db/q.sql\n{patch}"
        board = review([(pr(1), diff)], [finding("db/q.sql", 11, id="F-1", title="First", severity="HIGH")])
        html = self.html.with_name("sql.html")
        html.write_text(render_board.render_html(board)[0], encoding="utf-8")
        shown = self.play([("click", "Xem trong Tour")], html=html)[0]["shown"]["text"]
        self.assertIn("1010 SELECT 1;11--- old comment11+-- new comment12+++ x;1213 SELECT 2;", shown)


if __name__ == "__main__":
    unittest.main()
