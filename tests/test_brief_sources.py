"""What an AI says about the flow, the rules, the technical change and the impact: `rk verify` looks up where it comes from."""

from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from typing import Optional

from core import diff_slicer, findings_verifier as fv, probe_runner, rk_common as rk
from security_test_support import RULES
from test_multi_pr import change, pr

SPEC = {
    "schema": "review-kit.spec.v1", "spec_id": "s", "generated_at": "",
    "sources": [
        {"type": "markdown", "title": "ORD-412.md", "ref": "docs/ORD-412.md", "status": "parsed"},
        {"type": "confluence", "title": "Price list", "ref": "https://acme.example/wiki/9", "status": "unavailable"},
    ],
    "requirements": [
        {"id": "REQ-01", "category": "functional", "title": "Refund a part", "statement": "An agent can refund a part.", "source_ref": "md:ORD-412.md#L7"},
        {"id": "AC2", "category": "functional", "title": "Limit", "statement": "Not more than the total.", "source_ref": "md:ORD-412.md#L8"},
        {"id": "REQ-02", "category": "functional", "title": "Says the author", "statement": "It is faster.", "source_ref": "pr:app#1#L2"},
    ],
    "business_rules": [{"id": "RULE-01", "rule_name": "Above 500 USD", "expected_outcome": "a manager", "source_ref": "xlsx:Rules, 2026.xlsx:Sheet (1)!R3"}],
    "ui_states": [{"id": "UI-01", "screen": "Refund", "label": "Amount", "figma_node": "12:480", "source_ref": "figma:Refund:12:480"}],
}
GONE = "diff --git a/svc/gone.py b/svc/gone.py\n--- a/svc/gone.py\n+++ /dev/null\n@@ -1,2 +0,0 @@\n-x = 1\n-y = 2\n"
MAIL = "diff --git a/svc/mail.py b/svc/mail.py\n--- a/svc/mail.py\n+++ b/svc/mail.py\n@@ -20,4 +30,2 @@\n a = 1\n-send(mail)\n-log(mail)\n b = 2\n"
DIFF = change("svc/a.py", 10, "y = 1") + change("web/app/(shop)/page.py", 40, "k = 1") + GONE + MAIL  # shows the lines 10-11, 40-41, and 30-31 that were 20-23

CODE = ("svc/a.py:11", "./svc/a.py:10", "app/svc/a.py:11", "app#1:svc/a.py:11", "a.py:11", "svc/a.py#L11", "svc/a.py:10-11", "svc/a.py:10,11", "svc/a.py", "web/app/(shop)/page.py:41", "svc/gone.py:2",
        "svc/mail.py:-21", "mail.py:-21-22", "svc/mail.py:-21,-22", "svc/mail.py#L-22", "svc/mail.py:31", "svc/gone.py:-2")  # a minus: the number that the line had in the old file
IN_THE_SPEC = ("REQ-01", "req-1", "AC2", "RULE-01", "UI-01", "12:480", "md:ORD-412.md#L7", "xlsx:Rules, 2026.xlsx:Sheet (1)!R3", "ORD-412.md", "REQ-01 (a part, not all)")
FROM_THE_AUTHOR = ("app#1", "#1", "https://github.com/acme/app/pull/1", "REQ-02")
INVENTED = ("REQ-9", "AC22", "svc/nope.py:3", "svc/a.py:99", "b.py:11", "app#9", "Price list", "Refund spec §2.3")


def verify(brief: Optional[dict] = None, lens: Optional[dict] = None, *, spec: Optional[dict] = SPEC, probe: Optional[dict] = None) -> dict:
    """The board of a small pull request with this brief and this result of `rk-impact`."""
    sliced = diff_slicer.slice_diff_texts([(pr(1, body="It is faster."), DIFF)], RULES)
    probes = {**probe_runner.run_probes(sliced, RULES, enable_local_repo_grep=False), **(probe or {})}
    lenses = [{"schema": "review-kit.lens.v1", "lens": "impact", **lens}] if lens else []
    return fv.verify_and_assemble(slice_data=sliced, probe_data=probes, rules=RULES, spec_data=spec, brief_data=brief, lens_outputs=lenses)


def flow(*steps: object, **more: object) -> dict:
    """The board of a brief with these steps."""
    return verify({"biz_summary": {"user_flow": list(steps)}}, **more)


def steps_of(board: dict) -> list:
    return board["ticket_brief"]["biz_summary"]["user_flow"]


class SourceTests(unittest.TestCase):
    def doubts(self, refs: tuple, **step: str) -> dict:
        """The mark that a step gets for each of these references, and how often the reference is in a warning."""
        board = flow(*({"action": f"step {n}", "source_ref": ref, **step} for n, ref in enumerate(refs)))
        warnings = board.get("warnings", [])
        self.assertEqual([w for w in warnings if not w.startswith("Brief: ")], [])
        return {str(ref): (row.get("doubt"), sum(f"`{ref}`" in w for w in warnings)) for ref, row in zip(refs, steps_of(board))}

    def test_a_source_that_exists_leaves_no_mark(self) -> None:
        refs = (*CODE, *IN_THE_SPEC, *FROM_THE_AUTHOR, "REQ-01, svc/a.py:11", "AC2; a.py:10", ("REQ-01", "svc/a.py:11"))
        self.assertEqual(self.doubts(refs), {str(ref): (None, 0) for ref in refs})

    def test_an_invented_source_is_marked_and_named(self) -> None:
        self.assertEqual(self.doubts(INVENTED), {ref: ("not_found", 1) for ref in INVENTED})

    def test_one_invented_source_among_others_is_enough(self) -> None:
        board = flow({"action": "a", "source_ref": "REQ-01, REQ-9"})
        self.assertEqual(steps_of(board)[0]["doubt"], "not_found")
        (warning,) = board["warnings"]
        self.assertIn("`REQ-9`", warning)
        self.assertNotIn("REQ-01", warning)

    def test_a_warning_says_what_to_correct(self) -> None:
        def warning(ref: str, **more: object) -> str:
            return flow({"action": "refunds the money", "source_ref": ref}, **more)["warnings"][0]

        self.assertIn('"refunds the money"', warning("REQ-9"))
        self.assertIn("does not show line 99", warning("svc/a.py:99"))
        self.assertNotIn("-99", warning("svc/a.py:99"))
        self.assertIn("a removed line is written `svc/mail.py:-21`", warning("svc/mail.py:21"))
        self.assertIn("does not show line 30 of the old file", warning("svc/mail.py:-30"))
        self.assertIn("--spec", warning("REQ-01", spec=None))

    def test_no_source_is_a_guess_and_no_warning(self) -> None:
        board = flow({"action": "a"}, {"action": "b", "source_ref": ""}, {"action": "c", "source_ref": None}, {"action": "d", "source_ref": []}, "e")
        self.assertEqual([step["doubt"] for step in steps_of(board)], ["guess"] * 5)
        self.assertNotIn("warnings", board)

    def test_what_the_pull_request_changes_must_be_seen_in_its_code(self) -> None:
        for said in ("new", "changed", "removed"):
            self.assertEqual(self.doubts(("svc/a.py:11", "REQ-01, svc/a.py:11", "REQ-01", "app#1"), change=said),
                             {"svc/a.py:11": (None, 0), "REQ-01, svc/a.py:11": (None, 0), "REQ-01": ("not_in_code", 0), "app#1": ("not_in_code", 0)}, said)
        self.assertEqual(self.doubts(("REQ-01", "app#1"), change="same"), {"REQ-01": (None, 0), "app#1": (None, 0)})

    def test_the_steps_of_the_data_flow_are_looked_up_too(self) -> None:
        rows = [{"step": "`refund()`", "detail": "writes `refunds`", "change": "new", "source_ref": ref} for ref in ("svc/a.py:11", "REQ-01", "REQ-9", "")]
        board = verify({"tech_summary": {"data_flow": [*rows, "text only"]}})
        shown = board["ticket_brief"]["tech_summary"]["data_flow"]
        self.assertEqual([row.get("doubt") for row in shown], [None, "not_in_code", "not_found", "guess", "guess"])
        self.assertEqual((shown[4]["step"], len(board["warnings"])), ("text only", 1))

    def test_a_rule_needs_the_spec(self) -> None:
        refs = {"REQ-01": None, "REQ-01, svc/a.py:11": None, "svc/a.py:11": "no_spec", "app#1": "no_spec", "REQ-02": "no_spec", "REQ-9": "not_found", "": "guess"}
        board = verify({"biz_summary": {"key_business_rules": [*({"rule": f"rule {ref}", "source_ref": ref} for ref in refs), "text only"]}})
        rules = board["ticket_brief"]["biz_summary"]["key_business_rules"]
        self.assertEqual([rule.get("doubt") for rule in rules], [*refs.values(), "guess"])
        self.assertEqual(rules[-1]["rule"], "text only")

    def test_without_rk_brief_the_rules_of_the_spec_have_their_source(self) -> None:
        def rules(spec: dict) -> list:
            return [(rule["rule"], rule.get("doubt")) for rule in verify(spec=spec)["ticket_brief"]["biz_summary"]["key_business_rules"]]

        self.assertEqual(rules(SPEC), [("Above 500 USD: a manager", None)])
        self.assertEqual(rules({**SPEC, "business_rules": []}), [("Refund a part", None), ("Limit", None), ("Says the author", "no_spec")])

    def test_the_scope_is_what_the_ticket_says(self) -> None:
        def scope(brief: Optional[dict], **more: object) -> list:
            return verify(brief, **more)["ticket_brief"]["biz_summary"]["in_scope"]

        self.assertEqual(scope({"biz_summary": {"in_scope": ["Export"]}}), ["Export"])
        self.assertEqual(scope({"biz_summary": {"in_scope": []}}), [])  # `rk-brief` has read the ticket, and it says nothing about that
        self.assertEqual(scope(None), ["Refund a part", "Limit", "Says the author"])
        self.assertEqual(scope(None, spec=None), [])

    def test_several_repos_can_have_the_file(self) -> None:
        entries = [(pr(1), change("svc/a.py", 10, "y = 1")), (pr(2, repo="web"), change("svc/a.py", 200, "k = 1"))]
        sliced = diff_slicer.slice_diff_texts(entries, RULES)
        probes = probe_runner.run_probes(sliced, RULES, enable_local_repo_grep=False)
        refs = {"a.py:201": None, "web/svc/a.py:201": None, "app/svc/a.py:201": "not_found", "web#2:svc/a.py:11": "not_found"}
        brief = {"biz_summary": {"user_flow": [{"action": "a", "source_ref": ref} for ref in refs]}}
        board = fv.verify_and_assemble(slice_data=sliced, probe_data=probes, rules=RULES, brief_data=brief)
        self.assertEqual({step["source_ref"]: step.get("doubt") for step in steps_of(board)}, refs)


class ImpactTests(unittest.TestCase):
    """`rk-impact` reads the repositories, so it can name places that the diff does not have."""

    ROWS = {"svc/a.py:11": None, "svc/a.py:99": None, "report/daily.py:9": None, "git grep total orders-web": None, "REQ-01": None, "REQ-9": "not_found", "": "guess"}

    def test_a_kind_of_data_has_a_source(self) -> None:
        rows = [{"variant": f"v{ref}", "scope": "orders", "status": "pass", "check": "c", "source_ref": ref} for ref in self.ROWS]
        board = verify(lens={"variant_matrix": rows})
        self.assertEqual([row.get("doubt") for row in board["variant_matrix"]], list(self.ROWS.values()))
        self.assertEqual([{k: v for k, v in row.items() if k != "doubt"} for row in board["variant_matrix"]], rows)
        (warning,) = board["warnings"]
        self.assertTrue(warning.startswith("Lens impact: ") and "`REQ-9`" in warning, warning)

    def test_the_rows_of_a_probe_are_facts(self) -> None:
        rows = [{"variant": "soft-deleted", "status": "pass"}]
        self.assertEqual(verify(probe={"variant_matrix": rows})["variant_matrix"], rows)

    def test_the_order_of_the_rollout_is_kept(self) -> None:
        steps = [{"step": f"s{ref}", "why": "w", "undo": "u", "one_way": True, "source_ref": ref} for ref in self.ROWS]
        for lens in ({"rollout": [*steps, "restart"]}, {"blast_radius_patches": {"rollout": [*steps, "restart"]}}):
            shown = verify(lens=lens)["blast_radius"]["rollout"]
            self.assertEqual([row.get("doubt") for row in shown], [*self.ROWS.values(), "guess"])
            self.assertEqual([row["step"] for row in shown], [*(step["step"] for step in steps), "restart"])
        self.assertEqual(verify()["blast_radius"]["rollout"], [])

    def test_a_step_can_be_undone_or_not(self) -> None:
        said = {True: True, "true": True, "Yes": True, False: False, "false": False, "": False, None: False}
        shown = verify(lens={"rollout": [*({"step": "s", "one_way": word} for word in said), {"step": "s"}]})["blast_radius"]["rollout"]
        self.assertEqual([step["one_way"] for step in shown], [*said.values(), False])

    def test_a_safe_thing_needs_a_proof(self) -> None:
        proven = [{"fact": "a", "tier": "T3", "proof": "svc/a.py:11"}, {"fact": "b", "tier": "T5", "proof": "pytest -k refund"}, {"fact": "c", "proof": "git grep refunds → 0"}]
        claimed = [{"fact": "d", "tier": "T3"}, {"fact": "e", "tier": "T1", "proof": "the author says so"}, {"fact": "f", "tier": "T2", "proof": "x"}, "g"]
        facts = verify(lens={"safety_facts": [*proven, *claimed]})["blast_radius"]["safety_facts"]
        self.assertEqual([fact.get("doubt") for fact in facts], [None] * 3 + ["guess"] * 4)


class ExampleTests(unittest.TestCase):
    def test_the_board_has_all_that_the_skills_ask_for(self) -> None:
        def example(skill: str) -> dict:
            return json.loads((rk.KIT_ROOT / "skills" / skill / "SKILL.md").read_text(encoding="utf-8").rpartition("```json\n")[2].partition("```")[0])

        def rows(shown: list) -> list:
            return [{k: v for k, v in row.items() if k != "doubt"} for row in shown]

        said, impact = example("rk-brief"), example("rk-impact")
        board = verify({"biz_summary": {k: said[k] for k in ("user_flow", "key_business_rules")}, "tech_summary": {"data_flow": said["data_flow"]}}, impact)
        brief, radius = board["ticket_brief"], board["blast_radius"]
        self.assertEqual(rows(steps_of(board)), said["user_flow"])
        self.assertEqual(rows(brief["biz_summary"]["key_business_rules"]), said["key_business_rules"])
        self.assertEqual(rows(brief["tech_summary"]["data_flow"]), said["data_flow"])
        self.assertEqual({"variant_matrix": rows(board["variant_matrix"]), "safety_facts": rows(radius["safety_facts"]), "rollout": rows(radius["rollout"])}, impact)


class BriefTests(unittest.TestCase):
    def test_a_step_keeps_its_parts(self) -> None:
        step = {"actor": "CS agent", "action": "refunds a part", "response": "the money goes back", "change": "changed", "before": "only everything", "source_ref": "svc/a.py:11"}
        self.assertEqual(steps_of(flow(step)), [step])

    def test_a_step_in_another_form_is_not_lost(self) -> None:
        loose = [{"title": "opens the order"}, {"step": 1, "description": "pays"}, {"action": "a", "change": "NEW", "source_ref": "a.py:11"}, {"action": "b", "change": "maybe"}, {"actor": None, "action": 5}]
        shown = steps_of(flow(*loose, None, "", {}, {"note": ["x"]}))
        self.assertEqual([step["action"] for step in shown], ["opens the order", "pays", "a", "b", "5"])
        self.assertEqual([step.get("change") for step in shown], [None, None, "new", None, None])

    def test_without_rk_brief_nothing_is_made_up(self) -> None:
        brief = verify(spec=None)["ticket_brief"]
        self.assertEqual((brief["biz_summary"]["user_flow"], brief["tech_summary"]["data_flow"]), ([], []))
        self.assertIn("Diff chạm 1 tầng kiến trúc", brief["tech_summary"]["author_intent_vs_diff"]["diff_actual"])

    def test_the_markdown_says_the_same(self) -> None:
        brief = {
            "biz_summary": {
                "user_flow": [
                    {"actor": "CS agent", "action": "refunds a part", "response": "the money goes back", "change": "changed", "before": "only everything", "source_ref": "svc/a.py:11"},
                    {"action": "gets an email", "change": "new", "source_ref": "REQ-01"},
                    {"action": "sees the history"},
                    "plain text",
                ],
                "key_business_rules": [{"rule": "In the spec", "source_ref": "AC2"}, {"rule": "Only in code", "source_ref": "svc/a.py:11"}, {"rule": "Made up", "source_ref": "REQ-9"}],
            },
            "tech_summary": {"data_flow": [{"step": "`refund()`", "detail": "writes", "change": "new", "source_ref": "svc/a.py:11"}]},
        }
        md = fv.render_ticket_brief_md(verify(brief))
        for line in (
            "  1. CS agent: refunds a part → the money goes back *(đổi; nguồn: `svc/a.py:11`)*",
            "     - Trước đây: only everything",
            "  2. gets an email *(mới; nguồn: `REQ-01`; **chưa thấy trong code**)*",
            "  3. sees the history *(**suy đoán**)*",
            "  4. plain text *(**suy đoán**)*",
            "  - In the spec *(nguồn: `AC2`)*",
            "- **Quy tắc chưa có spec xác nhận:**",
            "  - Only in code *(nguồn: `svc/a.py:11`)*",
            "  - Made up *(nguồn: `REQ-9`; **không tìm thấy nguồn**)*",
            "  1. `refund()`: writes *(mới; nguồn: `svc/a.py:11`)*",
        ):
            self.assertIn(line + "\n", md)
        self.assertLess(md.index("In the spec"), md.index("Quy tắc chưa có spec xác nhận"))

    def test_rk_verify_prints_what_to_correct(self) -> None:
        sliced = diff_slicer.slice_diff_texts([(pr(1), DIFF)], RULES)
        files = {
            "slice": sliced, "probe": probe_runner.run_probes(sliced, RULES, enable_local_repo_grep=False), "spec": SPEC,
            "brief": {"schema": "review-kit.brief.v1", "biz_summary": {"user_flow": [{"action": "a", "source_ref": "REQ-9"}]}},
        }
        with tempfile.TemporaryDirectory() as td, contextlib.redirect_stderr(io.StringIO()) as printed:
            for name, data in files.items():
                Path(td, name).write_text(json.dumps(data), encoding="utf-8")
            code = fv.main([*(part for name in files for part in (f"--{name}", str(Path(td, name)))), "--profile", "default", "--no-audit-log", "--out", str(Path(td, "review.json"))])
            board = json.loads(Path(td, "review.json").read_text(encoding="utf-8"))
        self.assertEqual(code, 0)
        self.assertEqual(printed.getvalue().splitlines(), [f"warning: {w}" for w in board["warnings"]])
        self.assertIn("`REQ-9`", printed.getvalue())


if __name__ == "__main__":
    unittest.main()
