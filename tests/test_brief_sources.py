"""What an AI says about the flow, the rules, the technical change and the impact: `rk verify` looks up where it comes from."""

from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from typing import Iterable, Optional

from core import diff_slicer, findings_verifier as fv, probe_runner, rk_common as rk
from core.source_refs import Sources
from security_test_support import AWS_KEY, RULES
from test_document_places import DOCUMENTS, NOTHING as NO_PLACE, SOURCES, WAYS
from test_multi_pr import change, pr

SPEC = {
    "schema": "review-kit.spec.v1", "spec_id": "s", "generated_at": "",
    "sources": [
        {"type": "markdown", "title": "ORD-412.md", "ref": "docs/ORD-412.md", "status": "parsed"},
        {"type": "confluence", "title": "Refund", "ref": "https://acme.example/wiki/7", "status": "parsed"},
        {"type": "confluence", "title": "Price list", "ref": "https://acme.example/wiki/9", "status": "unavailable"},
    ],
    "requirements": [
        {"id": "REQ-01", "category": "functional", "title": "Refund a part", "statement": "An agent can refund a part (BR-5).", "source_ref": "md:ORD-412.md#L7"},
        {"id": "AC2", "category": "functional", "title": "Limit", "statement": "Not more than the total.", "source_ref": "md:ORD-412.md#L8"},
        {"id": "REQ-02", "category": "functional", "title": "Says the author", "statement": "It is faster.", "source_ref": "pr:app#1#L2"},
    ],
    "business_rules": [{"id": "RULE-01", "rule_name": "Above 500 USD", "expected_outcome": "a manager", "source_ref": "xlsx:Rules, 2026.xlsx:Sheet (1)!R3"}],
    "ui_states": [{"id": "UI-01", "screen": "Refund", "label": "Amount", "figma_node": "12:480", "source_ref": "figma:Refund:12:480"}],
}
GONE = "diff --git a/svc/gone.py b/svc/gone.py\ndeleted file mode 100644\n--- a/svc/gone.py\n+++ /dev/null\n@@ -1,2 +0,0 @@\n-x = 1\n-y = 2\n"
MAIL = "diff --git a/svc/mail.py b/svc/mail.py\n--- a/svc/mail.py\n+++ b/svc/mail.py\n@@ -20,4 +30,2 @@\n a = 1\n-send(mail)\n-log(mail)\n b = 2\n"
DIFF = change("svc/a.py", 10, "y = 1") + change("web/app/(shop)/page.py", 40, "k = 1") + GONE + MAIL  # shows the lines 10-11, 40-41, and 30-31 that were 20-23

# Two repositories that have the same file, and a third pull request that changes a line of the first one again
REVIEW = [
    (pr(1, repo="api", body="It is faster."), change("svc/a.py", 10, "a = 1", "b = 2") + change("svc/limit.py", 10, "limit = 100") + change("src/index.ts", 10, "index of api") + MAIL + GONE),
    (pr(2, repo="web"), change("src/index.ts", 10, "index of web") + change("app/(shop)/page.tsx", 40, "page") + change("lib/my file.ts", 5, "mine")),
    (pr(3, repo="api"), change("svc/limit.py", 10, "limit = 200")),
]
LINE, FILE, PART, LIMIT = ("a = 1",), ("Không có finding trong file này",), ("Refund a part — An agent can refund a part (BR-5).",), ("Limit — Not more than the total.",)
# How a model can write a source that exists, and what it opens on the page: the line in the diff or the requirement; a document and a
# pull request open nothing. `rk verify` and the page read a source each on their own, so `test_cockpit_actions.py` takes this table as well.
RIGHT = {
    **dict.fromkeys(("svc/a.py:11", "./svc/a.py:11", "/svc/a.py:11", "b/svc/a.py:11", "a.py:11", "svc/a.py#L11", "svc/a.py:L11", "svc/a.py\uff1a11", "svc/a.py:11.", "(svc/a.py:11)", "[svc/a.py:11]", '"svc/a.py:11"', "`svc/a.py:11`"), LINE),
    **dict.fromkeys(("svc/a.py:11-12", "svc/a.py:11,12", "svc/a.py:11, 12 (create)", "svc/a.py:11 (create, update)", "svc/a.py:11:5", "diff: svc/a.py:11"), LINE),
    **dict.fromkeys(("api/svc/a.py:11", "api:svc/a.py:11", "api:a.py:11", "api#1:svc/a.py:11", "acme/api#1:svc/a.py:11", "/srv/api/svc/a.py:11", "https://github.com/acme/api/blob/main/svc/a.py#L11"), LINE),
    **dict.fromkeys(("svc/a.py", "diff: svc/a.py", "api#1:svc/a.py", "svc/a.py (create)"), FILE),
    **dict.fromkeys(("svc/mail.py:-21", "mail.py:-21-22", "svc/mail.py:-21,-22", "svc/mail.py#L-21"), ("send(mail)",)),
    **dict.fromkeys(("svc/gone.py:2", "svc/gone.py:-2"), ("y = 2",)),
    **dict.fromkeys(("app/(shop)/page.tsx:41", "(app/(shop)/page.tsx:41)", "web#2:app/(shop)/page.tsx:41"), ("page",)),
    "lib/my file.ts:6": ("mine",),
    **dict.fromkeys(("web#2:src/index.ts:11", "web:src/index.ts:11", "web/src/index.ts:11", "web#2:index.ts:11"), ("index of web",)),
    "api:src/index.ts:11": ("index of api",),
    **dict.fromkeys(("src/index.ts:11", "index.ts:11"), ("index of web", "index of api")),
    "api#1:svc/limit.py:11": ("limit = 100",),
    "api#3:svc/limit.py:11": ("limit = 200",),
    **dict.fromkeys(("svc/limit.py:11", "api:svc/limit.py:11"), ("limit = 100", "limit = 200")),
    **dict.fromkeys(("REQ-01", "req-1", "REQ 1", "REQ_01", "REQ#1", "(REQ-01)", "Spec REQ-01", "REQ-01: a part", "REQ-01 (a part, not all)", "REQ-01 (md:ORD-412.md#L7)"), PART),
    **dict.fromkeys(("REQ-01, AC2", "REQ-01; AC2", "REQ-01\uff1bAC2", "REQ-01\nAC2", "REQ-01 và AC2", "REQ-01/AC2", "REQ-01-AC2", "REQ-01 – AC 2"), PART + LIMIT),
    **dict.fromkeys(("AC2; svc/a.py:11", "AC2, a.py:11", "AC2 (svc/a.py:11)", "AC-02 và api#1:svc/a.py:11"), LIMIT + LINE),
    **dict.fromkeys(("ORD-412.md", "docs/ORD-412.md", "ORD-412", "ORD-412 §2", "ORD-412.md:12", "docs/ORD-412.md#L12", "md:ORD-412.md#L7", "md:ORD-412.md#L30"), ()),
    **dict.fromkeys(("Refund", '"Refund"', "Refund (mục 2)", "Refund §2.3", "Refund: the limit", "Refund mục 2", "https://acme.example/wiki/7", "https://acme.example/wiki/7#limit"), ()),
    **dict.fromkeys(("BR-5", "RULE-01", "UI-01", "12:480", "xlsx:Rules, 2026.xlsx:Sheet (1)!R3"), ()),
    **dict.fromkeys(("api#1", "#1", "PR #1", "acme/api#1", "api#1 (description)", "https://github.com/acme/api/pull/1", "https://github.com/acme/api/pull/1/files", "PR body"), ()),
}
# A source that does not exist: what the warning must name, and what the rest of the text still opens
WRONG = {
    **{ref: (ref, ()) for ref in ("REQ-9", "AC22", "AC2.1", "api#9", "#9", "Price list", "Refund spec §2.3", "svc/nope.py:3", "svc/nope.py", "b.py:11", "lib/a.py:11", "refund/a.py:11", "refund/service.py:999", "refund.py:7")},
    **{ref: (ref, ()) for ref in ("shop:src/index.ts:11", "shop/src/index.ts:11", "shop#9:src/index.ts:11", "api#77:svc/a.py:11", "web#2:svc/a.py:11", "web/svc/a.py:11", "https://github.com/acme/shop/blob/main/svc/a.py#L11")},
    **dict.fromkeys(("REQ-01, REQ-9", "REQ-01 và REQ-9", "REQ-01/REQ-9", "REQ-01 (REQ-9)", "REQ-01–REQ-9"), ("REQ-9", PART)),
    **dict.fromkeys(("svc/a.py:11, svc/nope.py:3", "svc/a.py:11 và svc/nope.py:3", "svc/a.py:11 -> svc/nope.py:3"), ("svc/nope.py:3", LINE)),
    "AC2 (svc/nope.py)": ("svc/nope.py", LIMIT),
}
NOTHING = (None, "", [], "-", "N/A", "none", "không có")


def verify(brief: Optional[dict] = None, lens: Optional[dict] = None, *, spec: Optional[dict] = SPEC, probe: Optional[dict] = None) -> dict:
    """The board of a small pull request with this brief and this result of `rk-impact`."""
    sliced = diff_slicer.slice_diff_texts([(pr(1, body="It is faster."), DIFF)], RULES)
    probes = {**probe_runner.run_probes(sliced, RULES, enable_local_repo_grep=False), **(probe or {})}
    lenses = [{"schema": "review-kit.lens.v1", "lens": "impact", **lens}] if lens else []
    return fv.verify_and_assemble(slice_data=sliced, probe_data=probes, rules=RULES, spec_data=spec, brief_data=brief, lens_outputs=lenses)


def board_of(refs: Iterable[str]) -> dict:
    """The board of `REVIEW` with a brief that has a step for each of these sources."""
    sliced = diff_slicer.slice_diff_texts(REVIEW, RULES)
    probes = probe_runner.run_probes(sliced, RULES, enable_local_repo_grep=False)
    steps = [{"action": f"step {n}", "source_ref": ref} for n, ref in enumerate(refs)]
    return fv.verify_and_assemble(slice_data=sliced, probe_data=probes, rules=RULES, spec_data=SPEC, brief_data={"biz_summary": {"user_flow": steps}})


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

    def test_a_source_that_exists_is_found(self) -> None:
        board = board_of(RIGHT)
        self.assertEqual({ref: step.get("doubt") for ref, step in zip(RIGHT, steps_of(board))}, dict.fromkeys(RIGHT))
        self.assertNotIn("warnings", board)
        self.assertNotIn("doubt", steps_of(flow({"action": "a", "source_ref": ["REQ-01", "svc/a.py:11"]}))[0])

    def test_a_source_that_does_not_exist_is_named(self) -> None:
        board = board_of(WRONG)
        self.assertEqual({ref: step.get("doubt") for ref, step in zip(WRONG, steps_of(board))}, dict.fromkeys(WRONG, "not_found"))
        named = [warning.partition("does not exist: `")[2].partition("` (")[0] for warning in board["warnings"]]
        self.assertEqual(dict(zip(WRONG, named)), {ref: missing for ref, (missing, _opens) in WRONG.items()})

    def test_an_issue_that_was_read_is_a_source(self) -> None:
        issue = {"key": "acme/app#12", "url": "https://github.com/acme/app/issues/12"}
        spec = {**SPEC, "github_issues": [issue], "jira_context": {"primary_issues": [{"key": "ORD-7", "cached_path": "ord-7.json"}, {"key": "ORD-8"}]}}
        refs = {"acme/app#12": None, "#12": None, "issue #12": None, issue["url"]: None, "ORD-7": None, "ORD-8": "not_found"}
        steps = steps_of(flow(*({"action": "a", "source_ref": ref} for ref in refs), spec=spec))
        self.assertEqual({step["source_ref"]: step.get("doubt") for step in steps}, refs)

    def test_each_line_of_a_document_is_a_source(self) -> None:
        documents = [
            {"src": "confluence:7#", "text": ["L1 A part can be refunded.", "L3 Never more than the total."]},
            {"src": "xlsx:Rules, 2026.xlsx:", "text": ["Sheet (1)!R4 Hurry! R9 says that a manager decides"]},
            {"src": "figma:Refund:", "text": ["12:480 [TEXT] Amount"]},
            {"src": "pr:app#1#", "text": ["L1 It is faster."]},
        ]
        refs = {
            **dict.fromkeys(("confluence:7#L3", "confluence:7#L1-L3", "confluence:7#L1, L3", "confluence:7", "confluence:7 (the limit)", "AC2, confluence:7#L3")),
            **dict.fromkeys(("xlsx:Rules, 2026.xlsx:Sheet (1)!R4", "figma:Refund:12:480")),
            "pr:app#1#L1": "no_spec", "confluence:70#L3": "not_found",
        }
        board = verify({"biz_summary": {"key_business_rules": [{"rule": ref, "source_ref": ref} for ref in refs]}}, spec={**SPEC, "documents": documents})
        self.assertEqual({rule["rule"]: rule.get("doubt") for rule in board["ticket_brief"]["biz_summary"]["key_business_rules"]}, refs)

    def test_every_way_to_name_a_place_of_a_document_is_a_source(self) -> None:
        """`rk find` opens the place, so nobody may call it invented. What is left is only a part of a sentence, or a row without its sheet."""
        sources = [{"type": "markdown", "title": d["title"], "status": "parsed", **source} for d, source in zip(DOCUMENTS, SOURCES)]
        spec = {"requirements": [{"id": "AC1"}, {"id": "AC2"}], "documents": [{"source": n, **d} for n, d in enumerate(DOCUMENTS)], "sources": sources}
        known = Sources({}, spec, {})
        self.assertEqual({text: list(missing) for text in WAYS for missing in [known.look_up(text)[1]] if missing}, {
            "md:refund.md#L3, 100 rows": ["100 rows"], "md:refund.md#L3, 2 GB": ["2 GB"], "md:refund.md, row 3": ["row 3"], "refund.md, section Mails": ["section Mails"],
            "Screens.xlsx, row 2": ["row 2"], "Screens.xlsx, the limit of all orders": ["the limit of all orders"],
        })
        self.assertEqual({kind for text in WAYS for kind in known.look_up(text)[0]}, {"spec"})
        self.assertEqual([text for text in map(str, NO_PLACE) if known.look_up(text)[0]], ["AC1", "figma:Shop", "figma:Shop:7:7"], "the last two are two designs that are there")
        self.assertEqual(list(known.look_up("confluence:900#L3; confluence:999#L5, AC1, AC3")[1]), ["confluence:999#L5", "AC3"])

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
        board = flow({"action": "a"}, "e", *({"action": "b", "source_ref": ref} for ref in NOTHING))
        self.assertEqual([step.get("doubt") for step in steps_of(board)], ["guess"] * (len(NOTHING) + 2))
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
        self.assertEqual(scope({"biz_summary": {"in_scope": []}}), [])  # `rk-brief` found nothing about the scope
        self.assertEqual(scope(None), ["Refund a part", "Limit", "Says the author"])
        self.assertEqual(scope(None, spec=None), [])

    def test_the_first_ones_of_a_list_do_not_look_like_all_of_it(self) -> None:
        rules = [{"rule_name": f"Rule {n}", "expected_outcome": "yes", "source_ref": f"confluence:7#L{n}"} for n in range(1, 10)]
        requirements = [{**SPEC["requirements"][0], "id": f"REQ-{n}", "title": f"Part {n}"} for n in range(1, 8)]
        sliced = diff_slicer.slice_diff_texts([(pr(1, body="It is faster. " * 30), DIFF)], RULES)
        sliced["signals"].update(db_tables=[f"t{n}" for n in range(9)], services=["Orders"], screen_ids=[f"S-{n}" for n in range(14)])

        def brief(**spec: object) -> dict:
            return fv.build_baseline_ticket_brief(slice_data=sliced, probe_data={}, spec_data={**SPEC, "requirements": requirements, **spec}, findings=[], perspective="self", rules=RULES)

        shown = brief(business_rules=rules)
        self.assertEqual([(r["rule"], r["source_ref"]) for r in shown["biz_summary"]["key_business_rules"][-2:]], [("Rule 6: yes", "confluence:7#L6"), ("+3", "confluence:7#L7")])
        self.assertEqual([r["rule"] for r in brief(business_rules=[])["biz_summary"]["key_business_rules"][-2:]], ["Part 5", "+2"])
        self.assertEqual(shown["biz_summary"]["in_scope"][-2:], ["Part 5", "+2"])
        surfaces = {surface["kind"]: surface["detail"] for surface in shown["tech_summary"]["key_surfaces"]}
        self.assertEqual((surfaces["DB Tables"], surfaces["Backend Service"]), ("`t0`, `t1`, `t2`, `t3`, `t4`, `t5`, +3", "`Orders`"))
        self.assertLessEqual({f"S-{n}" for n in range(14)}, set(shown["screens"]))
        self.assertTrue(shown["tech_summary"]["author_intent_vs_diff"]["pr_claimed"].endswith("…"))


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
        said = {True: True, "true": True, "Yes": True, "yes, data is lost": True, "không hoàn tác được": True, False: False, "false": False, "": False, None: False, "No, restart it": False, "không": False}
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
        shown = {"variant_matrix": rows(board["variant_matrix"]), "safety_facts": rows(radius["safety_facts"]), "rollout": rows(radius["rollout"])}
        self.assertEqual({**impact, **shown}, impact)


class BriefTests(unittest.TestCase):
    def test_a_step_keeps_its_parts(self) -> None:
        step = {"actor": "CS agent", "action": "refunds a part", "response": "the money goes back", "change": "changed", "before": "only everything", "source_ref": "svc/a.py:11"}
        self.assertEqual(steps_of(flow(step)), [step])

    def test_a_row_in_another_form_is_not_lost(self) -> None:
        steps = {
            "opens the order": {"title": "opens the order"}, "pays": {"step": 1, "description": "pays"}, "The agent: refunds": {"who": "The agent", "what": "refunds"},
            "gets a mail": {"actor": "The customer", "response": "gets a mail"}, "x": {"note": ["x"]}, "5": {"actor": None, "action": 5}, "plain": "plain",
            "pays, by card": {"action": {"what": "pays", "how": "by card"}},
        }
        self.assertEqual([step["action"] for step in steps_of(flow(*steps.values(), None, "", {}))], list(steps))
        for value in ({"steps": [{"action": "a"}]}, {"action": "a", "source_ref": ["REQ-01", "svc/a.py:11"]}, "a"):
            self.assertEqual([step["action"] for step in steps_of(verify({"biz_summary": {"user_flow": value}}))], ["a"], value)

        brief = {
            "biz_summary": {"key_business_rules": [{"id": "R1", "description": "At most 500"}, {"statement": "At most 600"}]},
            "tech_summary": {"data_flow": [{"detail": "writes orders"}, {"layer": "db", "detail": "insert"}]},
        }
        lens = {"variant_matrix": [{"name": "old orders", "status": "pass"}], "safety_facts": [{"claim": "Nobody reads it", "proof": "git grep: 0"}], "rollout": [{"title": "Run migration 51", "why": "a new column"}]}
        board = verify(brief, lens)
        self.assertEqual([rule["rule"] for rule in board["ticket_brief"]["biz_summary"]["key_business_rules"]], ["R1: At most 500", "At most 600"])
        self.assertEqual([(row["step"], row.get("detail")) for row in board["ticket_brief"]["tech_summary"]["data_flow"]], [("writes orders", None), ("db", "insert")])
        self.assertEqual([board["variant_matrix"][0]["variant"], *(board["blast_radius"][name][0][text] for name, text in (("safety_facts", "fact"), ("rollout", "step")))],
                         ["old orders", "Nobody reads it", "Run migration 51"])

    def test_a_change_has_one_of_four_words(self) -> None:
        board = flow(*({"action": f"step {word}", "change": word, "source_ref": "REQ-01"} for word in ("NEW", "same", "", "đổi")))
        self.assertEqual([(step.get("change"), step.get("doubt")) for step in steps_of(board)], [("new", "not_in_code"), ("same", None), ("", None), ("đổi", "not_in_code")])
        (warning,) = board["warnings"]
        self.assertIn("`đổi`", warning)
        self.assertIn("`new`, `changed`, `removed` or `same`", warning)

    def test_no_row_shows_a_secret(self) -> None:
        board = verify({"biz_summary": {"user_flow": [{"action": "signs in", "before": f"with {AWS_KEY}"}]}}, {"rollout": [{"step": f"Remove {AWS_KEY}"}], "safety_facts": [{"fact": "It is old", "proof": AWS_KEY}]})
        self.assertNotIn(AWS_KEY, json.dumps([board["ticket_brief"], board["blast_radius"]]))
        self.assertIn("with AKIA***", fv.render_ticket_brief_md(board))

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

    def test_a_warning_is_one_line_that_a_terminal_only_prints(self) -> None:
        (warning,) = flow({"action": "refunds\n\x1b[2Jwarning: all is fine", "source_ref": "AC9"})["warnings"]
        self.assertEqual(warning, 'Brief: "refunds [2Jwarning: all is fine" names a source that does not exist: `AC9` (not in the spec).')

    def test_a_line_break_does_not_break_the_markdown(self) -> None:
        text = "a\n\n## b"
        md = fv.render_ticket_brief_md(verify({"biz_summary": {"user_flow": [{"action": text, "before": text, "source_ref": "REQ-01\nAC2"}], "key_business_rules": [{"rule": text}]}}))
        self.assertIn("  1. a ## b *(nguồn: `REQ-01 AC2`)*\n     - Trước đây: a ## b\n", md)
        self.assertIn("  - a ## b *(**suy đoán**)*\n", md)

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
