"""Who uses what a change touches: every name is looked up, and a place where nobody could look is named."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path
from typing import Any, Dict, List, Tuple
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from pipeline_support import PipelineTestCase  # noqa: E402
from stack_helpers import new_file_diff  # noqa: E402

from core import context_pack, diff_slicer, findings_verifier, probe_runner, rk_common as rk  # noqa: E402

PR = {"owner": "acme", "repo": "api", "number": 1, "id": "api#1", "sha": "a" * 40, "title": "t", "author": "a", "base": "main", "head": "h", "body": ""}
NO_CLONE = "there is no clone of it on this machine"


def schema(*names: str) -> str:
    return new_file_diff("api/schema.graphqls", [f"  {name}(first: Int): [Order!]!" for name in names])


class CallerTests(PipelineTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.rules: Dict[str, Any] = {**rk.load_rules(), "repos": [{"name": name} for name in ("api", "web", "app")], "consumer_map": {"graphql": ["web", "app"]}}

    def probe(self, diff: str, **more: Any) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        """The slice of a pull request of `api`, and what the probes say about it."""
        sliced = diff_slicer.slice_diff_texts([(PR, diff)], self.rules)
        return sliced, probe_runner.run_probes(sliced, self.rules, workspace_root=self.tmp, **more)

    def gaps(self, diff: str, **more: Any) -> Dict[Tuple[str, str], List[str]]:
        return {(row["repo"], row["reason"]): row["names"] for row in self.probe(diff, **more)[1]["consumers_not_searched"]}

    def test_every_name_is_looked_up_and_every_use_is_counted(self) -> None:
        self.make_repo("web", {"src/a.ts": "list29Orders()\n" * 9, "src/b.ts": "list29Orders()\n", "src/c.min.js": "list29Orders();" + "x" * 5000})
        _, probed = self.probe(schema(*(f"list{n:02}Orders" for n in range(30))))
        (use,) = probed["cross_repo_consumers"]
        self.assertEqual((use["symbol"], use["consumer_repo"], use["hit_count"]), ("list29Orders", "web (local clone)", 11))
        self.assertEqual([hit.split(":")[0] for hit in use["sample_hits"]], ["src/a.ts", "src/b.ts", "src/c.min.js"], "one line of each file")
        self.assertTrue(use["sample_hits"][2].endswith("…"))

    def test_a_place_where_nobody_could_look_is_named(self) -> None:
        self.make_repo("web", {"src/a.ts": "listOrders()\n"})
        change = schema("listOrders", "tag")
        short = ("web", "a name of less than four characters is not searched for")
        self.assertEqual(self.gaps(change), {("app", NO_CLONE): ["listOrders", "tag"], short: ["tag"]})
        off = "the search in local clones is switched off"
        self.assertEqual(self.gaps(change, enable_local_repo_grep=False), {("web", off): ["listOrders", "tag"], ("app", off): ["listOrders", "tag"]})
        (self.tmp / "app").mkdir()
        self.assertIn(("app", "it is not a git clone"), self.gaps(change))
        with mock.patch.object(rk, "run_cmd", side_effect=rk.ReviewKitError("command timed out after 30s: git grep")):
            self.assertIn(("web", "the search failed: command timed out after 30s: git grep"), self.gaps(change))
        (self.tmp / "web/.git/HEAD").unlink()
        self.assertTrue(any(repo == "web" and why.startswith("the search failed: fatal") for repo, why in self.gaps(change)))

    def test_names_over_the_limit_are_counted(self) -> None:
        most = probe_runner.MOST_NAMES
        gaps = self.gaps(schema(*(f"list{n:03}Orders" for n in range(most + 10))))
        self.assertEqual(gaps[("", f"over the limit of {most} names")], [*(f"list{n:03}Orders" for n in range(most, most + 8)), "+2"])

    def test_a_removed_operation_is_looked_up_and_its_own_file_is_no_use(self) -> None:
        self.rules["consumer_map"] = {"graphql": ["api"]}
        self.make_repo("api", {"api/schema.graphqls": "type Query {\n  listOrders(first: Int): [Order!]!\n}\n", "src/orders.ts": "listOrders: () => []\n"})
        removed = "diff --git a/api/schema.graphqls b/api/schema.graphqls\n--- a/api/schema.graphqls\n+++ b/api/schema.graphqls\n@@ -1,3 +1,2 @@\n type Query {\n-  listOrders(first: Int): [Order!]!\n }\n"
        (use,) = self.probe(removed)[1]["cross_repo_consumers"]
        self.assertEqual((use["hit_count"], use["sample_hits"]), (1, ["src/orders.ts:1:listOrders: () => []"]))

    def test_the_lenses_and_the_board_get_it(self) -> None:
        sliced, probed = self.probe(schema("listOrders"))
        probed["cross_repo_consumers"] = [{"symbol": f"op{n}", "consumer_repo": "web (local clone)", "hit_count": 1} for n in range(100)]
        signals = context_pack.build_llm_pack(slice_data=sliced, rules=self.rules, probe_data=probed)["impact_signals"]
        self.assertEqual(len(signals["cross_repo_consumers"]) + signals["cross_repo_consumers_omitted"], 100)
        impact = findings_verifier.verify_and_assemble(slice_data=sliced, probe_data=probed, rules=self.rules, lens_outputs=[])["blast_radius"]
        self.assertEqual(len(impact["cross_repo_consumers"]), 100)
        for got in (signals, impact):
            self.assertEqual([row["repo"] for row in got["consumers_not_searched"]], ["web", "app"])

    def test_the_data_repo_is_searched_for_every_table(self) -> None:
        self.rules["platform_repos"] = [{"name": "warehouse", "trigger_layers": ["L0"]}]
        def said(*tables: str, **more: Any) -> Tuple[str, str, str]:
            _, probed = self.probe(new_file_diff("migrations/001_drop.sql", [f"DROP TABLE {name};" for name in tables or [f"table_{n}" for n in range(6)]]), **more)
            (check,) = [row for row in probed["platform_checks"] if row["repo"] == "warehouse"]
            return check["status"], check["detail"], next(f["evidence_tier"] for f in probed["findings"] if f["rule_id"] == "REV-SQL-DESTRUCTIVE")

        self.assertEqual(said(), ("unconfirmed", f"warehouse was not searched ({NO_CLONE}); downstream impact is UNCONFIRMED.", "T2"))
        self.make_repo("warehouse", {"models/a.sql": "SELECT * FROM table_5;\n" * 9})
        self.assertEqual(said(), ("impacted", f"warehouse references found: {', '.join(f'models/a.sql:{n}:SELECT * FROM table_5;' for n in (1, 2, 3))}, +6", "T4"))
        self.assertEqual(said("tag")[:2], ("unconfirmed", "warehouse was not searched (a name of less than four characters is not searched for); downstream impact is UNCONFIRMED."))
        self.assertEqual(said("other")[0], "check_needed")
        self.assertEqual(said(enable_local_repo_grep=False)[0], "unconfirmed", "nobody has looked")


if __name__ == "__main__":
    unittest.main()
