#!/usr/bin/env python3
"""What the results of `rk-biz` name. A document that is taken for another one looks compared, and nobody looks at it again."""

from __future__ import annotations

import unittest
from typing import Any, Dict, List, Sequence, Tuple

import pipeline_support  # noqa: F401  (puts the repo on sys.path)

from core.spec_answers import SpecAnswers

FIGMA = "https://www.figma.com/design"


def spec_of(*documents: Tuple[str, Sequence[str]], urls: Sequence[str] = (), **stated: List[Dict[str, Any]]) -> Dict[str, Any]:
    """A contract with these documents: the address of each, and the places in it."""
    return {
        "sources": [{"type": src.partition(":")[0], "title": f"Document {n}", "ref": f"/run/{n}", "url": url} for n, ((src, _), url) in enumerate(zip(documents, [*urls, *[""] * len(documents)]))],
        "documents": [{"source": n, "title": f"Document {n}", "src": src, "text": [f"{place} Some words." for place in places], "parts": []} for n, (src, places) in enumerate(documents)],
        **stated,
    }


def not_named(spec: Dict[str, Any], source_ref: str = "", **output: Any) -> List[int]:
    rows = [{"source": "orders", "status": "MATCH", "source_ref": source_ref}] if source_ref else []
    return sorted(SpecAnswers(spec, [{"lens": "rk-biz", "data_sources": rows, **output}]).not_named())


class NotNamedTests(unittest.TestCase):
    def test_a_layer_names_only_the_designs_that_have_it(self) -> None:
        """All designs in one file of Figma have the name of the file as their address."""
        designs = ("figma:Shop:", ("1:1", "1:2", "9:9")), ("figma:Shop:", ("2:1", "2:2", "9:9")), ("md:rules.md#", ("L1",))
        spec = spec_of(*designs, ui_states=[{"id": f"UI-0{n}", "label": "Total", "source_ref": f"figma:Shop:{n}:2"} for n in (1, 2)])
        for place, left in {"figma:Shop:1:2": [1, 2], "figma:Shop:2:1, md:rules.md#L1": [0], "figma:Shop:9:9": [2], "figma:Shop:2:20": [0, 1, 2], "figma:Shop": [0, 1, 2], "Figma:shop:2:2": [0, 2]}.items():
            with self.subTest(place):
                self.assertEqual(not_named(spec, place), left)
        self.assertEqual(not_named(spec, spec_coverage=[{"req_id": "UI-02", "status": "MATCH"}]), [0, 2], "the row comes from the second design")
        self.assertEqual(not_named(spec, not_about_this_change=[{"why": "The mail.", "documents": ["figma:Shop:1:1"]}]), [1, 2])

    def test_a_layer_that_two_files_have_names_neither(self) -> None:
        """The first page of each file is `0:1`."""
        spec = spec_of(("figma:Shop:", ("0:1", "5:5")), ("figma:Mails:", ("0:1", "6:6")), urls=[f"{FIGMA}/AbCdEf123456/Shop?node-id=0-1", f"{FIGMA}/GhIjKl123456/Mails?node-id=0-1"])
        self.assertEqual(not_named(spec, "the design, node 0:1"), [0, 1])
        self.assertEqual(not_named(spec, "figma:Shop:0:1"), [1])
        self.assertEqual(not_named(spec, f"{FIGMA}/GhIjKl123456/Mails?node-id=0-1"), [0])

    def test_a_longer_name_does_not_name_the_shorter_one(self) -> None:
        spec = spec_of(("md:spec.md#", ("L1",)), ("md:refund-spec.md#", ("L1",)), ("xlsx:Rules.xlsx:", ("Limits!R1",)), ("xlsx:New Rules.xlsx:", ("Limits!R1",)))
        for place, left in {
            "md:refund-spec.md#L1": [0, 2, 3], "refund-spec.md:1": [0, 2, 3], "xlsx:New Rules.xlsx:Limits!R1": [0, 1, 2], "docs/spec.md:1": [1, 2, 3],
            "md:refund-spec.md#L1, md:spec.md#L1": [2, 3], "Rules.xlsx and New Rules.xlsx": [0, 1],
        }.items():
            with self.subTest(place):
                self.assertEqual(not_named(spec, place), left)

    def test_the_id_of_a_row_names_the_document_that_states_it(self) -> None:
        rows = [{"id": "REQ-1", "source_ref": "md:buyer.md#L1"}, {"id": "REQ-1.2", "source_ref": "md:admin.md#L1"}, {"id": "REQ-9", "source_ref": "md:mails.md#L9000"}]
        spec = spec_of(("md:buyer.md#", ("L1",)), ("md:admin.md#", ("L1",)), ("md:mails.md#", ("L1",)), requirements=rows)
        for req_id, left in {"REQ-1": [1, 2], "REQ-01": [1, 2], "REQ-1.2": [0, 2], "REQ-12": [0, 1, 2], "REQ-9": [0, 1]}.items():
            with self.subTest(req_id):
                self.assertEqual(not_named(spec, spec_coverage=[{"req_id": req_id, "status": "MATCH"}]), left, "also when the line is not kept, because the document is too long")


if __name__ == "__main__":
    unittest.main()
