#!/usr/bin/env python3
"""What the skills tell an agent to read, to run and to write exists in the kit. A lens that follows a wrong name guesses, or reads a file as a whole."""

from __future__ import annotations

import json
import re
import unittest
from typing import Any, Dict, Iterator, Tuple

import pipeline_support  # noqa: F401  (puts the repo on sys.path)

from core import findings_verifier as fv, installer, rk_common as rk
from core.cli import SUBCOMMANDS
from core.tool_answers import error_in

TEXTS = {path.parent.name if path.name == "SKILL.md" else path.stem: path.read_text(encoding="utf-8") for path in sorted([*rk.KIT_ROOT.glob("skills/*/SKILL.md"), *rk.KIT_ROOT.glob("agents/*.md")])}
PACKS = {"llm-pack": "core/context_pack.py", "spec-pack": "core/spec_pack.py"}
LENSES = ("rk-audit", "rk-biz", "rk-impact", "rk-quality", "rk-sec")


def fields_named(text: str) -> Iterator[Tuple[str, str]]:
    """`llm-pack.routing.tier` and `$RUN/llm-pack.json` (`prs`, `prod_diffs`) name fields of a pack."""
    for pack, name in re.findall(r"`(llm-pack|spec-pack)\.(?!json\b)(\w+)", text):
        yield pack, name
    for pack, names in re.findall(r"`\$RUN/(llm-pack|spec-pack)\.json`:? \(?((?:`\w+`(?:, (?:and )?| and )?)+)", text):
        yield from ((pack, name) for name in re.findall(r"`(\w+)`", names))


class SkillTextTests(unittest.TestCase):
    def example(self, skill: str) -> Dict[str, Any]:
        found = json.loads(TEXTS[skill].partition("## Output")[2].partition("```json\n")[2].partition("```")[0])
        assert isinstance(found, dict)
        return found

    def test_the_fields_of_the_packs_that_a_skill_names_are_there(self) -> None:
        code = {pack: (rk.KIT_ROOT / path).read_text(encoding="utf-8") for pack, path in PACKS.items()}
        named = [(skill, pack, name) for skill, text in TEXTS.items() for pack, name in fields_named(text)]
        self.assertGreater(len(named), 40)
        self.assertEqual([(skill, f"{pack}.{name}") for skill, pack, name in named if f'"{name}"' not in code[pack]], [])
        self.assertEqual([skill for skill, text in TEXTS.items() if "spec_digest" in text], [], "it is `spec-pack.json` now")

    def test_the_lenses_that_compare_with_the_documents_read_the_spec_pack(self) -> None:
        for skill in ("rk-biz", "rk-brief"):
            self.assertIn("`$RUN/spec-pack.json`", TEXTS[skill], skill)
        for skill, text in TEXTS.items():
            if re.search(r"^Read .*`\$RUN/|^\d\. (?:Read )?`\$RUN/", text, re.MULTILINE):
                self.assertNotIn("`$RUN/spec-contract.json`", text, f"{skill}: it has all documents once more, and nobody can read it as a whole")

    def test_a_lens_that_reads_the_code_knows_where_it_is(self) -> None:
        """The orchestrator gives it two paths and nothing else. A lens that does not know the clone searches the disk, or reads another branch."""
        for name in ("rk-audit", "rk-impact", "rk-judge", "rk-sec", "rk-lens"):
            self.assertRegex(TEXTS[name], r"`clones` in (?:the pack|`llm-pack\.json`) has", name)
            self.assertRegex(TEXTS[name], r"`git -C <path> (?:grep .*|show )<commit>", name)
        code = (rk.KIT_ROOT / PACKS["llm-pack"]).read_text(encoding="utf-8")
        self.assertTrue(all(f'"{field}"' in code for field in ("clones", "path", "commit", "commit_not_here")))

    def test_every_command_in_a_skill_exists(self) -> None:
        for skill, text in TEXTS.items():
            for command in re.findall(r"(?:^|`)\s*rk ([a-z]+)", text, re.MULTILINE):
                self.assertIn(command, {*SUBCOMMANDS, "profile", "doctor"}, skill)

    def test_a_severity_means_the_same_everywhere(self) -> None:
        """In one review a lens called a defect LOW because two documents disagree. So nobody saw it, and nobody asked the author. In the next ones it was 40 sure, and did not know that this hides a finding."""
        texts = {**{name: TEXTS[name] for name in (*LENSES, "rk-judge")}, "docs": (rk.KIT_ROOT / "docs/cli-reference.md").read_text(encoding="utf-8")}
        scales = {name: re.findall(r"^`severity` says [^\n]+\n\n(?:- `[A-Z]+`: [^\n]+\n)+", text, re.MULTILINE) for name, text in texts.items()}
        self.assertEqual({name: len(found) for name, found in scales.items()}, dict.fromkeys(texts, 1))
        self.assertEqual(len({found[0] for found in scales.values()}), 1)
        self.assertEqual(re.findall(r"^- `([A-Z]+)`", scales["docs"][0], re.MULTILINE), list(rk.SEVERITY_ORDER))
        limit = json.loads((rk.KIT_ROOT / "profiles/default/profile.json").read_text(encoding="utf-8"))["quality_thresholds"]["confidence_drop_threshold"]
        self.assertIn(f"`rk verify` drops a finding below {limit}.", scales["docs"][0])

    def test_the_example_of_each_lens_is_a_file_that_the_kit_takes(self) -> None:
        """A lens without findings has to write a file too, and one agent asked what is in there."""
        for skill in LENSES:
            with self.subTest(skill):
                self.assertEqual(rk.validate_lens_output(self.example(skill)), [])

    def test_the_example_of_rk_biz_has_each_table_with_the_fields_that_the_page_shows(self) -> None:
        """In one review the skill named the tables and not their fields. The rows had other names, and most of their cells were empty on the page."""
        example = self.example("rk-biz")
        self.assertEqual(rk.validate_lens_output(example), [])
        page = (rk.KIT_ROOT / "assets/cockpit-template.html").read_text(encoding="utf-8")
        self.assertTrue(example["not_about_this_change"])
        for table in ("spec_coverage", "business_truth_table", "field_mapping_checks", "data_sources"):
            row = fv._row_for_board(table, example[table][0])
            self.assertEqual([name for name in row if not re.search(rf"\.{name}\b", page)], [], table)
            self.assertTrue({"status", "finding_ids"} <= row.keys(), table)

    def test_what_an_agent_saves_of_a_failed_call_is_an_error_for_the_kit(self) -> None:
        """In one review it saved only the words, as the skill said. They looked like the text of a design."""
        saved = re.search(r"The call failed: save `(.*?)`", TEXTS["rk-spec"])
        assert saved
        self.assertEqual(error_in(json.loads(saved[1])), "<what the tool said>")

    def test_the_agent_that_the_orchestrator_starts_comes_with_the_kit(self) -> None:
        self.assertIn(f"`{installer.AGENTS[0]}`", TEXTS["rk-orchestrator"])


if __name__ == "__main__":
    unittest.main()
