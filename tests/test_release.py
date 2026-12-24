#!/usr/bin/env python3
"""A release must name one version everywhere, and both READMEs must list what it contains."""

from __future__ import annotations

import json
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import core  # noqa: E402
from core import installer, probe_runner  # noqa: E402


def text(name: str) -> str:
    return (ROOT / name).read_text(encoding="utf-8")


class ReleaseTests(unittest.TestCase):
    def test_every_file_names_the_same_version(self) -> None:
        found = {
            "pyproject.toml": re.findall(r'^version = "([^"]+)"', text("pyproject.toml"), re.M),
            "plugin.json.template": [json.loads(text("plugin.json.template"))["version"]],
            "CHANGELOG.md": re.findall(r"^## \[(\d[^\]]*)\]", text("CHANGELOG.md"), re.M)[:1],
            "README.md": re.findall(r"badge/version-([^-]+)-", text("README.md")),
            "README.vi.md": re.findall(r"badge/version-([^-]+)-", text("README.vi.md")),
        }
        self.assertEqual(found, {name: [core.__version__] for name in found})

    def test_the_guide_names_the_limits_of_the_default_profile(self) -> None:
        section = text("docs/profiles.md").partition("(`discovery_limits`)\n")[2].partition("\n## ")[0]
        said = {name: int(number) for name, number in re.findall(r"`(\w+)`(?: \| | \()(\d+)\b", section)}
        limits = json.loads(text("profiles/default/profile.json"))["discovery_limits"]
        self.assertEqual(said, limits)
        in_the_code = {name: int(value) for path in (ROOT / "core").glob("*.py") for name, value in re.findall(r'"((?:max|min)_\w+)", (\d+)\)', path.read_text(encoding="utf-8")) if name in limits}
        self.assertGreater(len(in_the_code), 8)
        self.assertEqual(in_the_code, {name: limits[name] for name in in_the_code}, "a profile that extends nothing has the same limits")

    def test_every_stack_pack_and_skill_is_documented_and_shipped(self) -> None:
        packs = [f"`{name}`" for name in probe_runner.STACK_MODULES]
        skills = [path.name for path in sorted((ROOT / "skills").glob("rk-*"))]
        for readme in ("README.md", "README.vi.md"):
            table_rows = [line.split("|")[1].strip() for line in text(readme).splitlines() if line.startswith("| `")]
            with self.subTest(readme):
                self.assertEqual([name for name in [*packs, *(f"`{s}`" for s in skills)] if name not in table_rows], [])
        self.assertEqual(sorted(json.loads(text("plugin.json.template"))["skills"]), [f"skills/{name}" for name in skills])
        for name in skills:
            self.assertIn(f'"skills/{name}/SKILL.md"', text("pyproject.toml"))

    def test_every_agent_is_shipped_and_can_do_its_work(self) -> None:
        agents = [path.stem for path in sorted((ROOT / "agents").glob("*.md"))]
        self.assertEqual(agents, installer.AGENTS)
        for name in agents:
            fields = dict(line.split(": ", 1) for line in text(f"agents/{name}.md").split("---\n")[1].splitlines())
            self.assertEqual((fields["name"], fields["omitClaudeMd"]), (name, "true"))
            self.assertLessEqual({"Read", "Grep", "Bash", "Write"}, set(fields["tools"].split(", ")))
            self.assertIn(f'"agents/{name}.md"', text("pyproject.toml"))


if __name__ == "__main__":
    unittest.main()
