"""Regression tests for follow-up fixes found while integrating the parallel bug fixes."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core import delta_tracker  # noqa: E402


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), "-c", "user.email=t@example.com", "-c", "user.name=t", *args],
        capture_output=True, text=True, encoding="utf-8", check=True,
    )
    return proc.stdout.strip()


class LocalGitDeltaPaths(unittest.TestCase):
    def test_non_ascii_and_renamed_paths_are_reported_verbatim(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _git(repo, "init", "-q")
            (repo / "old name.txt").write_text("a\n" * 20, encoding="utf-8")
            _git(repo, "add", "-A")
            _git(repo, "commit", "-q", "-m", "base")
            base = _git(repo, "rev-parse", "HEAD")
            (repo / "café.py").write_text("print(1)\n", encoding="utf-8")
            _git(repo, "mv", "old name.txt", "new name.txt")
            _git(repo, "add", "-A")
            _git(repo, "commit", "-q", "-m", "head")
            head = _git(repo, "rev-parse", "HEAD")

            delta = delta_tracker.compute_local_git_delta(repo, base, head)

        by_name = {f["filename"]: f["status"] for f in delta["files"]}
        self.assertEqual(by_name.get("café.py"), "added", by_name)
        self.assertEqual(delta["renamed"], {"old name.txt": "new name.txt"})
        self.assertNotIn("new name.txt", by_name, "its content is the same")


class ProtectedPrefixes(unittest.TestCase):
    def test_textual_heuristic_probes_are_not_undismissable_by_prefix(self) -> None:
        profile = json.loads((ROOT / "profiles" / "default" / "profile.json").read_text(encoding="utf-8"))
        prefixes = profile["protected_suppression"]["rule_prefixes"]
        for textual in ("REV-SQL", "REV-LIKE", "FE-UNSAFE", "PY-UNSAFE", "INFRA-TF", "INFRA-GHA"):
            self.assertNotIn(textual, prefixes)
        # Deterministic, structurally certain families stay protected.
        for kept in ("SEC-", "SCA-", "SAST-", "INFRA-K8S", "REV-PLATFORM"):
            self.assertIn(kept, prefixes)


if __name__ == "__main__":
    unittest.main()
