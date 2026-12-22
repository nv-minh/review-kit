"""Which pull request changed a line: several pull requests of one repository can change the same file."""

from __future__ import annotations

from collections import defaultdict
from typing import Any, Dict, Iterable, List, NamedTuple, Optional, Sequence, Set, Tuple

from core import rk_common as rk


class FileChange(NamedTuple):
    """What one pull request changes in one file."""

    pr_id: str
    added: Dict[int, str]  # the new lines: number and text
    shown: Set[int]  # the lines of the new version that the diff shows: added ones and the code around them
    hunks: List[Dict[str, Any]]


def index_changes(files: Iterable[Any]) -> Dict[Tuple[str, str], List[FileChange]]:
    """The changes of each `(repo, filename)`, from the file records of a slice or of a reading tour."""
    changes: Dict[Tuple[str, str], List[FileChange]] = defaultdict(list)
    for f in files:
        if not isinstance(f, dict):
            continue
        hunks = rk.get_file_hunks(f)
        added = {int(a["line"]): str(a.get("text", "")) for h in hunks for a in h.get("added", [])}
        shown = set(added)
        for h in hunks:
            start = int(h.get("new_start", 1))
            shown.update(range(start, start + int(h.get("new_count", 0))))
        changes[(str(f.get("repo") or ""), str(f.get("filename") or ""))].append(FileChange(str(f.get("pr_id") or ""), added, shown, hunks))
    return dict(changes)


def change_at(changes: Sequence[FileChange], line: int, pr_id: str = "") -> Optional[FileChange]:
    """The change that a line belongs to. The line decides, then the pull request that somebody named."""

    def mismatch(change: FileChange) -> Tuple[bool, bool, bool, int]:
        return (
            line not in change.shown,
            change.pr_id != pr_id,
            line not in change.added,
            min((abs(line - n) for n in change.shown), default=0),
        )

    return min(changes, key=mismatch, default=None)
