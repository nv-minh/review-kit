"""Looks up the sources that an AI names, in the spec, in the diff and among the pull requests.

A source that exists can still say something else: that is for a person to read.
"""

from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

from core import rk_common as rk
from core.file_changes import FileChange

# `svc/user.go:39`, `svc/user.go#L39-L41`, `svc/user.go:39,45 (create)`; `svc/user.go:-39` is line 39 of the old file
_PLACE_RE = re.compile(r"(.+?)(?::|#L)(-?\d{1,9})(?:\s*[-–]\s*L?(\d{1,9}))?(?:\s*[:,]\s*L?-?\d+(?:\s*[-–]\s*L?\d+)?)*(?=$|\s)")
# A comma in parentheses separates nothing, and neither does the one before another line number.
_SEPARATOR_RE = re.compile(r"[,;\n](?![^()]*\))(?!\s*L?-?\d+(?:\s*[-–]\s*L?\d+)?\s*(?:[,;\n]|$))")
_REQUIREMENT_ID_RE = re.compile(r"(?:REQ|AC|BIZ|FR|NFR|MAP|UI|RULE)[- #_]?\d[\w.]*", re.IGNORECASE)


def _plain(name: Any) -> str:
    """`REQ-01` and `req-1` are the same requirement, and `#L7-L9` begins at `#L7`."""
    text = re.sub(r"(#l\d+)\s*[-–]\s*l?\d+", r"\1", str(name or "").strip().lower())
    return re.sub(r"(?<!\d)0+(?=\d)", "", text)


class Sources:
    """What can be a source: the records of the spec, the lines of the diff and the pull requests."""

    def __init__(self, slice_data: Mapping[str, Any], spec_data: Optional[Mapping[str, Any]], changes: Mapping[Tuple[str, str], Sequence[FileChange]]) -> None:
        self.spec_given = spec_data is not None
        self.warnings: List[str] = []
        self.names: Dict[str, str] = {}  # what a text can call them, and what they are: `spec` or `pr`
        self._name_the_spec(spec_data or {})
        for pr in slice_data.get("prs") or []:
            for name in (pr.get("id"), pr.get("url"), f"#{pr.get('number')}", f"PR #{pr.get('number')}"):
                self._add(name, "pr")
        # The lines that the diff shows; those of the old file with a minus. None when it has no lines of the file.
        self.lines: Dict[Tuple[str, str], Set[int]] = {}
        for name in ("generated_files", "suspect_generated", "lockfile_security_diffs", "unread_files"):
            for f in slice_data.get(name) or []:
                self.lines[(str(f.get("repo") or ""), str(f.get("filename") or ""))] = set()
        for key, versions in changes.items():
            old = {n for c in versions for h in c.hunks for n in range(int(h.get("old_start") or 0), int(h.get("old_start") or 0) + int(h.get("old_count") or 0))}
            shown = set().union(*(c.shown for c in versions))
            self.lines[key] = shown.union({-n for n in old}, () if shown else old)  # a deleted file has only old lines
        self.repos = {repo for repo, _path in self.lines}

    def _add(self, name: Any, kind: str) -> None:
        if name:
            self.names.setdefault(_plain(name), kind)

    def _name_the_spec(self, spec: Mapping[str, Any]) -> None:
        for table in ("requirements", "business_rules", "field_mappings", "ui_states"):
            for record in spec.get(table) or []:
                # The author wrote the description of the pull request, so what it says is a claim.
                kind = "pr" if str(record.get("source_ref") or "").startswith("pr:") else "spec"
                for name in (record.get("id"), record.get("source_ref"), record.get("figma_node")):
                    self._add(name, kind)
        for source in [*(spec.get("sources") or []), *(spec.get("discovery_lineage") or [])]:
            if str(source.get("status") or "").startswith("parsed"):
                kind = "pr" if source.get("type") == "pr_body" else "spec"
                self._add(source.get("title"), kind)
                self._add(source.get("ref"), kind)
        jira = spec.get("jira_context") or {}
        issues = [issue for group in ("primary_issues", "parent_epics", "linked_issues") for issue in jira.get(group) or [] if issue.get("cached_path")]
        for issue in [*issues, *(spec.get("github_issues") or [])]:
            self._add(issue.get("key"), "spec")
            self._add(issue.get("url"), "spec")

    def look_up(self, value: Any, *, may_be_outside: bool = False) -> Tuple[Set[str], Dict[str, str]]:
        """What the references of a `source_ref` are (`spec`, `code`, `pr`), and why the others were not found.

        `may_be_outside`: the writer also read code that is not in the diff. Nobody can look that up here, so it is `repo`.
        """
        kinds: Set[str] = set()
        missing: Dict[str, str] = {}
        for text in value if isinstance(value, (list, tuple)) else [value]:
            text = str(text or "")
            for ref in [text] if _plain(text) in self.names else _SEPARATOR_RE.split(text):
                ref = ref.replace("`", "").strip()
                if not re.search(r"\w", ref):
                    continue
                kind = self._kind(ref) or ("repo" if may_be_outside and not _REQUIREMENT_ID_RE.match(ref) else "")
                if kind:
                    kinds.add(kind)
                else:
                    missing[ref] = self._why_missing(ref)
        return kinds, missing

    def _kind(self, ref: str) -> str:
        plain = _plain(ref)
        if plain in self.names:
            return self.names[plain]
        place = _PLACE_RE.match(ref)
        path, first = (place[1], int(place[2])) if place else (re.sub(r"\s+\(.*", "", ref), 0)
        last = int(place[3]) * (-1 if first < 0 else 1) if place and place[3] else first
        if any(not first or not lines or any(min(first, last) <= n <= max(first, last) for n in lines) for lines in self._files(path)):
            return "code"
        for name, kind in self.names.items():  # `AC5 (md:spec.md#L11)`: a name and something more
            if plain.startswith(name) and not re.match(r"[\w-]|\.\d", plain[len(name):]) and not (place and kind == "pr"):
                return kind
        return ""

    def _files(self, path: str) -> List[Set[int]]:
        """The shown lines of each file that a path can mean: `a.py`, `svc/a.py`, `api/svc/a.py`, `api#12:svc/a.py`."""
        path = rk.normalize_repo_path(path)
        found = []
        for (repo, known), lines in self.lines.items():
            before = path[: -len(known)] if known and path.endswith(known) else ""
            named = self.repos & set(re.split(r"[/:#]", before))
            if path == known or known.endswith(f"/{path}") or (before.rstrip().endswith(("/", ":")) and named <= {repo}):
                found.append(lines)
        return found

    def _why_missing(self, ref: str) -> str:
        place = _PLACE_RE.match(ref)
        files = self._files(place[1]) if place else []
        if place and files:
            line = int(place[2])
            hint = f"; a removed line is written `{place[1]}:-{line}`" if line > 0 and any(-line in lines for lines in files) else ""
            return f"the diff does not show line {abs(line)}{' of the old file' if line < 0 else ''}{hint}"
        if place or re.search(r"\w/\w", ref):
            return "no such file in the diff"
        return "not in the spec" if self.spec_given else "`rk verify` got no spec; pass it with `--spec`"

    def mark(self, writer: str, rows: Iterable[Mapping[str, Any]], name: str, *, may_be_outside: bool = False) -> List[Dict[str, Any]]:
        """The rows, with a `doubt` on each one that has no good source. `name` is the field that says what a row is about.

        The doubts are `not_found`, `guess` (it names no source), `not_in_code` (nothing shows that the pull request does
        this) and `no_spec` (a rule that no spec confirms). Only the first one is a mistake that the writer can correct.
        """
        marked = []
        for row in rows:
            kinds, missing = self.look_up(row.get("source_ref"), may_be_outside=may_be_outside)
            doubt = ""
            if missing:
                doubt = "not_found"
                reasons = ", ".join(f"`{ref}` ({why})" for ref, why in missing.items())
                self.warnings.append(f'{writer}: "{row.get(name) or ""}" names a source that does not exist: {reasons}.')
            elif not kinds:
                doubt = "guess"
            elif name == "rule" and "spec" not in kinds:
                doubt = "no_spec"
            elif row.get("change") in ("new", "changed", "removed") and "code" not in kinds:
                doubt = "not_in_code"
            marked.append({**{k: v for k, v in row.items() if k != "doubt"}, **({"doubt": doubt} if doubt else {})})
        return marked
