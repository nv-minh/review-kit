"""Looks up the sources that an AI names, in the spec, in the diff and among the pull requests.

A source that exists can still say something else: that is for a person to read. The page finds the same files in a text, with `placesIn`
in `assets/cockpit-template.html`; the spellings that both must read alike are in `tests/test_brief_sources.py`.
"""

from __future__ import annotations

import os
import re
import unicodedata
from collections import defaultdict
from typing import Any, Dict, Iterable, List, Mapping, NamedTuple, Optional, Sequence, Set, Tuple

from core import rk_common as rk
from core.document_places import DETAIL, Documents, Place
from core.file_changes import FileChange

# After the name of a file: `:39`, `#L39-L41`, `:39,45`. `:-39` is line 39 of the old file.
_LINES = r"(?::|#)L?(-?\d{1,9})(?:\s?[-–]\s?L?(\d{1,9}))?(?:\s?[:,]\s?L?-?\d{1,9}(?:\s?[-–]\s?L?\d{1,9})?)*(?!\w)"
_LINES_AT_END_RE = re.compile(_LINES + r"[.:-]*$")
_BREAK = r"\s,;|\"'“”‘’()\[\]{}<>=&→·"  # what ends a name in a text, except in the name of a file that the diff has: `app/(shop)/page.tsx`
# A comma in parentheses separates nothing, and neither does the one before another line number.
_SEPARATOR_RE = re.compile(r"[,;\n](?![^()]*\))(?!\s*L?-?\d+(?:\s*[-–]\s*L?\d+)?\s*(?:[,;\n(]|$))")
# `AC5`, `REQ-PAY-01`, `Rule #3`; or a pull request, `app#12`
_ID_RE = re.compile(
    r"(?<![\w.])(?:REQ|AC|BIZ|FR|NFR|MAP|UI|RULE)(?:-[a-z]+)*[-_ #]{0,2}\d+(?:\.\d+)*[a-z]?(?!\w)|(?P<pr>(?:[\w.-]+/)*[\w.-]*#\d+(?!\w))", re.IGNORECASE
)
_DETAIL_RE = re.compile(DETAIL)
CHANGES = ("new", "changed", "removed", "same")
_NOTHING = {"n/a", "na", "none", "null", "unknown", "tbd", "không có", "không rõ", "chưa rõ"}
_AROUND = " \t\n.,:*_\"'“”‘’()[]{}<>"


def _plain(name: Any) -> str:
    """`REQ-01`, `req 1` and `REQ1` are the same requirement, and `#L7-L9` begins at `#L7`."""
    return rk.plain_req_id(re.sub(r"(#l\d+)\s*[-–]\s*l?\d+", r"\1", unicodedata.normalize("NFKC", str(name or "")), flags=re.IGNORECASE))


class _File(NamedTuple):
    """A file as one pull request changes it."""

    pr_id: str
    repo: str
    path: str
    lines: Set[int]  # that the diff shows, those of the old file with a minus; empty when the slice has no lines of the file

    def is_behind(self, before: str, is_whole: bool) -> bool:
        """Can this stand in front of the path? Nothing, the repository, the pull request, or an address that ends with the whole path."""
        if not before or (is_whole and before in ("/", "./", "a/", "b/")):
            return True
        address = re.search(r"([^/]+)/(?:blob|blame|raw|tree)/.", before)
        owner = address[1] if address else before[:-1].rpartition("/")[2]
        return owner in (self.repo, self.pr_id) and (before.endswith(":") or (is_whole and before.endswith("/")))


def _why_not_shown(path: str, lines: "re.Match[str]", versions: Sequence[Set[int]]) -> str:
    first = int(lines[1])
    last = int(lines[2] or abs(first)) * (-1 if first < 0 else 1)
    if any(not shown or any(min(first, last) <= n <= max(first, last) for n in shown) for shown in versions):
        return ""
    hint = f"; a removed line is written `{path}:-{first}`" if first > 0 and any(-first in shown for shown in versions) else ""
    return f"the diff does not show line {abs(first)}{' of the old file' if first < 0 else ''}{hint}"


def _places(text: str, files: Iterable[_File]) -> List[Tuple[int, int, str]]:
    """Where a text names files of the diff: the start and the end of each place, and why the diff does not show its lines."""
    named: Dict[int, List[Tuple[bool, int, int, _File]]] = defaultdict(list)  # several files can have the name that ends there
    for f in files:
        name = f.path.rpartition("/")[2]
        for m in re.finditer(rf"{re.escape(name)}(?![\w/-]|\.\w)(?:{_LINES})?", text):
            end_of_path = m.start() + len(name)
            same = len(os.path.commonprefix([f.path[::-1], text[:end_of_path][::-1]]))  # so much of the path stands in the text
            is_whole = same == len(f.path)
            before = re.split(f"[{_BREAK}]", text[: end_of_path - same])[-1]
            if (is_whole or f.path[-same - 1] == "/") and f.is_behind(before, is_whole):
                named[m.end()].append((is_whole, end_of_path - same - len(before), end_of_path, f))
    places = []
    for end, fits in named.items():
        fits = [fit for fit in fits if fit[0]] or fits  # `src/a.py` is that file, and not `web/src/a.py`
        _is_whole, start, end_of_path, _f = fits[0]
        lines = re.match(_LINES, text[end_of_path:end])
        places.append((start, end, _why_not_shown(text[start:end_of_path], lines, [f.lines for *_, f in fits]) if lines else ""))
    return places


def _kind_of(source_ref: Any) -> str:
    """The author wrote the description of the pull request, so what it says is a claim and no spec."""
    return "pr" if str(source_ref or "").startswith("pr:") else "spec"


class Sources:
    """What can be a source: the records of the spec, the lines of the diff and the pull requests."""

    def __init__(self, slice_data: Mapping[str, Any], spec_data: Optional[Mapping[str, Any]], changes: Mapping[Tuple[str, str], Sequence[FileChange]]) -> None:
        self.warnings: List[str] = []
        self.not_in_spec = "not in the spec" if spec_data is not None else "`rk verify` got no spec; pass it with `--spec`"
        self.names: Dict[str, str] = {}  # what a text can call them, and what they are: `spec` or `pr`
        self._name_the_spec(spec_data or {})
        self._documents = Documents((spec_data or {}).get("documents") or [], (spec_data or {}).get("sources") or [])
        for pr in slice_data.get("prs") or []:
            number = f"#{pr.get('number')}"
            self._add("pr", pr.get("id"), pr.get("url"), number, f"PR {number}", f"{pr.get('owner')}/{pr.get('repo')}{number}", "PR body", "PR description")
        lines: Dict[Tuple[str, str, str], Set[int]] = {}
        for name in ("generated_files", "suspect_generated", "lockfile_security_diffs", "unread_files"):
            for f in slice_data.get(name) or []:
                lines[(str(f.get("pr_id") or ""), str(f.get("repo") or ""), str(f.get("filename") or ""))] = set()
        for (repo, path), versions in changes.items():
            for c in versions:
                old = {n for h in c.hunks for n in range(int(h.get("old_start") or 0), int(h.get("old_start") or 0) + int(h.get("old_count") or 0))}
                lines[(c.pr_id, repo, path)] = c.shown.union({-n for n in old}, () if c.shown else old)  # a deleted file has only old lines
        self.files = [_File(*key, shown) for key, shown in lines.items() if key[2]]

    def _add(self, kind: str, *names: Any) -> None:
        for name in filter(None, map(_plain, names)):
            if self.names.get(name) != "spec":
                self.names[name] = kind

    def _name_the_spec(self, spec: Mapping[str, Any]) -> None:
        for table in ("requirements", "business_rules", "field_mappings", "ui_states"):
            for record in spec.get(table) or []:
                ids_in_text = re.findall(r"\b[A-Z]{2,10}-\d+(?:\.\d+)*\b", f"{record.get('title')} {record.get('statement')}")
                self._add(_kind_of(record.get("source_ref")), record.get("id"), record.get("source_ref"), record.get("figma_node"), *ids_in_text)
        for document in spec.get("documents") or []:
            src = str(document.get("src") or "")
            self._add(_kind_of(src), src[:-1])  # without the sign for a place in it: `confluence:900#`
        for source in [*(spec.get("sources") or []), *(spec.get("discovery_lineage") or [])]:
            if str(source.get("status") or "").startswith("parsed"):
                title = str(source.get("title") or "")
                self._add("pr" if source.get("type") == "pr_body" else "spec", title, source.get("ref"), re.sub(r"\.[A-Za-z]\w{1,4}$", "", title))
        jira = spec.get("jira_context") or {}
        issues = [issue for group in ("primary_issues", "parent_epics", "linked_issues") for issue in jira.get(group) or [] if issue.get("cached_path")]
        for issue in [*issues, *(spec.get("github_issues") or [])]:
            key = str(issue.get("key") or "")
            self._add("spec", key, issue.get("url"), re.sub(r"^[^#]+(?=#)", "", key))  # `acme/app#12` is also `#12`

    def look_up(self, value: Any, *, may_be_outside: bool = False) -> Tuple[Set[str], Dict[str, str]]:
        """What the references of a `source_ref` are (`spec`, `code`, `pr`), and why the others were not found.

        `may_be_outside`: the writer also read code that is not in the diff. Nobody can look that up here, so it is `repo`.
        """
        kinds: Set[str] = set()
        missing: Dict[str, str] = {}
        for text in value if isinstance(value, (list, tuple)) else [value]:
            text = unicodedata.normalize("NFKC", str(text or "")[:5000]).replace("`", "")
            files = [f for f in self.files if f.path.rpartition("/")[2] in text]
            for ref in [text] if _plain(text) in self.names else _SEPARATOR_RE.split(text):
                for name, kind, why in self._read(ref, files):
                    places = self._places_in(text) - self._places_in(text.replace(name, " ")) if why else ()
                    if why and not places and not (kind == "repo" and may_be_outside):
                        missing[name] = why
                    else:
                        kinds.update({_kind_of(self._documents.documents[place.document]["src"]) for place in places} or {kind})
        return kinds, missing

    def _places_in(self, text: str) -> Set[Place]:
        """The places in documents that a text names, as `rk find` reads it."""
        return {place for mention in self._documents.mentions(text, by_title=True) for place in mention.places or [Place(mention.document)]}

    def _read(self, ref: str, files: Sequence[_File]) -> List[Tuple[str, str, str]]:
        """Each place and each id that a reference names, or else the whole of it: the text, its kind, and why it was not found.

        What was not found and can still be somewhere in a repository has the kind `repo`.
        """
        text = ref.strip(_AROUND)
        for name in (ref, text):
            if _plain(name) in self.names:
                return [(name, self.names[_plain(name)], "")]
        found = []
        rest = ref
        for start, end, why in _places(ref, files):
            found.append((ref[start:end], "repo" if why else "code", why))
            rest = rest[:start] + " " * (end - start) + rest[end:]
        for word in re.findall(f"[^{_BREAK}]+", rest):
            lines = _LINES_AT_END_RE.search(word)
            path = word[: lines.start()] if lines else word.rstrip(".:")
            if re.search(r"[./]" if lines else r"\w/.*\.[A-Za-z]\w{0,4}$", path):
                title = re.split(r"[/:]", path)[-1]  # `docs/ORD-412.md:12` is a line of the document `ORD-412.md`
                kind = next((self.names[name] for name in map(_plain, (word, path, title if "." in title else "")) if name in self.names), "")
                found.append((word.rstrip(".:-"), kind or "repo", "" if kind else "no such file in the diff"))
                rest = rest.replace(word, " ")
        for m in _ID_RE.finditer(rest):
            kind = self.names.get(_plain(m[0]), "")
            found.append((m[0], kind or ("repo" if m["pr"] else ""), "" if kind else self.not_in_spec))
        plain = _plain(text)
        if found or not re.search(r"\w", plain) or plain in _NOTHING:
            return found
        for name, kind in self.names.items():
            if plain.startswith(name) and (re.match(r"[/?#&]", plain[len(name) :]) if "://" in name else _DETAIL_RE.match(plain, len(name))):
                return [(text, kind, "")]
        return [(text, "repo", "no such file in the diff" if re.search(r"\w/\w", text) else self.not_in_spec)]

    def mark(self, writer: str, rows: Iterable[Mapping[str, Any]], name: str, *, may_be_outside: bool = False) -> List[Dict[str, Any]]:
        """The rows, with a `doubt` on each one that has no good source. `name` is the field that says what a row is about.

        The doubts are `not_found`, `guess` (it names no source), `not_in_code` (nothing shows that the pull request does
        this) and `no_spec` (a rule that no spec confirms). Only the first one is a mistake that the writer can correct.
        """
        marked = []
        for row in rows:
            kinds, missing = self.look_up(row.get("source_ref"), may_be_outside=may_be_outside)
            change, doubt = row.get("change") or "", ""
            if change and change not in CHANGES:
                self.warnings.append(f'{writer}: "{row.get(name) or ""}" has the change `{change}`. It can be `new`, `changed`, `removed` or `same`.')
            if missing:
                doubt = "not_found"
                reasons = ", ".join(f"`{ref}` ({why})" for ref, why in missing.items())
                self.warnings.append(f'{writer}: "{row.get(name) or ""}" names a source that does not exist: {reasons}.')
            elif not kinds:
                doubt = "guess"
            elif name == "rule" and "spec" not in kinds:
                doubt = "no_spec"
            elif change and change != "same" and "code" not in kinds:
                doubt = "not_in_code"
            marked.append({**{k: v for k, v in row.items() if k != "doubt"}, **({"doubt": doubt} if doubt else {})})
        return marked
