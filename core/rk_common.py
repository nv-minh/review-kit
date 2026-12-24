#!/usr/bin/env python3
"""Shared project-agnostic utilities, GitHub (gh-axi / gh) client, git wrapper,
profile helpers, and schema validators for Review Kit v3.

Python 3.9+ standard library only. Never invokes plain `cd` into a git repo
(always uses `git -C <abs-path>`).
"""

from __future__ import annotations

import argparse
import base64
import functools
import glob
import json
import os
import re
import shutil
import ssl
import subprocess
import tempfile
import unicodedata
import urllib.request
from collections import Counter
from pathlib import Path
from typing import Any, Dict, Iterable, Iterator, List, Optional, Sequence, Set, Tuple, Union
from urllib.parse import parse_qs, unquote

try:
    import fcntl  # type: ignore
except ImportError:
    fcntl = None  # type: ignore[assignment]  # Windows

from core import profile_loader as pl
from core import regex_guard
from core import secret_patterns
from core.tool_answers import what_it_lacks

KIT_ROOT = pl.KIT_ROOT

SEVERITY_ORDER = pl.SEVERITY_ORDER
SEVERITY_RANK = {name: idx for idx, name in enumerate(SEVERITY_ORDER)}
EVIDENCE_TIERS = pl.EVIDENCE_TIERS
FINDING_TEXTS = ("id", "severity", "pass_name", "evidence_tier", "repo", "file", "title", "why", "action")  # a lens must fill them in
EVIDENCE_RANK = {name: idx for idx, name in enumerate(EVIDENCE_TIERS)}
FINDING_CATEGORIES = ["BIZ", "QUALITY", "IMPACT", "SECURITY", "CORRECTNESS", "TEST"]
VERIFICATION_STATUSES = [
    "PROVEN",
    "LIKELY",
    "NEEDS_HUMAN_CHECK",
    "UNVERIFIED",
    "DROPPED",
]
SPEC_STATUSES = [
    "MATCH",
    "DRIFT",
    "MISSING",
    "PARTIAL",
    "SCOPE_CREEP",
    "UNTESTED",
    "UNVERIFIABLE",
    "OUT_OF_SCOPE",
]
REVIEW_TIERS = ["quick", "standard", "deep"]
REVIEW_PERSPECTIVES = ["peer", "self"]
COMMENT_KINDS = ["blocking", "question", "suggestion", "nit"]

# Accepted schema names (neutral v3 canonical + v1/v2 backward-compatible aliases)
SCHEMA_ALIASES = {
    "slice": ("review-kit.slice.v1", "mint-diff-slice.v1"),
    "triage": ("review-kit.triage.v1", "mint-triage-board.v1"),
    "spec": ("review-kit.spec.v1", "mint-spec-contract.v1"),
    "lens": ("review-kit.lens.v1", "mint-lens-output.v1"),
    "judge": ("review-kit.judge.v1", "mint-judge-verdicts.v1"),
    "investigation": ("review-kit.investigation.v1", "mint-context-investigation.v1"),
    "brief": ("review-kit.brief.v1", "mint-ticket-brief.v1"),
    "board": ("review-kit.board.v1", "mint-review-board.v1"),
    "decisions": ("review-kit.decisions.v1", "mint-review-decisions.v1"),
    "llm_pack": ("review-kit.llm-pack.v1", "mint-llm-pack.v1"),
    "security": ("review-kit.security.v1",),
    "metrics": ("review-kit.rule-metrics.v1", "mint-rule-metrics.v1"),
    "audit_event": ("review-kit.audit-event.v1",),
    "audit_report": ("review-kit.audit-report.v1",),
}

PR_URL_RE = re.compile(
    r"https?://github\.com/([^/\s]+)/([^/\s]+)/pull/(\d+)"
)
PR_SHORT_RE = re.compile(r"^([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)#(\d+)$")
TEMPLATE_TICKET_PATTERN = r"\b([A-Z]{2,10}-\d+)\b"  # a profile that has this one says nothing about the keys of its project
# Names of tickets and screens have ASCII letters only, and they end where these end: in `詳細はPAY-7を参照` nobody writes a space. So `\b` and `\w` must not know others.
# Beside an underscore there is an edge, too: `SCR-012_orders` and `list_SCR-012` have a name and a word, while `get_sc_12` is one word.
_EDGE = r"(?:\b|(?<=[A-Za-z0-9])(?=_)|(?<=_)(?=(?-i:[A-Z])))"


@functools.lru_cache(maxsize=512)
def _pattern_of_names(pattern: str, flags: int = 0) -> "re.Pattern[str]":
    """A pattern for names, also one from a profile. Its `\\b` is the edge of a name."""
    return re.compile(re.sub(r"\\(.)", lambda escaped: _EDGE if escaped[1] == "b" else escaped[0], pattern), flags | re.ASCII)


JIRA_KEY_RE = _pattern_of_names(
    # The key of a project may have digits: `P2P-34` is a ticket. In `FE2-3-1`, a screen, more numbers follow. And `MAX_LEN-1` is code.
    r"(?a:(?<![A-Z]_)\b([A-Z]{2,10}-\d+|[A-Z]\d{0,8}[A-Z][A-Z0-9]{0,8}-\d+(?!-\d+(?![A-Za-z0-9])))\b)"
)
DEFAULT_SCREEN_ID_RE = _pattern_of_names(
    # A separator is mandatory between digit groups: `\d+(?:[-_]?\d+)*` is exponential on a long digit run.
    r"\b(SCR[-_]?\d+(?:[-_]\d+)*|SC[-_]?\d+(?:[-_]\d+)*|UI[-_]?\d+(?:[-_]\d+)*|FE\d+(?:-\d+)+(?:_\d+)?)\b",
    re.IGNORECASE,
)
FIGMA_URL_RE = re.compile(
    r"https?://(?:www\.)?figma\.com/(design|file|proto|board|slides|make)/([0-9A-Za-z]{10,128})(?:/branch/([0-9A-Za-z]{10,128}))?(?:/([^?\s#)]+))?(?:\?([^\s#)]+))?",
    re.IGNORECASE,
)

_CACHED_GH_USER: Optional[str] = None


class ReviewKitError(RuntimeError):
    """Actionable fail-closed error raised by Review Kit tools."""


def load_rules(
    path: Optional[Path] = None,
    *,
    profile: Optional[str] = None,
    pr_refs: Sequence[Any] = (),
    cwd: Optional[Path] = None,
    recorded_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Load the active Review Kit profile (supports `--profile`, `--rules`, env, cwd, PR auto-match, default).

    `recorded_id` is the `profile_id` found in an earlier stage's output; `profile` (the operator's choice) wins.
    """
    try:
        prof = pl.resolve_profile(
            profile_arg=profile,
            recorded_id=recorded_id,
            rules_path=path,
            pr_refs=pr_refs,
            cwd=cwd,
        )
    except Exception as exc:
        raise ReviewKitError(str(exc)) from exc
    errs = pl.validate_profile(prof)
    if errs:
        raise ReviewKitError("invalid profile:\n- " + "\n- ".join(errs))
    return prof


def rules_of_run(args: argparse.Namespace, slice_data: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """The rules for a command that goes on with a slice: of the profile that it was made with, unless `--profile` names another one.

    They also say where the repositories of the change are, as `rk prepare` was told by `--repo-path`.
    """
    of_slice = slice_data or {}
    rules = load_rules(Path(args.rules) if args.rules else None, profile=args.profile, recorded_id=of_slice.get("profile_id"), pr_refs=of_slice.get("prs") or ())
    rules.setdefault("_meta", {})["checkouts"] = (of_slice.get("given") or {}).get("checkouts") or {}
    return rules


def workspace_of_run(args: argparse.Namespace, slice_data: Optional[Dict[str, Any]]) -> Optional[Path]:
    """`--workspace`, or else the folder that `rk prepare` was given for this review."""
    folder = args.workspace or ((slice_data or {}).get("given") or {}).get("workspace")
    return Path(folder) if folder else None


def is_debugging() -> bool:
    """Whether somebody wants to see where an error in this kit comes from, instead of a line about it."""
    return os.environ.get("REVIEW_KIT_DEBUG", "").strip() not in ("", "0")


def limit(rules: Dict[str, Any], name: str, default: int) -> int:
    """A number of `discovery_limits` in the profile. Without one, and with `null`, the default holds."""
    value = (rules.get("discovery_limits") or {}).get(name)
    try:
        return int(default if value is None else value)
    except (TypeError, ValueError):
        raise ReviewKitError(f"`discovery_limits.{name}` in the profile must be a number: {value!r}") from None


class Places:
    """How many documents of one kind may still be read. What does not exist gives its place to the next one, but only as often as there are places."""

    def __init__(self, most: int) -> None:
        self.left = self.spare = max(0, most)

    def give_back(self, how_many: int) -> int:
        """So many do not exist. How many of their places are free again."""
        back = min(how_many, self.spare)
        self.left += back
        self.spare -= back
        return back

    def batches(self, names: List[Any]) -> Iterator[List[Any]]:
        """Take as many names as there are places, and again while some of them give theirs back. What stays in `names` got none."""
        while names and self.left:
            batch, names[: self.left] = names[: self.left], []
            self.left -= len(batch)
            yield batch


def get_state_dir() -> Path:
    return pl.get_state_dir()


def get_profile_state_dir(profile: Dict[str, Any], state_dir: Optional[Path] = None) -> Path:
    return pl.get_profile_state_dir(profile, state_dir=state_dir)


def resolve_workspace_path(
    rel_or_abs: str,
    profile: Optional[Dict[str, Any]] = None,
    workspace_root: Optional[Path] = None,
) -> Path:
    return pl.resolve_workspace_path(rel_or_abs, profile or {}, workspace_root=workspace_root)


def resolve_repo_local_path(
    profile: Dict[str, Any],
    repo_name: str,
    workspace_root: Optional[Path] = None,
) -> Optional[Path]:
    return pl.resolve_repo_local_path(profile, repo_name, workspace_root=workspace_root)


def parse_pr_ref(ref: str, default_owner: str = "") -> Tuple[str, str, int]:
    """Parse a GitHub PR URL, `owner/repo#123`, or `repo#123` (when default_owner set)."""
    s = ref.strip()
    m = PR_URL_RE.search(s)
    if m:
        return m.group(1), m.group(2), int(m.group(3))
    m = PR_SHORT_RE.match(s)
    if m:
        return m.group(1), m.group(2), int(m.group(3))
    if "#" in s and "/" not in s:
        repo_part, num_part = s.split("#", 1)
        if repo_part and num_part.isdigit():
            if not default_owner:
                raise ReviewKitError(
                    f"short PR reference {ref!r} requires owner (use owner/repo#123, full URL, or set profile.owner)"
                )
            return default_owner, repo_part, int(num_part)
    raise ReviewKitError(
        f"cannot parse PR reference {ref!r} (expected GitHub URL or owner/repo#123)"
    )


def pr_owner(pr: Dict[str, Any], default: str = "") -> str:
    """The owner of a PR record: boards keep only the URL."""
    if pr.get("owner"):
        return str(pr["owner"])
    try:
        return parse_pr_ref(str(pr.get("url") or ""))[0]
    except ReviewKitError:
        return default


def pr_url(owner: str, repo: str, number: int) -> str:
    return f"https://github.com/{owner}/{repo}/pull/{number}"


COMMON_NAMES = {"API", "AWS", "CASE", "CSS", "GCP", "GRPC", "HTML", "IAM", "ID", "JSON", "K8S", "SKU", "SQL", "TEST", "XML", "YAML"}  # some projects have such a key
NON_TICKET_PREFIXES = COMMON_NAMES | {
    "AC", "REQ", "BIZ", "NFR", "FR", "UI", "UTF", "ISO", "SHA", "MD", "HTTP",
    "HTTPS", "TLS", "SSL", "ERR", "RULE", "STOP", "STEP", "STAGE", "RFC", "CVE", "CWE", "PR",
}
# Where a ticket stands in a title, `fix(web): [PAY-7] …`, and in the last part of a branch.
_LEADING_KEY_RE = re.compile(r"(?:\w{1,30}(?:\([^()\n]{0,80}\))?!?:)?[^\w\n]{0,10}" + JIRA_KEY_RE.pattern)


def _ticket_pattern(profile: Optional[Dict[str, Any]]) -> str:
    """The form of a ticket key that a project has set for itself."""
    pattern = str(((profile or {}).get("signals") or {}).get("ticket_key_pattern") or "")
    return "" if pattern == TEMPLATE_TICKET_PATTERN else pattern


def _is_a_name(key: str, names: Set[str], profile: Optional[Dict[str, Any]]) -> bool:
    """Whether the first part of `API-12` is one of these names. When the pattern of the project has it, it is a ticket."""
    prefix = key.split("-", 1)[0].upper()
    return prefix in names and prefix not in _ticket_pattern(profile).upper()


def _names_in(text: str, rx: "re.Pattern[str]") -> Iterator[str]:
    """What the pattern of a project finds: its first group, or all of it when digits follow that group. In `(PAY|ORD)-\\d+` the group is only half of the name."""
    for match in rx.finditer(text):
        group = next((n for n in range(1, rx.groups + 1) if match[n]), 0)
        yield match[0] if re.search(r"\d", text[match.end(group) : match.end()]) else match[group]


def extract_jira_keys(*texts: Optional[str], profile: Optional[Dict[str, Any]] = None) -> List[str]:
    pattern = _ticket_pattern(profile)
    rx = _pattern_of_names(pattern) if pattern else JIRA_KEY_RE
    found = (key for text in texts if text for key in _names_in(text, rx))
    return list(dict.fromkeys(key for key in found if key and not _is_a_name(key, NON_TICKET_PREFIXES, profile)))


def may_be_no_ticket(key: str, profile: Optional[Dict[str, Any]] = None) -> bool:
    """Whether what looks like a ticket may as well be a screen, `SCR-12`, or another name, `API-12`."""
    screens = [] if key.split("-", 1)[0] in _ticket_pattern(profile) else extract_screen_ids(key, profile=profile)
    return key.upper() in screens or _is_a_name(key, COMMON_NAMES, profile)


def pr_texts(pr: Dict[str, Any]) -> List[Tuple[str, str]]:
    """All that people wrote about a pull request, and where. The tickets, issues, screens and links in any of it are looked up."""
    rows = [(where, pr.get(where)) for where in ("title", "head", "body")]
    rows += [("comment", said.get("body")) for name in ("comments", "review_comments") for said in pr.get(name) or [] if isinstance(said, dict)]
    rows += [("commit", message) for message in pr.get("commit_messages") or []]
    return [(where, str(text)) for where, text in rows if text]


def _names_where_a_ticket_stands(pr: Dict[str, Any]) -> List[str]:
    """What the title and the last part of the branch begin with, when it has the form of a ticket."""
    places = (str(pr.get("title") or ""), str(pr.get("head") or "").rpartition("/")[2])
    return [match[1] for match in map(_LEADING_KEY_RE.match, places) if match]


def _has_tickets(profile: Optional[Dict[str, Any]]) -> bool:
    """Whether a project says that it has tickets."""
    jira = ((profile or {}).get("trackers") or {}).get("atlassian") or {}
    return bool(_ticket_pattern(profile) or jira.get("enabled") or jira.get("site"))


def is_surely_a_ticket(pr: Dict[str, Any], key: str, profile: Optional[Dict[str, Any]] = None) -> bool:
    """Whether a pull request names a ticket with this key, when nobody can ask Jira. `[PAY-7] Orders` does, `Support GPT-4` may not, unless the project says that it has tickets."""
    return not may_be_no_ticket(key, profile) and (_has_tickets(profile) or key in _names_where_a_ticket_stands(pr))


def possible_ticket_keys(pr: Dict[str, Any], profile: Optional[Dict[str, Any]] = None) -> List[str]:
    """What may be the ticket when neither the title nor the branch has a real one: `feature/pay-7-orders`. `upgrade/node-20` looks the same, and `lodash-4.17` is a version."""
    title, branch = str(pr.get("title") or ""), str(pr.get("head") or "")
    if not _has_tickets(profile) or not all(may_be_no_ticket(key, profile) for key in extract_jira_keys(title, branch, profile=profile)):
        return []
    name = re.sub(r"\d+(?:\.\d+)+", "", branch).upper()
    return [key for key in extract_jira_keys(name, name.replace("_", " "), profile=profile) if not may_be_no_ticket(key, profile)]


def own_ticket_keys(pr: Dict[str, Any], profile: Optional[Dict[str, Any]] = None) -> List[str]:
    """The tickets that a pull request is for: those in its title or branch. Without one there, its description says it, then a comment, then a commit.

    What may be no ticket comes last: with `SCR-12` in the title, the ticket may well be in the description.
    """
    texts = pr_texts(pr)
    doubtful = [name for name in _names_where_a_ticket_stands(pr) if _is_a_name(name, COMMON_NAMES, profile)]
    for place in (("title", "head"), ("body",), ("comment",), ("commit",)):
        keys = extract_jira_keys(*(text for where, text in texts if where in place), profile=profile)
        sure = [key for key in keys if not may_be_no_ticket(key, profile)]
        doubtful = doubtful or [key for key in keys if key not in sure]
        if sure:
            return list(dict.fromkeys([*sure, *doubtful]))
    return list(dict.fromkeys(doubtful))


def given_ticket_keys(given: Iterable[str], profile: Optional[Dict[str, Any]] = None) -> List[str]:
    """The tickets that a person names on the command line: a key, also one typed in small letters, a link or a text with some. What has another form is taken as it is."""
    keys: List[str] = []
    for text in map(str.strip, given):
        keys += extract_jira_keys(text, profile=profile) or [text.upper() if re.fullmatch(r"[A-Za-z]\w*-\d+", text, re.ASCII) else text]
    return list(dict.fromkeys(filter(None, keys)))


def key_pattern(key: str) -> str:
    """A regular expression for `key` where it stands on its own: `PAY-1` is in `/browse/PAY-1`, not in `PAY-12`."""
    before = r"(?<![A-Za-z0-9])" if key[:1] != "(" else ""  # `Rules(900)`
    return rf"{before}{re.escape(key)}(?![0-9])"


def mentions_key(text: str, key: str) -> bool:
    return key in (text or "") and re.search(key_pattern(key), text) is not None


def is_part_of(name: str, whole: str) -> bool:
    """Screens have numbers with parts: `SCR-12_3` and `SCR-12-3` are parts of `SCR-12`. A whole is a part of itself."""
    return f"{name}-".startswith((f"{whole}-", f"{whole}_"))


def texts_in(value: Any) -> Iterator[str]:
    """All texts in nested rows."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, (dict, list, tuple)):
        for part in value.values() if isinstance(value, dict) else value:
            yield from texts_in(part)


def read_json_file(path: Path) -> Optional[Any]:
    """Parsed content of `path`, or None when it is missing or not valid JSON."""
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def load_json_object(path: Union[str, Path], label: str) -> Dict[str, Any]:
    """The JSON object in a file that the user names; `label` says which of their files is wrong."""
    path = Path(path).expanduser()
    if not path.is_file():
        raise ReviewKitError(f"{label} not found: {path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except ValueError as exc:
        raise ReviewKitError(f"{label} is not valid JSON: {path} ({exc})") from exc
    except OSError as exc:
        raise ReviewKitError(f"{label} cannot be read: {path} ({exc.strerror})") from exc
    if not isinstance(data, dict):
        raise ReviewKitError(f"{label} must be a JSON object: {path}")
    return data


def of_the_run(name: str, slice_path: Optional[str], slice_data: Optional[Dict[str, Any]]) -> Optional[str]:
    """What an earlier step wrote next to the slice, for a step that is run again without being told about it.

    Only in a run folder of `rk prepare`, whose files belong together: its slice says what the review was `given`.
    """
    path = Path(slice_path or "").expanduser().parent / name
    return str(path) if "given" in (slice_data or {}) and path.is_file() else None


def expand_files(names: Iterable[str]) -> List[str]:
    """The files that the user names, with each pattern such as `lens-*.json` replaced by what matches it.

    The shell does this only without quotes. A name that matches nothing stays, so that the command can report it.
    """
    found = ([name] if os.path.exists(name) else sorted(glob.glob(os.path.expanduser(name))) or [name] for name in names)
    return [path for paths in found for path in paths]


def first_of(texts: Sequence[str], most: int) -> List[str]:
    """The first ones, and at the end how many more there are: a list that just stops looks complete."""
    more = len(texts) - most
    return [*texts[:most], *([f"+{more}"] if more > 0 else [])]


def also_in_lines(numbers: Sequence[int]) -> str:
    """What the last finding of a rule says about those over its limit."""
    return f" This file has more of them, in the lines {', '.join(first_of([str(n) for n in numbers], 20))}." if numbers else ""


def estimated_tokens(text: str) -> int:
    """About how many tokens a model needs to read `text`: five for twelve letters, but seven for five signs of Japanese, Chinese or Korean.

    That is what 5,554 results of tools cost by the usage that the API reported in December 2026. Most of them are within 15% of it.
    """
    signs = len(re.findall(r"[\u2e80-\uffff]", text))
    return round((len(text) - signs) / 2.4 + 1.4 * signs)


def prune_empty(obj: Any) -> Any:
    """Drop empty strings, None, and empty lists/dicts to minimize LLM token waste."""
    if isinstance(obj, dict):
        out: Dict[str, Any] = {}
        for k, v in obj.items():
            pv = prune_empty(v)
            if pv is None or pv == "" or pv == [] or pv == {}:
                continue
            out[k] = pv
        return out
    if isinstance(obj, list):
        return [prune_empty(x) for x in obj if x is not None and x != ""]
    return obj


def shorten(text: Any, limit: int) -> str:
    """`text`, with a sign at its end when it is cut."""
    said = str(text or "")
    return said if len(said) <= limit else said[: limit - 1].rstrip() + "…"


def shorten_address(address: Any, limit: int) -> str:
    """`address` without its beginning when it is too long: its end says which document it is."""
    said = str(address or "")
    return said if len(said) <= limit else "…" + said[len(said) - limit + 1 :]


def unread_specs(spec_data: Optional[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """The documents of the change itself that nobody could read. What only a document around it links is no gap in its spec."""
    return [u for u in (spec_data or {}).get("unavailable_sources") or [] if u.get("from") != "background"]


OVER_A_LIMIT = "over the limit "  # so begins the reason when the kit had no place left for a document


def by_reason(unread: Iterable[Tuple[str, Any]]) -> List[Tuple[str, List[str]]]:
    """The names of documents that nobody read, by the reason. Those over a limit are many, and the kit read the closest ones: they come last."""
    names: Dict[str, List[str]] = {}
    for name, reason in unread:
        names.setdefault(" ".join(str(reason or "").split()), []).append(name)
    return sorted(names.items(), key=lambda told: told[0].startswith(OVER_A_LIMIT))


def describe_unread_specs(spec_data: Optional[Dict[str, Any]], *, by_title: bool = False) -> str:
    """The specs of the change itself that nobody read, by the reason and on one line. Empty when there are none.

    `by_title` is for people: they get an address only where two documents have the same title, or none. And what is long is cut, also a reason.
    """
    unread = unread_specs(spec_data)
    titles = [shorten(" ".join(str(u.get("title") or "").split()), 40) for u in unread]
    names = [str(u.get("ref")) for u in unread]
    if by_title:
        names = [title if title and titles.count(title) == 1 else shorten_address(name, 60) for title, name in zip(titles, names)]
    told = by_reason((name, u.get("reason")) for u, name in zip(unread, names))
    more = sum(len(refs) for _, refs in told[5:])
    said = [f"{', '.join(first_of(refs, 3))} ({shorten(reason, 160) if by_title else reason})" for reason, refs in told[:5]]  # what the kit says itself is shorter
    return "; ".join([*said, *([f"+{more}"] if more else [])])


def spec_warnings(spec_data: Optional[Dict[str, Any]]) -> List[str]:
    """What the reviewer must know about a spec contract: specs nobody could read, documents without requirements."""
    unread = describe_unread_specs(spec_data)
    return ([f"linked spec not read: {unread}"] if unread else []) + list((spec_data or {}).get("warnings") or [])


# GitHub's `author_association` values that mean "has access to this repository".
TRUSTED_ASSOCIATIONS = frozenset({"OWNER", "MEMBER", "COLLABORATOR"})
COMMENTS_JQ = "[.[] | {author: (.user.login // \"\"), association: (.author_association // \"\"), body: (.body // \"\")}]"


# Unicode "tag" characters: people do not see them, but a language model reads them as text. Some flags end with them.
TAG_CHARS_RE = re.compile("[\U000e0000-\U000e007f]+")
_FLAG_RE = re.compile("\U0001f3f4[\U000e0030-\U000e0039\U000e0061-\U000e007a]{3,6}\U000e007f")
_COMMENT_OR_FENCE_RE = re.compile(r"(?m)^ {0,3}(?:(?:[-*+]|\d{1,9}[.)]) +|> {0,4})*(?:(?P<fence>`{3,}|~{3,})|(?P<block><!--))|<!--|(?<!\\)(?P<code>`+)")
_BLANK_LINE_RE = re.compile(r"\n[ \t]*\n")


def table_cell(text: Any, limit: int = 0) -> str:
    """`text` as one cell of a Markdown table: on one line, cut to `limit` characters, and with its pipes escaped."""
    line = " ".join(str(text or "").split())
    return (line[:limit] if limit else line).replace("|", "\\|")


def hidden_tag_text(text: str) -> str:
    """What `text` says in Unicode tag characters outside of a flag."""
    return "".join(chr(ord(c) & 0x7F) for c in "".join(TAG_CHARS_RE.findall(_FLAG_RE.sub("", text))))


def strip_html_comments(text: Any) -> str:
    """`text` as GitHub shows it, without HTML comments; PR templates put example ticket numbers there.

    A comment that starts a line ends at `-->` or never. Inside a line, it must end in the same paragraph.
    Line breaks stay, so that line numbers do not change.
    """
    src = TAG_CHARS_RE.sub("", str(text or ""))
    out: List[str] = []
    shown = pos = 0
    end = blank = -1  # the next `-->` and the next blank line; the length of the text when there is none
    ticks: Dict[int, List[int]] = {}  # where so many backticks stand, the first place last
    for run in reversed(list(re.finditer("`+", src))):
        ticks.setdefault(len(run[0]), []).append(run.start())
    while True:
        m = _COMMENT_OR_FENCE_RE.search(src, pos)
        if not m:
            return "".join([*out, src[shown:]])
        start, pos = m.end() - 4, m.end()
        if m.group("fence"):
            close = re.compile(rf"^[ >]*{m.group('fence')}", re.MULTILINE).search(src, pos)
            pos = close.end() if close else len(src)
            continue
        if blank < pos:
            blank_line = _BLANK_LINE_RE.search(src, pos)
            blank = blank_line.start() if blank_line else len(src)
        if m.group("code"):
            closing = ticks.get(len(m.group("code")), [])  # code ends at as many backticks, in the same paragraph
            while closing and closing[-1] < pos:
                closing.pop()
            pos = closing[-1] + len(m.group("code")) if closing and closing[-1] < blank else pos
            continue
        if end < start + 2:  # `<!-->` is a whole comment
            end = src.find("-->", start + 2)
            end = end if end >= 0 else len(src)
        if not m.group("block") and (end == len(src) or blank < end):
            continue
        out.append(src[shown:start] + "\n" * src.count("\n", start, end))
        shown = pos = end + 3


def trusted_comments(raw: Any, thread_author: str) -> Tuple[List[Dict[str, str]], int]:
    """Keep the comments that may link a ticket or state a requirement, given rows fetched with `COMMENTS_JQ`, and count the others.

    Whatever a comment links to becomes the spec, and on a public repository anyone can comment.
    So only people with access to the repository count, plus whoever wrote the PR or issue itself. What a bot reports is not counted.
    """
    out: List[Dict[str, str]] = []
    others = 0
    for c in raw if isinstance(raw, list) else []:
        if not isinstance(c, dict):
            continue
        author, body = str(c.get("author") or ""), strip_html_comments(c.get("body")).strip()
        if body and (c.get("association") in TRUSTED_ASSOCIATIONS or (author and author == thread_author)):
            out.append({"author": author, "body": body})
        elif body and not author.endswith("[bot]"):
            others += 1
    return out, others


def extract_screen_ids(*texts: Optional[str], profile: Optional[Dict[str, Any]] = None) -> List[str]:
    """Extract screen IDs using profile `signals.screen_id_patterns` (or generic defaults)."""
    patterns = list(((profile or {}).get("signals") or {}).get("screen_id_patterns") or [])
    regexes = [_pattern_of_names(p, re.IGNORECASE) for p in patterns] or [DEFAULT_SCREEN_ID_RE]
    seen: List[str] = []
    for text in texts:
        if not text:
            continue
        for rx in regexes:
            for norm in map(str.upper, _names_in(text, rx)):
                if norm and norm not in seen:
                    seen.append(norm)
    return seen


def normalize_figma_node_id(raw_node: str) -> str:
    """Normalize a Figma URL `node-id` (e.g. `8710-262476` -> `8710:262476`)."""
    s = unquote(str(raw_node or "")).strip()
    if not s:
        return ""
    return re.sub(r"(\d+)-(\d+)", r"\1:\2", s)


def parse_figma_url(url: str) -> Optional[Dict[str, Any]]:
    """Parse Figma design/file/proto/board/slides/make/branch URLs into structured metadata."""
    clean_url = str(url or "").strip().rstrip(".,;)>]")
    m = FIGMA_URL_RE.search(clean_url)
    if not m:
        return None
    kind = m.group(1).lower()
    root_file_key = m.group(2)
    branch_key = m.group(3) or ""
    raw_name = m.group(4) or ""
    query_str = m.group(5) or ""

    effective_file_key = branch_key or root_file_key
    file_name = unquote(raw_name).replace("-", " ").strip() if raw_name else ""

    qs = parse_qs(query_str)
    raw_node = (qs.get("node-id") or qs.get("node_id") or [""])[0]
    norm_node = normalize_figma_node_id(raw_node)

    if kind in ("design", "file", "proto"):
        supported = (
            ["get_design_context", "get_comments", "get_variable_defs", "get_screenshot"]
            if norm_node
            else ["get_metadata", "get_comments"]
        )
    elif kind == "board":
        supported = ["get_figjam", "get_screenshot", "get_comments"]
    elif kind == "slides":
        supported = ["get_screenshot", "get_comments"]
    elif kind == "make":
        supported = ["get_design_context", "get_comments"]
        if not norm_node:
            norm_node = "0:1"
    else:
        supported = ["get_comments"]

    return {
        "url": clean_url,
        "kind": kind,
        "file_key": effective_file_key,
        "root_file_key": root_file_key,
        "branch_key": branch_key,
        "file_name": file_name,
        "node_id": raw_node,
        "normalized_node_id": norm_node,
        "supported_mcp_tools": supported,
    }


# Where macOS and Linux keep their CA certificates.
SYSTEM_CA_FILES = ("/etc/ssl/cert.pem", "/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt")


def open_url(request: urllib.request.Request, timeout: float) -> Any:
    """`urlopen` that also works with the Python from python.org, which comes without CA certificates on macOS."""
    context = ssl.create_default_context()
    own = ssl.get_default_verify_paths()
    system = next(filter(os.path.isfile, SYSTEM_CA_FILES), None)
    if system and not (own.cafile or own.capath):
        context.load_verify_locations(system)
    return urllib.request.urlopen(request, timeout=timeout, context=context)


def run_cmd(
    argv: Sequence[str],
    *,
    input_text: Optional[str] = None,
    timeout: int = 120,
    check: bool = True,
) -> subprocess.CompletedProcess:
    try:
        raw = subprocess.run(
            list(argv),
            input=None if input_text is None else input_text.encode("utf-8"),
            capture_output=True,
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError as exc:
        raise ReviewKitError(f"required binary not found: {argv[0]}") from exc
    except subprocess.TimeoutExpired as exc:
        raise ReviewKitError(
            f"command timed out after {timeout}s: {' '.join(argv[:4])}"
        ) from exc
    # Decoded here, not by subprocess: text mode turns a lone "\r" into a line break, which lets a changed file
    # forge diff headers and move its own code into another file.
    proc = subprocess.CompletedProcess(
        raw.args, raw.returncode, raw.stdout.decode("utf-8", "replace"), raw.stderr.decode("utf-8", "replace")
    )

    if check and proc.returncode != 0:
        stderr = (proc.stderr or proc.stdout or "").strip()
        raise ReviewKitError(
            f"command failed (exit {proc.returncode}): {' '.join(argv[:5])}\n{stderr[:600]}"
        )
    return proc


def decode_gh_axi_b64_lines(stdout: str) -> List[Any]:
    """Decode one or more base64-encoded JSON payloads printed by `gh-axi api` or `gh api`."""
    results: List[Any] = []
    for raw_line in stdout.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith("api_response:") or line.startswith("truncated:"):
            continue
        if line.startswith("body:"):
            line = line[len("body:") :].strip()
        if len(line) >= 2 and line[0] == '"' and line[-1] == '"':
            try:
                line = json.loads(line)
            except json.JSONDecodeError:
                line = line[1:-1]
        if not line:
            continue
        try:
            decoded = base64.b64decode(line).decode("utf-8")
            results.append(json.loads(decoded))
        except Exception as exc:
            raise ReviewKitError(
                f"failed to decode gh base64 JSON payload: {line[:120]!r}"
            ) from exc
    return results


def resolve_binary(name: str, extra_paths: Sequence[Path] = ()) -> Optional[str]:
    """Locate a CLI/AXI binary on PATH or standard user launcher paths."""
    found = shutil.which(name)
    if found:
        return found
    home = Path.home()
    candidates = [
        home / ".local" / "bin" / name,
        home / ".volta" / "bin" / name,
        Path("/opt/homebrew/bin") / name,
        *extra_paths,
    ]
    for p in candidates:
        if p.is_file() and os.access(str(p), os.X_OK):
            return str(p)
    return None


def detect_transports(
    profile: Optional[Dict[str, Any]] = None,
    workspace_root: Optional[Path] = None,
) -> Dict[str, Dict[str, Any]]:
    """Inspect active MCP / AXI / CLI transports available in the current environment."""
    gh_axi = resolve_binary("gh-axi")
    gh_cli = resolve_binary("gh")
    twg_bin = resolve_binary("twg")
    acli_bin = resolve_binary("acli")
    lavish_bin = resolve_binary("lavish-axi")
    chrome_bin = resolve_binary("chrome-devtools-axi")
    cbm_bin = resolve_binary("codebase-memory-mcp")
    home = Path.home()
    figma_mcp_dir = home / ".gemini" / "antigravity" / "mcp" / "figma_figma"
    figma_plugin_dir = home / ".gemini" / "config" / "plugins" / "figma"

    # Scan cwd or configured profile repos for a repo-level `.mcp.json` declaring figma
    repo_has_figma_mcp = False
    mcp_candidates: List[Path] = [Path.cwd() / ".mcp.json"]
    if profile:
        ws = pl.get_workspace_root(profile, override=workspace_root)
        if ws is not None:
            mcp_candidates.append(ws / ".mcp.json")
        for r in profile.get("repos") or []:
            if isinstance(r, dict) and r.get("name"):
                rp = pl.resolve_repo_local_path(profile, str(r["name"]), workspace_root=workspace_root)
                if rp is not None:
                    mcp_candidates.append(rp / ".mcp.json")
    for cand in mcp_candidates:
        if cand.is_file():
            try:
                if "figma" in cand.read_text(encoding="utf-8", errors="replace").lower():
                    repo_has_figma_mcp = True
                    break
            except Exception:
                continue

    has_antigravity_figma_mcp = figma_mcp_dir.is_dir() or figma_plugin_dir.is_dir()
    has_figma_token = bool(os.environ.get("FIGMA_ACCESS_TOKEN") or os.environ.get("FIGMA_TOKEN"))
    if has_antigravity_figma_mcp:
        figma_active, figma_kind = "figma_figma", "mcp"
    elif repo_has_figma_mcp:
        figma_active, figma_kind = "mcp__figma", "mcp"
    elif has_figma_token:
        figma_active, figma_kind = "figma-rest-api", "cli"
    else:
        figma_active, figma_kind = "local-file", "file"

    return {
        "github": {
            "active": "gh-axi" if gh_axi else ("gh" if gh_cli else "none"),
            "kind": "axi" if gh_axi else ("cli" if gh_cli else "none"),
            "axi": gh_axi,
            "cli": gh_cli,
        },
        "atlassian": {
            "active": "twg" if twg_bin else ("acli" if acli_bin else "mcp-or-file"),
            "kind": "cli" if (twg_bin or acli_bin) else "mcp",
            "twg": twg_bin,
            "acli": acli_bin,
            "mcp_hint": "mcp__atlassian__getConfluenceContent / mcp__atlassian__getJiraIssue",
        },
        "figma": {
            "active": figma_active,
            "kind": figma_kind,
            "antigravity_mcp": has_antigravity_figma_mcp,
            "repo_mcp_declared": repo_has_figma_mcp,
            "api_token_present": has_figma_token,
            "mcp_hint": "figma_figma (get_design_context / get_metadata / get_comments / get_screenshot) or mcp__figma__*",
        },
        "board": {
            "active": "lavish-axi" if lavish_bin else "html-file",
            "kind": "axi" if lavish_bin else "file",
            "axi": lavish_bin,
        },
        "browser": {
            "active": "chrome-devtools-axi" if chrome_bin else "none",
            "kind": "axi" if chrome_bin else "none",
            "axi": chrome_bin,
        },
        "code_graph": {
            "active": "codebase-memory-mcp" if cbm_bin else "git-grep",
            "kind": "mcp" if cbm_bin else "cli",
            "mcp_binary": cbm_bin,
        },
    }


def gh_current_user(*, force_refresh: bool = False) -> str:
    """Return the authenticated GitHub login via gh-axi/gh (cached; returns '' on offline/error)."""
    global _CACHED_GH_USER
    if _CACHED_GH_USER is not None and not force_refresh:
        return _CACHED_GH_USER
    try:
        res = gh_api_json("/user", "{login}", timeout=15)
        login = str((res or {}).get("login") or "").strip() if isinstance(res, dict) else ""
    except ReviewKitError:
        login = ""
    _CACHED_GH_USER = login
    return login


def _select_github_transport() -> Tuple[str, str]:
    pref = os.environ.get("REVIEW_KIT_GH_TRANSPORT", "auto").strip().lower()
    gh_axi = resolve_binary("gh-axi")
    gh_cli = resolve_binary("gh")
    if pref == "cli" and gh_cli:
        return "cli", gh_cli
    if pref == "axi" and gh_axi:
        return "axi", gh_axi
    if gh_axi:
        return "axi", gh_axi
    if gh_cli:
        return "cli", gh_cli
    raise ReviewKitError("neither `gh-axi` (AXI) nor `gh` (CLI) found on PATH")


def gh_api_json(
    endpoint: str,
    jq_expr: str = ".",
    *,
    method: str = "GET",
    paginate: bool = False,
    input_obj: Optional[Dict[str, Any]] = None,
    timeout: int = 120,
) -> Any:
    """Call GitHub API via `gh-axi` (AXI preferred) with lossless fallback to `gh` (CLI)."""
    kind, gh_bin = _select_github_transport()
    wrapped_jq = f"({jq_expr}) | tojson | @base64"
    stdin_text: Optional[str] = None
    if input_obj is not None:
        stdin_text = json.dumps(input_obj)

    if kind == "axi":
        argv: List[str] = [gh_bin, "api"]
        if method.upper() != "GET":
            argv.append(method.upper())
        argv.extend([endpoint, "--full", "--jq", wrapped_jq])
        if paginate:
            argv.append("--paginate")
        if input_obj is not None:
            argv.extend(["--input", "-"])
    else:
        argv = [gh_bin, "api", "-X", method.upper(), endpoint, "--jq", wrapped_jq]
        if paginate:
            argv.append("--paginate")
        if input_obj is not None:
            argv.extend(["--input", "-"])

    proc = run_cmd(argv, input_text=stdin_text, timeout=timeout, check=True)
    items = decode_gh_axi_b64_lines(proc.stdout)
    if not items:
        return [] if paginate else None
    if paginate:
        merged: List[Any] = []
        for page in items:
            if isinstance(page, list):
                merged.extend(page)
            else:
                merged.append(page)
        return merged
    return items[0]


def gh_pr_diff_full(owner: str, repo: str, number: int, timeout: int = 120) -> str:
    """Fetch complete unified PR diff text via `gh-axi` (AXI) or `gh` (CLI fallback)."""
    kind, gh_bin = _select_github_transport()
    if kind == "axi":
        proc = run_cmd(
            [gh_bin, "pr", "diff", str(number), "-R", f"{owner}/{repo}", "--full"],
            timeout=timeout,
            check=True,
        )
        for raw_line in proc.stdout.split("\n"):
            stripped = raw_line.strip()
            if stripped.startswith("diff:"):
                val = stripped[len("diff:") :].strip()
                if val.startswith('"'):
                    return json.loads(val)
                return val
        return proc.stdout
    proc = run_cmd(
        [gh_bin, "pr", "diff", str(number), "-R", f"{owner}/{repo}"],
        timeout=timeout,
        check=True,
    )
    return proc.stdout


def twg_run_json(
    args: Sequence[str],
    *,
    timeout: int = 90,
) -> Tuple[Optional[Any], Optional[str]]:
    """Run Atlassian Teamwork Graph CLI (`twg`) and return (data, error).

    Both are set when `twg` answers with partial results, e.g. for a batch of tickets of which one does not exist.
    The mode for agents is off, also when the shell has it: there a long answer is only a summary.
    """
    twg_bin = resolve_binary("twg")
    if not twg_bin:
        return None, "twg CLI not installed"
    env = {name: value for name, value in os.environ.items() if name != "TWG_AGENT_DEFAULTS"}
    try:
        proc = subprocess.run(
            [twg_bin, *args],
            stdin=subprocess.DEVNULL,
            encoding="utf-8",
            errors="replace",
            capture_output=True,
            timeout=timeout,
            check=False,
            env=env,
        )
    except Exception as exc:
        return None, f"twg execution failed: {exc}"
    return read_twg_answer(proc.returncode, proc.stdout, proc.stderr)


def read_twg_answer(exit_code: int, out: str, err: str = "") -> Tuple[Optional[Any], Optional[str]]:
    """The data in what `twg` printed, and why there is none or not all of it."""
    out, err = out.strip(), " ".join(err.split())
    if exit_code not in (0, 3):  # 3: partial results
        return None, f"twg exited {exit_code}: {(err or ' '.join(out.split()))[:300]}"
    if not out:
        return None, "twg returned empty output"
    if not out.startswith(("{", "[")):  # a summary, with the name of the file that has the whole answer. Before 1.4.3 `twg` prints it for every agent
        named = re.search(r"""^\s*stdout\s*[:=]\s*["']?(\S.*?)["']?\s*$""", out, re.MULTILINE)
        if not named or not Path(named[1]).is_file():
            return None, f"could not locate JSON payload in twg output: {out[:160]}"
        out = Path(named[1]).read_text(encoding="utf-8", errors="replace")
    try:
        data = json.loads(out)
    except ValueError as exc:
        return None, f"invalid twg JSON: {exc}"
    error = what_it_lacks(data)
    if exit_code == 3:
        error = (error or "twg returned partial results") + (f": {err[:300]}" if err else "")
    return data, error or None


def slice_hunk_snippet(hunk: Dict[str, Any], target_line: int, radius: int = 4) -> str:
    """Extract a unified-diff snippet around `target_line` with exact `@@ -old +new @@` header.

    Credentials in the excerpt are masked and overlong lines are cut, whichever rule asked for it.
    """
    raw = hunk.get("raw_lines", [])
    if not raw:
        return ""
    old_line = int(hunk.get("old_start", 1))
    new_line = int(hunk.get("new_start", 1))
    coords: List[Tuple[int, int, str]] = []
    hit_idx = -1
    for ln in raw[1:]:
        coords.append((old_line, new_line, ln))
        if ln.startswith("+"):
            if new_line == target_line and hit_idx < 0:
                hit_idx = len(coords) - 1
            new_line += 1
        elif ln.startswith("-"):
            old_line += 1
        elif ln.startswith("\\"):
            pass
        else:
            old_line += 1
            new_line += 1
    if not coords:
        return raw[0]
    if hit_idx < 0:
        lo, hi = 0, min(len(coords), 9)
    else:
        lo = max(0, hit_idx - radius)
        hi = min(len(coords), hit_idx + radius + 1)
    s_old, s_new, _ = coords[lo]
    ctx = hunk.get("context", "")
    header = f"@@ -{s_old} +{s_new} @@" + (f" {ctx}" if ctx else "")
    # Mask before the final cut, so a token at the cut is recognised whole instead of being shown in half.
    # The lines of a private key look like one only below its first line, which may be above the excerpt.
    mark = next((i for i in range(lo - 1, -1, -1) if "-----BEGIN" in coords[i][2] or "-----END" in coords[i][2]), lo)
    start = lo if "-----END" in coords[mark][2] else mark
    body = "\n".join(regex_guard.clip_line(c[2], 2 * regex_guard.MAX_LINE_LEN) for c in coords[start:hi])
    return "\n".join([header] + [regex_guard.clip_line(ln) for ln in secret_patterns.redact(body).split("\n")[lo - start:]])


def git_run(repo_dir: Path, *args: str, check: bool = True, timeout: int = 90) -> subprocess.CompletedProcess:
    """Run git using `-C <abs-path>` (never `cd`)."""
    return run_cmd(["git", "-C", str(repo_dir.resolve()), *args], check=check, timeout=timeout)


def ensure_bare_cache(cache_dir: Path, owner: str, repo: str) -> Path:
    bare_dir = cache_dir / owner / f"{repo}.git"
    bare_dir.parent.mkdir(parents=True, exist_ok=True)
    if not bare_dir.is_dir():
        run_cmd(["git", "init", "-q", "--bare", str(bare_dir)], check=True)
    return bare_dir


HUNK_HEADER_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(.*)$")


@functools.lru_cache(maxsize=512)
def _compile_regex(pattern: str, flags: int = 0) -> re.Pattern:
    return re.compile(pattern, flags)


def read_diff_file(path: Path) -> str:
    """Read a diff without newline translation, for the same reason `run_cmd` decodes its own output."""
    return path.read_bytes().decode("utf-8", "replace")


def split_diff_lines(text: str) -> List[str]:
    """Split diff text on "\\n" only (never on U+2028, form feed, lone CR, ...).

    A single trailing "\\r" is dropped from each line so CRLF diffs parse like LF ones.
    `str.splitlines()` must not be used on diffs: attacker-controlled content can contain
    characters it treats as line breaks and thereby forge hunk or file headers.
    """
    if not text:
        return []
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    return [ln[:-1] if ln.endswith("\r") else ln for ln in lines]


def parse_patch_hunks(patch_text: str) -> List[Dict[str, Any]]:
    """Parse a single file's unified diff patch into hunks with exact new-side line numbers.

    Parsing is driven by the old/new line counts in each `@@ -a,b +c,d @@` header, so a body
    line such as `+++i;` or `--- sql comment` is never mistaken for a file header.
    """
    hunks: List[Dict[str, Any]] = []
    if not patch_text:
        return hunks

    current: Optional[Dict[str, Any]] = None
    old_line = 0
    new_line = 0
    old_left = 0
    new_left = 0

    for raw in split_diff_lines(patch_text):
        m = HUNK_HEADER_RE.match(raw)
        if m:
            if current is not None:
                hunks.append(current)
            old_line = int(m.group(1))
            new_line = int(m.group(3))
            old_left = int(m.group(2) or "1")
            new_left = int(m.group(4) or "1")
            current = {
                "header": raw,
                "context": m.group(5).strip(),
                "old_start": old_line,
                "old_count": old_left,
                "new_start": new_line,
                "new_count": new_left,
                "added": [],
                "removed": [],
                "raw_lines": [raw],
            }
            continue

        if current is None:
            continue

        if raw.startswith("\\"):
            current["raw_lines"].append(raw)
            continue
        if old_left <= 0 and new_left <= 0:
            # Hunk is complete: anything else is trailing text (truncation marker, signature).
            continue

        if raw.startswith("+"):
            current["raw_lines"].append(raw)
            current["added"].append({"line": new_line, "text": raw[1:]})
            new_line += 1
            new_left -= 1
        elif raw.startswith("-"):
            current["raw_lines"].append(raw)
            current["removed"].append({"line": old_line, "text": raw[1:]})
            old_line += 1
            old_left -= 1
        elif raw.startswith(" ") or raw == "":
            current["raw_lines"].append(raw)
            old_line += 1
            new_line += 1
            old_left -= 1
            new_left -= 1
        else:
            # Not a valid body line: the hunk ended early (truncated or malformed counts).
            old_left = new_left = 0

    if current is not None:
        hunks.append(current)
    return hunks


def get_file_hunks(fentry: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Return parsed hunks for a slice logic_file, parsing compact `patch` lazily when needed."""
    hunks = fentry.get("hunks")
    if isinstance(hunks, list) and (hunks or "patch" not in fentry):
        return hunks
    patch = fentry.get("patch") or fentry.get("patch_preview") or ""
    if not patch:
        return []
    return parse_patch_hunks(str(patch))


def new_lines(fentry: Dict[str, Any]) -> str:
    """The lines that a change adds to a file."""
    return "\n".join(str(line.get("text") or "") for hunk in get_file_hunks(fentry) for line in hunk.get("added") or [])


def is_generated_file(filename: str, rules: Dict[str, Any]) -> bool:
    for pattern in rules.get("generated_patterns", []):
        if _compile_regex(pattern).search(filename):
            return True
    return False


_SOURCE_EXTS = frozenset(
    "go py pyi pyx js jsx mjs cjs ts tsx mts cts vue svelte astro java kt kts groovy gradle scala clj rb rake gemspec erb rs php phtml "
    "cs csproj cshtml fs vb swift m mm c cc cpp cxx h hh hpp dart ex exs erl lua pl pm r jl sol sh bash zsh fish ps1 psm1 bat cmd "
    "sql proto graphql graphqls gql html htm css scss sass less tf tfvars hcl json jsonc json5 yaml yml toml ini cfg conf properties "
    "xml props tpl j2 ejs hbs env".split()
)
_SOURCE_NAME_RE = re.compile(
    r"^(?:Dockerfile|Containerfile|Makefile|Jenkinsfile|Procfile|Rakefile|Gemfile|Podfile|Vagrantfile|CMakeLists\.txt|requirements.*\.txt|\.env|\.npmrc|go\.mod)(?:\..*)?$",
    re.IGNORECASE,
)


def is_source_file(filename: str) -> bool:
    """Code or configuration: text that somebody wrote and a machine reads. Documents and data are not."""
    path = Path(str(filename or ""))
    return path.suffix[1:].lower() in _SOURCE_EXTS or bool(_SOURCE_NAME_RE.search(path.name))


def _repo_role(rules: Dict[str, Any], repo: Optional[str]) -> str:
    if not repo:
        return ""
    entry = pl.find_repo_entry(rules, repo)
    if entry:
        return str(entry.get("role") or "").strip().lower()
    return ""


def _repo_skip_layers(rules: Dict[str, Any], repo: Optional[str], filename: str) -> set:
    skip: set = set()
    entry = pl.find_repo_entry(rules, repo or "") if repo else None
    role = str((entry or {}).get("role") or "").strip().lower()
    if role in ("backend", "be", "be-bff", "contract", "infra", "data"):
        skip.add("L6")
    if role in ("frontend", "fe", "mobile"):
        skip.add("L4")
    if entry:
        for lid in entry.get("skip_layers") or []:
            skip.add(str(lid))
        for prefix in entry.get("skip_l4_prefixes") or []:
            if filename.startswith(str(prefix)):
                skip.add("L4")
    return skip


# Config / delivery files that carry credentials or deployment behaviour but match no profile layer pattern.
# Migrations and schemas below such a folder only reach a test database.
_TEST_FOLDER_RE = re.compile(r"(?:^|/)(?:tests?|__tests__|spec|e2e|component-test|integration-test|fixtures|testdata)/")
_CONFIG_DELIVERY_FILE_RE = re.compile(
    r"(?:^|/)(?:[Dd]ockerfile|Containerfile)(?:\.[^/]*)?$|\.(?:[Dd]ockerfile|[Cc]ontainerfile)$"
    r"|(?:^|/)\.env(?:\.[^/]*)?$"
    r"|(?:^|/)\.(?:npmrc|pypirc|yarnrc\.yml|netrc)$"
    r"|(?:^|/)appsettings[^/]*\.json$"
    r"|(?:^|/)application[^/]*\.(?:ya?ml|properties)$"
    r"|(?:^|/)(?:manifests?|kustomize|overlays|deploy(?:ments?)?|charts)/.*\.(?:ya?ml|json|tpl|conf|env)$"
    r"|(?:^|/)(?:nginx|haproxy|envoy)[^/]*\.(?:conf|cfg|ya?ml)$|(?:^|/)conf\.d/[^/]+\.conf$"
    r"|(?:^|/)(?:\.gitlab-ci|azure-pipelines|bitbucket-pipelines)\.ya?ml$|(?:^|/)\.circleci/|(?:^|/)Jenkinsfile(?:\.[^/]*)?$"
)
_K8S_API_VERSION_RE = re.compile(r"^[+ ]?apiVersion:\s*\S", re.MULTILINE)
_K8S_KIND_RE = re.compile(r"^[+ ]?kind:\s*[A-Z]", re.MULTILINE)
# Settings that only Kubernetes has; a patch in the middle of a manifest shows no `kind`.
_K8S_SETTING_RE = re.compile(r"^[+ ]?\s*(?:-\s+)?(?:securityContext|hostNetwork|hostPID|runAsUser)\s*:", re.MULTILINE)


def is_kubernetes_yaml(filename: str, text: str) -> bool:
    """True for a YAML file whose text or patch belongs to a Kubernetes manifest, whatever its folder is called."""
    if not filename.lower().endswith((".yml", ".yaml")):
        return False
    return bool((_K8S_API_VERSION_RE.search(text) and _K8S_KIND_RE.search(text)) or _K8S_SETTING_RE.search(text))


def classify_file_layer(
    filename: str, rules: Dict[str, Any], repo: Optional[str] = None, patch: str = ""
) -> Dict[str, Any]:
    """Classify a repo file path into L0..L8 layer metadata using profile rules & repo role.

    `patch` helps with manifests in folders that no pattern knows.
    """
    layers = rules.get("layers", [])
    by_id = {layer["id"]: layer for layer in layers}
    if is_generated_file(filename, rules):
        return by_id["L8"]

    skip_layers = _repo_skip_layers(rules, repo, filename)
    role = _repo_role(rules, repo)

    def first_match(layer_ids: Sequence[str]) -> Optional[Dict[str, Any]]:
        for lid in layer_ids:
            if lid in by_id and lid not in skip_layers:
                if any(_compile_regex(pat).search(filename) for pat in by_id[lid].get("patterns", [])):
                    return by_id[lid]
        return None

    # Check tests BEFORE general L3/L4/L5/L6 patterns so test files stay in L7 unless L0/L1/L2.
    layer = first_match(("L1", "L2", "L7") if _TEST_FOLDER_RE.search(filename) else ("L0", "L1", "L2", "L7"))
    if layer:
        return layer
    # Config/delivery files: neither "docs" (L7) nor the code of the service whose folder they are in (L3-L6).
    if "L2" in by_id and "L2" not in skip_layers:
        if _CONFIG_DELIVERY_FILE_RE.search(filename) or is_kubernetes_yaml(filename, patch):
            return by_id["L2"]
    layer = first_match(("L3", "L4", "L5", "L6"))
    if layer:
        return layer

    if role in ("frontend", "fe", "mobile") or re.search(r"\.(tsx|jsx|vue|svelte|css|scss|less)$", filename):
        return by_id.get("L6", by_id["L3"])
    if re.search(r"\.(ts|js|mjs|cjs|mts|cts)$", filename) and role not in ("backend", "be", "be-bff", "contract", "infra"):
        return by_id.get("L6", by_id["L3"])
    if re.search(r"\.(go|py|sql|proto|tf|sh|bash|zsh|java|kt|rs|rb|cs|cpp|c|h|php|swift|scala|dart|ex|exs|lua|ps1|ts|js|mjs|cjs|mts|cts)$", filename):
        return by_id["L3"]
    return by_id["L7"]


_CODE_FILE_RE = re.compile(
    r"\.(?:go|py|sql|proto|tf|sh|bash|zsh|java|kt|rs|rb|cs|cpp|c|h|php|swift|scala|dart|exs?|lua|ps1|[cm]?[jt]s|[jt]sx|vue|svelte|css|scss|less)$"
)
_PROSE_FILE_RE = re.compile(r"\.(?:md|mdx|markdown|rst|adoc|feature)$", re.IGNORECASE)
_DOCS_FOLDER_RE = re.compile(r"(?:^|/)docs?/")
_TEST_NAME_RE = re.compile(r"(?:^|/)test_[^/]+$|(?:_test|\.test|Test)\.\w+$")
_TEST_CODE_RE = re.compile(r"\.spec\.\w+$|(?:^|/)spec/")
_TEST_DATA_RE = re.compile(
    r"(?:^|/)(?:tests?|__tests__|e2e|(?:component|integration|contract)-test|pact|fixtures|testdata)/"
    r"|(?:^|/)spec/(?:.*/)?(?:fixtures?|factories|cassettes|support|dummy|__snapshots__)/"
)


def is_test_file(filename: str) -> bool:
    """A test, or data of a test. The layer of the tests also has all that is no code: documents, settings, templates.

    The lenses get only the name of a test, so a file is none in doubt: a folder `spec` may have tests or the specification, and one below `docs` what a team wants to test.
    """
    is_code = bool(_CODE_FILE_RE.search(filename))
    if _PROSE_FILE_RE.search(filename) or (_DOCS_FOLDER_RE.search(filename) and not (is_code and _TEST_NAME_RE.search(filename))):
        return False
    return bool(_TEST_NAME_RE.search(filename) or _TEST_DATA_RE.search(filename) or (is_code and _TEST_CODE_RE.search(filename)))


def estimate_review_minutes(layer: Dict[str, Any], real_loc: int) -> float:
    rate = float(layer.get("minutes_per_100_loc", 2.0))
    if real_loc <= 0:
        return 0.5
    mins = (real_loc / 100.0) * rate
    return round(max(0.5, min(mins, 45.0)), 1)


def severity_max(levels: Sequence[str]) -> str:
    best = "LOW"
    best_rank = 99
    for lvl in levels:
        u = str(lvl).upper()
        if u in SEVERITY_RANK and SEVERITY_RANK[u] < best_rank:
            best = u
            best_rank = SEVERITY_RANK[u]
    return best if best_rank < 99 else "CLEAN"


def _schema_matches(value: Any, kind: str) -> bool:
    return str(value or "") in SCHEMA_ALIASES.get(kind, ())


def validate_triage_payload(payload: Dict[str, Any]) -> List[str]:
    """Fail-closed schema validation for `review-kit.triage.v1` (or legacy `mint-triage-board.v1`)."""
    errors: List[str] = []
    if not isinstance(payload, dict):
        return ["payload must be a JSON object"]
    if not _schema_matches(payload.get("schema"), "triage"):
        errors.append(
            f"schema must be one of {SCHEMA_ALIASES['triage']}, got {payload.get('schema')!r}"
        )
    for key in ("generated_at", "title", "prs", "edges", "conflicts"):
        if key not in payload:
            errors.append(f"missing required top-level key: {key}")
    if "prs" in payload and not isinstance(payload["prs"], list):
        errors.append("prs must be a list")
    for idx, pr in enumerate(payload.get("prs", [])):
        if not isinstance(pr, dict):
            errors.append(f"prs[{idx}] must be an object")
            continue
        for req in ("id", "repo", "number", "url", "title", "author", "base", "head", "risk_level", "real_loc", "generated_loc"):
            if req not in pr:
                errors.append(f"prs[{idx}] missing field {req!r}")
        rl = pr.get("risk_level")
        if rl not in (*SEVERITY_ORDER, "CLEAN"):
            errors.append(f"prs[{idx}].risk_level invalid: {rl!r}")
    return errors


def infer_finding_category(finding: Dict[str, Any]) -> str:
    """Infer a canonical category for a finding when not explicitly set."""
    cat = str(finding.get("category", "")).upper().strip()
    if cat in FINDING_CATEGORIES:
        return cat
    rid = str(finding.get("rule_id", "")).upper()
    pn = str(finding.get("pass_name", "")).lower()
    if rid.startswith(("BIZ-", "SPEC-", "MAP-")) or "spec" in pn or "business" in pn:
        return "BIZ"
    if rid.startswith(("MINT-L3", "REV-LIKE", "REV-SQL-INJECTION", "FE-UNSAFE", "FE-TARGET-BLANK", "PY-UNSAFE", "SEC-", "SCA-", "SAST-", "INFRA-K8S", "INFRA-TF", "INFRA-GHA", "INFRA-DOCKER-ROOT")) or "security" in pn or "authz" in pn:
        return "SECURITY"
    if rid.startswith(("QUAL-", "REV-ERR-WRAP", "FE-TYPE", "FE-CONSOLE", "FE-MUTATION", "PY-")) or "quality" in pn or "standard" in pn:
        return "QUALITY"
    if rid.startswith(("FE-TEST", "PY-TEST", "TEST-")) or "test" in pn:
        return "TEST"
    if rid.startswith(("MINT-L1", "PROTO-PIN", "REV-PLATFORM", "REV-SQL-DESTRUCTIVE", "MINT-L4", "RK-STALE", "MINT-STALE")) or "platform" in pn or "blast" in pn or "impact" in pn:
        return "IMPACT"
    return "CORRECTNESS"


def needs_judge(finding: Dict[str, Any], tier: str) -> bool:
    """Whether a finding is severe enough that `rk-judge` checks it: from HIGH, and from MEDIUM on the deep tier or about security."""
    least = "MEDIUM" if tier == "deep" or infer_finding_category(finding) == "SECURITY" else "HIGH"
    return SEVERITY_RANK.get(str(finding.get("severity")), len(SEVERITY_RANK)) <= SEVERITY_RANK[least]


def may_be_folded(finding: Dict[str, Any]) -> bool:
    """Whether a finding gives way when there are many LOW ones: a remark about style or tests, and what a scanner reports.

    The others say what can go wrong. Who does not see such a finding does not know that somebody found it.
    """
    return finding.get("severity") == "LOW" and (finding.get("origin") == "tool" or infer_finding_category(finding) in ("QUALITY", "TEST"))


def coerce_line(value: Any, default: int = 1) -> int:
    """Parse a finding line from untrusted JSON (`42`, `"42-44"`, `"L42"`, `[42, 44]`, `None`) into a positive int."""
    if isinstance(value, (list, tuple)):
        value = value[0] if value else None
    if isinstance(value, bool):
        return default
    if isinstance(value, (int, float)):
        return int(value) if 1 <= value < 1e9 else default
    m = re.search(r"\d{1,9}", str(value or ""))
    return (int(m.group()) if m else 0) or default


def percent(value: Any) -> Optional[int]:
    """A confidence from untrusted JSON as 0..100. Models also write it as a fraction: `0.8`, or `1` when they are sure."""
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    if number != number:  # NaN
        return None
    return int(max(0.0, min(100.0, number * 100 if 0 < number <= 1 else number)) + 1e-9)  # 0.57 * 100 is 56.99…


_NOTHING = {"n/a", "na", "no", "none", "null", "nothing", "unknown", "tbd", "không", "không có", "không rõ", "chưa rõ", "なし"}


def says_nothing(text: Any) -> bool:
    """Whether a field is empty in the words of an AI, such as `N/A`, `none` or `-`."""
    plain = str(text or "").strip().lower()
    return plain in _NOTHING or not re.search(r"\w", plain)


def as_str_list(value: Any) -> List[str]:
    """A list of texts from untrusted JSON, where a single text or `null` may stand for the list."""
    if value is None or value == "":
        return []
    if isinstance(value, (list, tuple, set)):
        return [str(x) for x in value if x not in (None, "")]
    return [str(value)]


def normalize_repo_path(path: Any) -> str:
    """Normalize a repo-relative path: `\\` to `/`, drop leading `./` PREFIXES (never a character set)."""
    p = str(path or "").strip().replace("\\", "/")
    while p.startswith("./"):
        p = p[2:]
    return p


def _normalize_title_for_fingerprint(title: Any) -> str:
    t = re.sub(r"\d+", "#", str(title or "").lower())
    # Code scanning alerts are tracked by this value, so it still counts only ASCII letters. Of a Japanese or
    # Cyrillic title that would leave nothing, and every finding of a rule in a file would be the same one.
    latin = all(unicodedata.name(c, "").startswith("LATIN") for c in t if c.isalpha())
    t = re.sub(r"[^a-z0-9#]+" if latin else r"[^\w#]+", " ", t)
    return re.sub(r"\s+", " ", t).strip()[:80]


def compute_finding_fingerprint(finding: Dict[str, Any]) -> str:
    """Stable, line-insensitive suppression/dedup fingerprint.

    Format `RULE|repo|path` plus `|<title-hash>` when a title is known, so two different issues of the
    same rule in the same file are not conflated. Path digits are significant (`0001_x.sql` != `0002_x.sql`).
    """
    import hashlib

    rid = str(finding.get("rule_id") or finding.get("pass_name") or "UNKNOWN").strip().upper()
    repo = str(finding.get("repo") or "").strip().lower()
    norm_path = normalize_repo_path(finding.get("file"))
    base = f"{rid}|{repo}|{norm_path}"
    title = _normalize_title_for_fingerprint(finding.get("title"))
    if not title:
        return base
    return f"{base}|{hashlib.sha1(title.encode('utf-8')).hexdigest()[:10]}"


def compute_finding_fingerprint_coarse(finding: Dict[str, Any]) -> str:
    """Legacy `RULE|repo|path` key (no title) used to honour title-less dismissal records."""
    return compute_finding_fingerprint({k: v for k, v in finding.items() if k != "title"})


def known_repo_label(label: str, known: Iterable[str]) -> str:
    """The slice's name for a repo that a lens wrote as `acme/api`, `API`, `api#12` or a URL."""
    names = list(known)
    if label in names:
        return label
    short = label.split("#", 1)[0].rstrip("/").rsplit("/", 1)[-1].lower()
    return next((name for name in names if name.lower() == short), label)


def name_the_same_package(a: Dict[str, Any], b: Dict[str, Any]) -> bool:
    """False for vulnerable dependencies of different names. They share a rule and a CWE, often on neighbouring lines."""
    for f, other in ((a, b), (b, a)):
        package = (str(f.get("dependency") or "").split("|") + [""])[1]
        text = " ".join(str(other.get(k) or "") for k in ("dependency", "title", "why"))
        if package and not re.search(rf"(?<![\w-]){re.escape(package)}(?![\w-])", text, re.IGNORECASE):
            return False
    return True


# Words that say that something is wrong, but not what: two findings can share them and be different problems.
GENERAL_WORDS = frozenset(
    (
        "a an and any are as at be been being by can could do does for from has have id if in into is it its may might no not of on or should so that the "
        "this to was when where which will with without "
        "call called calls check checked checks code error errors field file function handled handling incorrect invalid lack line method missing "
        "possible potential unhandled unsafe use used uses using validate validated validation value values wrong "
        "bị cho chưa có các của dòng dẫn gây giá gửi hoặc hàm khi không kiểm là lỗi lý một nếu những này sai thiếu thể tra trị trong và với xử đến được"
    ).split()
)
_CODE_NAME_RE = re.compile(r"`([^`]+)`|\b([A-Za-z_]\w*(?:[a-z0-9][A-Z]|_)\w*|\w+(?:\.\w+)+|\w+(?=\(\)))")


def same_subject(title_a: Any, title_b: Any) -> bool:
    """True when two titles seem to describe one problem in different words. In doubt they do not.

    They share at least two words, and half of the shorter title. Titles that name different functions, columns or
    files are different problems, however similar the rest is.
    """
    titles = (str(title_a or ""), str(title_b or ""))
    names_a, names_b = ({(quoted or name).lower() for quoted, name in _CODE_NAME_RE.findall(t)} for t in titles)
    if names_a and names_b and not names_a & names_b:
        return False
    words_a, words_b = (set(re.findall(r"[^\W\d]\w+", t.lower())) - GENERAL_WORDS for t in titles)
    return len(words_a & words_b) >= max(2, min(len(words_a), len(words_b)) / 2)


NEAR = 5  # lines: findings in one file that are not further apart can be about one line of code
_OF_THE_CARD = ("merged_from", "corroborated_by", "also_in")  # what a card has, and none of the findings on it


def merged_part(finding: Dict[str, Any]) -> Dict[str, Any]:
    """What a card keeps of a finding that was merged into it: all of it, because the next round can need it as a finding again."""
    return {k: v for k, v in finding.items() if k not in _OF_THE_CARD}


def findings_by_place(card: Dict[str, Any]) -> List[List[Dict[str, Any]]]:
    """A finding and everything that was merged into it, each as a finding of its own, by the line where it is.

    The first place is that of the card, with its own finding first, then come the others in its file. What is at another line can be fixed by itself.
    """
    own = merged_part(card)
    here = place_of(own)
    places: Dict[Tuple[str, str, int], List[Dict[str, Any]]] = {here: [own]}
    # Boards before 3.7.0 only merged what was in one file, and did not write in which.
    for part in (part if "file" in part else {**own, **part} for part in card.get("merged_from") or () if isinstance(part, dict)):
        places.setdefault(place_of(part), []).append(part)
    for place in places.values():
        place.sort(key=lambda f: (f is not own, SEVERITY_RANK.get(str(f.get("severity")), 9)))
    return [places[at] for at in sorted(places, key=lambda at: (at != here, at[:2] != here[:2], at))]


def place_of(finding: Dict[str, Any]) -> Tuple[str, str, int]:
    return str(finding.get("repo") or ""), str(finding.get("file") or ""), coerce_line(finding.get("line"))


def are_near(finding: Dict[str, Any], other: Dict[str, Any]) -> bool:
    (*file, line), (*other_file, other_line) = place_of(finding), place_of(other)
    return file == other_file and abs(line - other_line) <= NEAR


def place_name(finding: Dict[str, Any], card: Dict[str, Any]) -> str:
    """`src/limits.py:43`, and with its repository when that is not the one of the card."""
    repo, file, line = place_of(finding)
    return f"{'' if repo == place_of(card)[0] else f'{repo}/'}{file}:{line}"


def also_in(card: Dict[str, Any]) -> List[str]:
    """The other places of a defect."""
    return [place_name(f, card) for f, *_ in findings_by_place(card)[1:] if str(f.get("file") or "")[:1] not in ("", "(")]


def comment_text(finding: Dict[str, Any]) -> str:
    """What the author reads about a finding: its draft, and the other places of the defect that the draft does not name."""
    text, places = str(finding.get("draft_comment") or finding.get("action") or ""), as_str_list(finding.get("also_in"))
    short = Counter(place.rsplit("/", 1)[-1] for place in (place_name(finding, finding), *places))

    def is_named(place: str) -> bool:
        name = place.rsplit("/", 1)[-1]
        # Two places can have the same name in different folders. Then only the whole path tells which one is meant.
        return re.search(rf"(?<![\w.-]){re.escape(name)}(?!\w)" if short[name] == 1 else rf"(?<![\w./-]){re.escape(place)}(?!\w)", text) is not None

    others = [place for place in places if not is_named(place)]
    if not text or not others:
        return text
    named = ", ".join(f"`{place}`" for place in others)
    is_japanese = re.search("[\u3040-\u30ff]", text)
    return f"{text}\n\n{named} も同じです。" if is_japanese else f"{text}\n\nAlso in {named}."


_EXACT_RE = re.compile(rf"{_CODE_NAME_RE.pattern}|\d+(?:[.,]\d+)*")
_NEGATIONS = frozenset("no not never without không chưa chẳng".split())


def same_statement(title_a: Any, title_b: Any) -> bool:
    """True when one title says all that the other one says, and hardly more. The findings share no rule, so this asks for more than `same_subject`.

    One other word can make another problem: "deleted orders are counted" and "cancelled orders are counted".
    The names of the code and the numbers have to be the same, in the same order; `match_column` is also `matchColumn`.
    """
    titles = (str(title_a or ""), str(title_b or ""))
    exact_a, exact_b = ([m.group().strip("`").replace("_", "").lower() for m in _EXACT_RE.finditer(t)] for t in titles)
    less, more = sorted((set(re.findall(r"\w+", _EXACT_RE.sub(" ", t).lower())) for t in titles), key=len)
    added = more - less
    return exact_a == exact_b and less <= more and not added & _NEGATIONS and len(added - GENERAL_WORDS) <= 2 and len({*less, *exact_a} - GENERAL_WORDS) >= 4


def validate_spec_contract(payload: Dict[str, Any]) -> List[str]:
    errors: List[str] = []
    if not isinstance(payload, dict):
        return ["spec contract must be a JSON object"]
    if not _schema_matches(payload.get("schema"), "spec"):
        errors.append(
            f"schema must be one of {SCHEMA_ALIASES['spec']}, got {payload.get('schema')!r}"
        )
    for key in ("spec_id", "generated_at", "sources", "requirements"):
        if key not in payload:
            errors.append(f"missing required top-level key: {key}")
    if "sources" in payload and not isinstance(payload["sources"], list):
        errors.append("sources must be a list")
    if "requirements" in payload and not isinstance(payload["requirements"], list):
        errors.append("requirements must be a list")
    seen_req = set()
    for idx, req in enumerate(payload["requirements"] if isinstance(payload.get("requirements"), list) else []):
        if not isinstance(req, dict):
            errors.append(f"requirements[{idx}] must be an object")
            continue
        for field in ("id", "category", "title", "statement", "source_ref"):
            if not req.get(field):
                errors.append(f"requirements[{idx}] missing non-empty field {field!r}")
            elif not isinstance(req[field], str):
                errors.append(f"requirements[{idx}].{field} must be a text")
        rid = str(req.get("id"))
        if rid in seen_req:
            errors.append(f"duplicate requirement id: {rid!r}")
        seen_req.add(rid)
    return errors


def plain_req_id(value: Any) -> str:
    """`REQ-01`, `req 1` and `REQ1` are the same requirement, unless a spec has two of them. The page has the same rule, in `plainId`."""
    text = unicodedata.normalize("NFKC", str(value or "")).strip().lower()
    return re.sub(r"(?<!\d)0+(?=\d)", "", re.sub(r"(?<=[^\W\d_])[-_ #]+(?=\d)", "", text))


# What a spec can state. When all of these are empty, there is nothing to compare the change with.
SPEC_LISTS = ("requirements", "business_rules", "field_mappings", "ui_states", "names_not_in_diff")
PROSE_OF_A_SPEC = 300  # characters; less than that, such as "It crashes when I click Pay.", is a title


def is_ticket(source: Dict[str, Any]) -> bool:
    """Whether a source asks for a change, and does not only describe a product. A file that has the ticket names it in `ticket`."""
    return source.get("type") in ("jira", "github_issue") or bool(source.get("ticket"))


def is_of_the_change(document: Dict[str, Any]) -> bool:
    """Whether a review has to compare the change with a document: with its own ones, and with one in the background that names its new code."""
    return bool(document.get("names_the_code") or not document.get("from"))


def has_spec(spec_data: Optional[Dict[str, Any]]) -> bool:
    """Whether some document says what the change must do. What its author writes in the pull request is a claim, and not a spec.

    A document that states no requirement which `rk spec` recognises is one too when it has some text, and is about this change.
    """
    spec = spec_data or {}
    return (
        any(not str(row.get("source_ref") or "").startswith("pr:") for name in SPEC_LISTS for row in spec.get(name) or [])
        or any(s.get("status") == "parsed" and s.get("type") != "pr_body" for s in spec.get("sources") or [])
        or any(sum(map(len, d.get("text") or [])) >= PROSE_OF_A_SPEC for d in spec.get("documents") or [] if is_of_the_change(d))
    )

# What a lens can report besides findings, and what the lists contain.
LENS_LISTS = {
    "spec_coverage": dict,
    "business_truth_table": dict,
    "field_mapping_checks": dict,
    "data_sources": dict,
    "input_limits": dict,
    "not_about_this_change": dict,
    "variant_matrix": dict,
    "reading_tour_patches": dict,
    "human_must_check": str,
    "resolved_prior_findings": str,
}


def _list_errors(payload: Dict[str, Any], name: str, kind: type) -> List[str]:
    """What is wrong with an optional list. `null` stands for no list, and a single text for a list of texts."""
    value = payload.get(name)
    if value is None or (kind is str and isinstance(value, str)):
        return []
    if not isinstance(value, list):
        return [f"{name} must be a list"]
    if kind is str:
        return [f"{name}[{i}] must be a text" for i, item in enumerate(value) if isinstance(item, (dict, list))]
    return [f"{name}[{i}] must be an object" for i, item in enumerate(value) if not isinstance(item, dict)]


def validate_lens_output(payload: Dict[str, Any]) -> List[str]:
    errors: List[str] = []
    if not isinstance(payload, dict):
        return ["lens output must be a JSON object"]
    if not _schema_matches(payload.get("schema"), "lens"):
        errors.append(
            f"schema must be one of {SCHEMA_ALIASES['lens']}, got {payload.get('schema')!r}"
        )
    if not payload.get("lens"):
        errors.append("missing non-empty 'lens'")
    for name, kind in LENS_LISTS.items():
        errors.extend(_list_errors(payload, name, kind))
    if not isinstance(payload.get("blast_radius_patches") or {}, dict):
        errors.append("blast_radius_patches must be an object")
    findings = [] if payload.get("findings") is None else payload["findings"]
    if not isinstance(findings, list):
        errors.append("findings must be a list")
        return errors
    for idx, f in enumerate(findings):
        if not isinstance(f, dict):
            errors.append(f"findings[{idx}] must be an object")
            continue
        for req in FINDING_TEXTS:
            if not f.get(req):
                errors.append(f"findings[{idx}] missing non-empty field {req!r}")
            elif not isinstance(f[req], (str, int) if req == "id" else str):
                errors.append(f"findings[{idx}].{req} must be a text")
        if f.get("severity") not in SEVERITY_ORDER:
            errors.append(f"findings[{idx}].severity invalid: {f.get('severity')!r}")
        if f.get("evidence_tier") not in EVIDENCE_TIERS:
            errors.append(f"findings[{idx}].evidence_tier invalid: {f.get('evidence_tier')!r}")
        if "category" in f and f["category"] not in FINDING_CATEGORIES:
            errors.append(f"findings[{idx}].category invalid: {f['category']!r}")
        if "confidence" in f:
            conf = f["confidence"]
            if not isinstance(conf, (int, float)) or conf < 0 or conf > 100:
                errors.append(f"findings[{idx}].confidence must be 0..100, got {conf!r}")
        if "verification_status" in f and f["verification_status"] not in VERIFICATION_STATUSES:
            errors.append(
                f"findings[{idx}].verification_status invalid: {f['verification_status']!r}"
            )
        if "comment_kind" in f and f["comment_kind"] and f["comment_kind"] not in COMMENT_KINDS:
            errors.append(
                f"findings[{idx}].comment_kind invalid: {f['comment_kind']!r}"
            )
    return errors


def validate_judge_verdicts(payload: Dict[str, Any]) -> List[str]:
    errors: List[str] = []
    if not isinstance(payload, dict):
        return ["judge verdicts must be a JSON object"]
    if not _schema_matches(payload.get("schema"), "judge"):
        errors.append(
            f"schema must be one of {SCHEMA_ALIASES['judge']}, got {payload.get('schema')!r}"
        )
    verdicts = payload.get("verdicts")
    if not isinstance(verdicts, list):
        errors.append("verdicts must be a list")
        return errors
    for idx, v in enumerate(verdicts):
        if not isinstance(v, dict):
            errors.append(f"verdicts[{idx}] must be an object")
            continue
        if not v.get("finding_id"):
            errors.append(f"verdicts[{idx}] missing finding_id")
        if v.get("decision") not in ("KEEP", "DROP", "DOWNGRADE"):
            errors.append(f"verdicts[{idx}].decision invalid: {v.get('decision')!r}")
        if "confidence" in v:
            conf = v["confidence"]
            if not isinstance(conf, (int, float)) or conf < 0 or conf > 100:
                errors.append(f"verdicts[{idx}].confidence must be 0..100, got {conf!r}")
        if "verification_status" in v and v["verification_status"] not in VERIFICATION_STATUSES:
            errors.append(
                f"verdicts[{idx}].verification_status invalid: {v['verification_status']!r}"
            )
    return errors


def validate_context_investigation(payload: Dict[str, Any]) -> List[str]:
    errors: List[str] = []
    if not isinstance(payload, dict):
        return ["investigation payload must be a JSON object"]
    if not _schema_matches(payload.get("schema"), "investigation"):
        errors.append(
            f"schema must be one of {SCHEMA_ALIASES['investigation']}, got {payload.get('schema')!r}"
        )
    for key in ("investigation_id", "generated_at", "pr_signals", "confluence_pages", "figma_targets", "discovery_log"):
        if key not in payload:
            errors.append(f"missing required top-level key: {key}")
    if "pr_signals" in payload and not isinstance(payload["pr_signals"], dict):
        errors.append("pr_signals must be an object")
    for list_key in ("confluence_pages", "figma_targets", "discovery_log"):
        if list_key in payload and not isinstance(payload[list_key], list):
            errors.append(f"{list_key} must be a list")
    return errors


def validate_ticket_brief(payload: Dict[str, Any]) -> List[str]:
    errors: List[str] = []
    if not isinstance(payload, dict):
        return ["ticket brief must be a JSON object"]
    if payload.get("schema") and not _schema_matches(payload.get("schema"), "brief"):
        errors.append(
            f"schema must be one of {SCHEMA_ALIASES['brief']}, got {payload.get('schema')!r}"
        )
    if "perspective" in payload and payload["perspective"] not in REVIEW_PERSPECTIVES:
        errors.append(f"invalid ticket_brief.perspective: {payload['perspective']!r}")
    for obj_key in ("biz_summary", "tech_summary"):
        if not isinstance(payload.get(obj_key) or {}, dict):
            errors.append(f"ticket_brief.{obj_key} must be an object")
    for list_key in ("reviewer_questions", "context_lineage", "screens"):
        if not isinstance(payload.get(list_key) or [], list):
            errors.append(f"ticket_brief.{list_key} must be a list")
    for name in ("reading_tour_patches", "human_must_check"):
        errors.extend(f"ticket_brief.{error}" for error in _list_errors(payload, name, LENS_LISTS[name]))
    return errors


def validate_review_payload(payload: Dict[str, Any], low_cap: int = 5) -> List[str]:
    """Fail-closed schema validation for `review-kit.board.v1` (or legacy `mint-review-board.v1`)."""
    errors: List[str] = []
    if not isinstance(payload, dict):
        return ["payload must be a JSON object"]
    if not _schema_matches(payload.get("schema"), "board"):
        errors.append(
            f"schema must be one of {SCHEMA_ALIASES['board']}, got {payload.get('schema')!r}"
        )
    for key in (
        "review_id",
        "generated_at",
        "title",
        "verdict",
        "prs",
        "summary",
        "impact_vector",
        "reading_tour",
        "findings",
    ):
        if key not in payload:
            errors.append(f"missing required top-level key: {key}")

    if "review_tier" in payload and payload["review_tier"] not in REVIEW_TIERS:
        errors.append(f"invalid review_tier: {payload['review_tier']!r}")

    if "review_perspective" in payload and payload["review_perspective"] not in REVIEW_PERSPECTIVES:
        errors.append(f"invalid review_perspective: {payload['review_perspective']!r}")

    if "ticket_brief" in payload and payload["ticket_brief"] is not None:
        errors.extend(validate_ticket_brief(payload["ticket_brief"]))

    verdict = payload.get("verdict")
    if isinstance(verdict, dict):
        if verdict.get("status") not in ("DO_NOT_MERGE", "NEEDS_CHANGES", "APPROVE_WITH_NOTES", "LOOKS_GOOD"):
            errors.append(f"invalid verdict.status: {verdict.get('status')!r}")
        if verdict.get("highest_severity") not in (*SEVERITY_ORDER, "CLEAN"):
            errors.append(f"invalid verdict.highest_severity: {verdict.get('highest_severity')!r}")
    elif verdict is not None:
        errors.append("verdict must be an object")

    if "scorecards" in payload:
        sc = payload["scorecards"]
        if not isinstance(sc, dict):
            errors.append("scorecards must be an object")
        else:
            for sc_key in ("code_quality", "business_accuracy"):
                if sc_key in sc and not isinstance(sc[sc_key], dict):
                    errors.append(f"scorecards.{sc_key} must be an object")

    seen_ids = set()
    low_count = 0
    for idx, f in enumerate(payload.get("findings", [])):
        if not isinstance(f, dict):
            errors.append(f"findings[{idx}] must be an object")
            continue
        for req in FINDING_TEXTS:
            if not f.get(req):
                errors.append(f"findings[{idx}] missing non-empty field {req!r}")
        fid = f.get("id")
        if fid in seen_ids:
            errors.append(f"duplicate finding id: {fid!r}")
        seen_ids.add(fid)
        sev = f.get("severity")
        if sev not in SEVERITY_ORDER:
            errors.append(f"findings[{idx}].severity invalid: {sev!r}")
        if may_be_folded(f):
            low_count += 1
        tier = f.get("evidence_tier")
        if tier not in EVIDENCE_TIERS:
            errors.append(f"findings[{idx}].evidence_tier invalid: {tier!r}")
        if "category" in f and f["category"] not in FINDING_CATEGORIES:
            errors.append(f"findings[{idx}].category invalid: {f['category']!r}")
        if "confidence" in f:
            conf = f["confidence"]
            if not isinstance(conf, (int, float)) or conf < 0 or conf > 100:
                errors.append(f"findings[{idx}].confidence must be 0..100, got {conf!r}")
        if "verification_status" in f and f["verification_status"] not in VERIFICATION_STATUSES:
            errors.append(
                f"findings[{idx}].verification_status invalid: {f['verification_status']!r}"
            )
        if "comment_kind" in f and f["comment_kind"] and f["comment_kind"] not in COMMENT_KINDS:
            errors.append(
                f"findings[{idx}].comment_kind invalid: {f['comment_kind']!r}"
            )

    if low_count > low_cap:
        errors.append(
            f"too many LOW findings displayed ({low_count} > cap {low_cap}); collapse excess into low_omitted_count"
        )

    for idx, row in enumerate(payload.get("spec_coverage", [])):
        if not isinstance(row, dict):
            errors.append(f"spec_coverage[{idx}] must be an object")
            continue
        st = row.get("status")
        if st and str(st).upper() not in SPEC_STATUSES and str(st).lower() not in ("pass", "covered", "missing", "gap", "partial", "drift", "untested"):
            errors.append(f"spec_coverage[{idx}].status invalid: {st!r}")

    for idx, stop in enumerate(payload.get("reading_tour", [])):
        if not isinstance(stop, dict):
            errors.append(f"reading_tour[{idx}] must be an object")
            continue
        for req in ("stop_no", "layer_id", "title", "est_minutes", "files"):
            if req not in stop:
                errors.append(f"reading_tour[{idx}] missing field {req!r}")

    return errors


def safe_json_for_html_script(obj: Any) -> str:
    """Serialize compact JSON safely for embedding inside `<script type="application/json">`."""
    raw = json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
    return (
        raw.replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def atomic_write_text(path: Path, text: str) -> None:
    """Crash-safe atomic UTF-8 file write via same-directory temporary file + `os.replace`."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            try:
                os.fsync(fh.fileno())
            except OSError:
                pass
        os.replace(str(tmp_path), str(path))
    except Exception:
        try:
            tmp_path.unlink()
        except OSError:
            pass
        raise


def append_jsonl_safe(path: Path, record: Dict[str, Any]) -> None:
    """Concurrency-safe single-line JSONL append with best-effort POSIX advisory locking."""
    path.parent.mkdir(parents=True, exist_ok=True)
    line = json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n"
    with path.open("a", encoding="utf-8") as fh:
        locked = False
        if fcntl is not None:
            try:
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
                locked = True
            except OSError:
                locked = False
        try:
            fh.write(line)
            fh.flush()
        finally:
            if locked and fcntl is not None:
                try:
                    fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
                except OSError:
                    pass
