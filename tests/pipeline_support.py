#!/usr/bin/env python3
"""Helpers for driving the real `rk prepare` pipeline end to end without touching the network or the user's home."""

from __future__ import annotations

import contextlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
import zipfile
from html import escape
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Sequence, Tuple, Union
from unittest import mock

KIT_ROOT = Path(__file__).resolve().parent.parent
if str(KIT_ROOT) not in sys.path:
    sys.path.insert(0, str(KIT_ROOT))

from core import document_text, pipeline_runner, rk_common as rk, sca_checker  # noqa: E402


def new_file(path: str, text: str) -> str:
    """Unified diff that adds `path` with the content `text`."""
    lines = text.split("\n")
    return (
        f"diff --git a/{path} b/{path}\nnew file mode 100644\n--- /dev/null\n+++ b/{path}\n"
        f"@@ -0,0 +1,{len(lines)} @@\n" + "".join(f"+{ln}\n" for ln in lines)
    )


def write_workbook(
    path: Path,
    sheets: Dict[str, Sequence[Sequence[str]]],
    *,
    comments: Optional[Dict[str, Dict[str, str]]] = None,
    shapes: Optional[Dict[str, Dict[int, str]]] = None,
    allowed: Optional[Dict[str, Dict[str, str]]] = None,
    links: Optional[Dict[str, Dict[str, str]]] = None,
    looks: Optional[Dict[str, Dict[str, str]]] = None,
    pictures: int = 0,
    first_year: int = 1900,
) -> Path:
    """Save an `.xlsx`. By the name of a sheet: its rows, comments and links by cell, texts in shapes by row, and lists of allowed values by range.

    `looks` are the cells whose text is struck out (`strike`), and those with a number: its format, or the number of a format that every Excel knows.
    A value that begins with `<r>` is a text in several runs.
    """
    main, office = "http://schemas.openxmlformats.org/spreadsheetml/2006/main", "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
    drawing, words = "http://schemas.openxmlformats.org/drawingml/2006/spreadsheetDrawing", "http://schemas.openxmlformats.org/drawingml/2006/main"

    def relations(targets: Dict[str, str]) -> str:
        rows = "".join(f'<Relationship Id="{key}" Type="{office}/{key.rstrip("0123456789")}" Target="{target}"/>' for key, target in targets.items())
        return f'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">{rows}</Relationships>'

    styles = ["", "strike", *sorted({look for by_cell in (looks or {}).values() for look in by_cell.values()} - {"strike"})]

    def cell(place: str, value: str, look: str) -> str:
        if look in ("", "strike"):
            text = value if value.startswith("<r>") else f"<t>{escape(value)}</t>"
            return f'<c r="{place}" s="{styles.index(look)}" t="inlineStr"><is>{text}</is></c>'
        return f'<c r="{place}" s="{styles.index(look)}"><v>{value}</v></c>'

    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as file:
        formats = "".join(f'<numFmt numFmtId="{200 + n}" formatCode="{escape(look, {chr(34): "&quot;"})}"/>' for n, look in enumerate(styles))
        numbers = [look if look.isdigit() else "0" if look in ("", "strike") else str(200 + n) for n, look in enumerate(styles)]
        used = "".join(f'<xf numFmtId="{number}" fontId="{int(look == "strike")}"/>' for number, look in zip(numbers, styles))
        file.writestr("xl/styles.xml", f'<styleSheet xmlns="{main}"><numFmts>{formats}</numFmts><fonts><font><strike val="0"/></font><font><strike/></font></fonts><cellXfs>{used}</cellXfs></styleSheet>')
        listed = "".join(f'<sheet name="{name}" sheetId="{n}" r:id="worksheet{n}"/>' for n, name in enumerate(sheets, 1))
        file.writestr("xl/workbook.xml", f'<workbook xmlns="{main}" xmlns:r="{office}"><workbookPr date1904="{int(first_year == 1904)}"/><sheets>{listed}</sheets></workbook>')
        file.writestr("xl/_rels/workbook.xml.rels", relations({f"worksheet{n}": f"worksheets/sheet{n}.xml" for n in range(1, len(sheets) + 1)}))
        for n, (name, rows) in enumerate(sheets.items(), 1):
            look = (looks or {}).get(name, {})
            cells = [[cell(f"{chr(65 + c)}{r}", value, look.get(f"{chr(65 + c)}{r}", "")) for c, value in enumerate(row) if value] for r, row in enumerate(rows, 1)]
            data = "".join(f'<row r="{r}">{"".join(row)}</row>' for r, row in enumerate(cells, 1))
            lists = "".join(f'<dataValidation type="list" sqref="{place}"><formula1>{escape(values)}</formula1></dataValidation>' for place, values in (allowed or {}).get(name, {}).items())
            linked = (links or {}).get(name, {})
            cells_with_links = "".join(f'<hyperlink ref="{place}" r:id="hyperlink{at}"/>' for at, place in enumerate(linked, 1))
            file.writestr(
                f"xl/worksheets/sheet{n}.xml",
                f'<worksheet xmlns="{main}" xmlns:r="{office}"><sheetData>{data}</sheetData><dataValidations>{lists}</dataValidations><hyperlinks>{cells_with_links}</hyperlinks></worksheet>',
            )
            targets = {f"hyperlink{at}": escape(url) for at, url in enumerate(linked.values(), 1)}
            file.writestr(f"xl/worksheets/_rels/sheet{n}.xml.rels", relations({"comments": f"../comments{n}.xml", "drawing": f"../drawings/drawing{n}.xml", **targets}))
            said = "".join(f'<comment ref="{place}"><text><r><t>{escape(text)}</t></r></text></comment>' for place, text in (comments or {}).get(name, {}).items())
            file.writestr(f"xl/comments{n}.xml", f'<comments xmlns="{main}"><commentList>{said}</commentList></comments>')
            boxes = "".join(
                f"<x:twoCellAnchor><x:from><x:col>1</x:col><x:row>{row - 1}</x:row></x:from><x:sp><x:txBody>"
                + "".join(f"<a:p><a:r><a:t>{escape(line)}</a:t></a:r></a:p>" for line in text.split("\n"))
                + "</x:txBody></x:sp></x:twoCellAnchor>"
                for row, text in (shapes or {}).get(name, {}).items()
            )
            file.writestr(f"xl/drawings/drawing{n}.xml", f'<x:wsDr xmlns:x="{drawing}" xmlns:a="{words}">{boxes}</x:wsDr>')
        for n in range(1, pictures + 1):
            file.writestr(f"xl/media/image{n}.png", b"\x89PNG")
    return path


def with_other_words(path: Path, *changes: Tuple[str, str]) -> Path:
    """The same Word or Excel file as another program writes it: in each part, the first text of a pair is the second one."""
    with zipfile.ZipFile(path) as file:
        parts = {name: file.read(name) for name in file.namelist()}
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as file:
        for name, data in parts.items():
            for old, new in changes:
                data = data.replace(old.encode(), new.encode())
            file.writestr(name, data)
    return path


# The names of a file that was saved as "Strict Open XML".
STRICT = tuple(
    (f"http://schemas.openxmlformats.org/{kind}/2006/{name}", f"http://purl.oclc.org/ooxml/{kind}/{name}")
    for kind, name in (("spreadsheetml", "main"), ("wordprocessingml", "main"), ("officeDocument", "relationships"), ("drawingml", "main"), ("drawingml", "spreadsheetDrawing"))
)


def comment(author: str, association: str, body: str) -> Dict[str, str]:
    """A PR or issue comment; `association` is GitHub's `author_association` (OWNER, MEMBER, NONE, ...)."""
    return {"author": author, "association": association, "body": body}


class FakeGitHub:
    """In-memory GitHub: answers `rk.gh_api_json` and `rk.gh_pr_diff_full`, and records every path asked for."""

    def __init__(self) -> None:
        self.prs: Dict[Tuple[str, int], Dict[str, Any]] = {}
        self.issues: Dict[Tuple[str, int], Dict[str, Any]] = {}
        self.issue_comments: Dict[Tuple[str, int], List[Dict[str, str]]] = {}
        self.errors: Dict[str, str] = {}  # API path -> what GitHub answers instead, e.g. "Bad credentials (HTTP 401)"
        self.calls: List[str] = []
        self.page_lines = 10**9  # changed lines that one page of a file list shows

    def add_pr(
        self,
        slug: str,
        number: int,
        files: Sequence[Dict[str, Any]],
        *,
        title: str = "Change",
        body: str = "",
        head: str = "feature",
        comments: Sequence[Dict[str, str]] = (),
        reviews: Sequence[Dict[str, str]] = (),
        commits: Sequence[str] = (),
        linked: Sequence[Tuple[str, int]] = (),
        changed_files: Optional[int] = None,
        full_diff: Optional[str] = None,
    ) -> str:
        """Register a pull request and return its URL. Each file needs `filename` and `patch`.

        `reviews` are comments on lines of the change, `commits` the messages, and `linked` the issues in the sidebar.
        """
        url = f"https://github.com/{slug}/pull/{number}"
        rows = []
        for f in files:
            patch = str(f.get("patch") or "")
            added = sum(1 for ln in patch.split("\n") if ln.startswith("+"))
            removed = sum(1 for ln in patch.split("\n") if ln.startswith("-"))
            rows.append(
                {"status": "modified", "additions": added, "deletions": removed, "changes": added + removed, "patch": "", "sha": "ab" * 20, **f}
            )
        self.prs[(slug, number)] = {
            "meta": {
                "number": number,
                "title": title,
                "body": body,
                "draft": False,
                "state": "open",
                "merged": False,
                "html_url": url,
                "author": "dev",
                "base": "main",
                "head": head,
                "sha": f"{number:040d}",
                "mergeable_state": "clean",
                "additions": sum(int(r["additions"]) for r in rows),
                "deletions": sum(int(r["deletions"]) for r in rows),
                "changed_files": len(rows) if changed_files is None else changed_files,
                "labels": [],
            },
            "files": rows,
            "comments": list(comments),
            "reviews": list(reviews),
            "commits": list(commits),
            "linked": [{"owner": slug.split("/")[0], "repo": slug.split("/")[1], "number": number} for slug, number in linked],
            "full_diff": full_diff,
        }
        return url

    def add_issue(self, slug: str, number: int, title: str, body: str, *, comments: Sequence[Dict[str, str]] = ()) -> None:
        self.issues[(slug, number)] = {
            "number": number,
            "title": title,
            "body": body,
            "state": "open",
            "html_url": f"https://github.com/{slug}/issues/{number}",
            "user": "pm",
            "labels": [],
        }
        self.issue_comments[(slug, number)] = list(comments)

    def _file_list(self, files: List[Dict[str, Any]], path: str) -> List[Dict[str, Any]]:
        """One page of the list, or all of them. A page names the files after its line limit without a patch and without a line."""
        query = dict(part.split("=") for part in path.partition("?")[2].split("&"))
        size, page = int(query["per_page"]), int(query.get("page", 0))
        out = []
        for start in range(0, len(files), size):
            left = self.page_lines
            for f in files[start : start + size]:
                left -= f["additions"] + f["deletions"]
                out.append(f if left >= 0 else {**f, "patch": "", "additions": 0, "deletions": 0, "changes": 0})
        return out[(page - 1) * size : page * size] if page else out

    def _page(self, rows: List[Any], path: str, paginate: bool) -> List[Any]:
        """The oldest ones first, and a single page of them unless the caller asks for all pages."""
        return rows if paginate else rows[: int(path.rpartition("per_page=")[2] or 30)]

    def api(self, path: str, *_args: Any, paginate: bool = False, input_obj: Optional[Dict[str, Any]] = None, **_kwargs: Any) -> Any:
        self.calls.append(path)
        endpoint = path.split("?", 1)[0]
        error = self.errors.get(path) or self.errors.get(endpoint)
        if error:
            raise rk.ReviewKitError(f"command failed (exit 1): gh api -X GET {path}\ngh: {error}")
        if path == "graphql":
            asked = (input_obj or {})["variables"]
            return self.prs[(f"{asked['owner']}/{asked['repo']}", asked["number"])]["linked"]
        parts = endpoint.strip("/").split("/")  # repos/<owner>/<repo>/<kind>/<number>[/<sub>]
        if len(parts) < 5:
            raise rk.ReviewKitError(f"HTTP 401: Requires authentication ({path})")
        slug, kind, number = f"{parts[1]}/{parts[2]}", parts[3], int(parts[4])
        sub = parts[5] if len(parts) > 5 else ""
        if kind == "pulls":
            pr = self.prs[(slug, number)]
            if sub == "files":
                return self._file_list(pr["files"], path)
            return self._page(pr[{"commits": "commits", "comments": "reviews"}[sub]], path, paginate) if sub in ("commits", "comments") else [] if sub else pr["meta"]
        if (slug, number) in self.prs:  # GitHub answers for a pull request on the issues endpoint too
            pr = self.prs[(slug, number)]
            return self._page(pr["comments"], path, paginate) if sub == "comments" else {**pr["meta"], "pull_request": True}
        if (slug, number) not in self.issues:
            raise rk.ReviewKitError(f"command failed (exit 1): gh api -X GET {path}\ngh: Not Found (HTTP 404)")
        return self._page(self.issue_comments[(slug, number)], path, paginate) if sub == "comments" else dict(self.issues[(slug, number)])

    def pr_diff_full(self, owner: str, repo: str, number: int, timeout: int = 120) -> str:
        diff = self.prs[(f"{owner}/{repo}", number)]["full_diff"]
        if diff is None:
            raise rk.ReviewKitError("HTTP 406: diff exceeded the maximum number of lines")
        return diff

    @contextlib.contextmanager
    def installed(self) -> Iterator["FakeGitHub"]:
        with mock.patch.object(rk, "gh_api_json", self.api), mock.patch.object(rk, "gh_pr_diff_full", self.pr_diff_full):
            yield self


class FakeTwg:
    """Atlassian's `twg` command for one site. Like the real one (1.3.5 and later), it answers a batch of tickets
    with a row for every key, also for the ones it cannot read."""

    def __init__(self) -> None:
        self.issues: Dict[str, Dict[str, Any]] = {}
        self.pages: Dict[str, Dict[str, Any]] = {}
        self.formats = ["html", "md"]  # the forms of a page that this version knows
        self.comments: Dict[str, List[Dict[str, Any]]] = {}  # page id -> what people wrote on it
        self.comments_error = ""
        self.children: Dict[str, List[Dict[str, Any]]] = {}  # page id -> the pages below it
        self.found: Dict[str, List[Dict[str, Any]]] = {}  # part of a search query -> what the search answers
        self.left_out: Dict[str, Dict[str, Any]] = {}  # part of a command -> what its answer says about the parts that are missing
        self.error = ""
        self.why_not: Dict[str, str] = {}  # what it says about a ticket or a page that it does not have, when that is not that there is none
        self.calls: List[List[str]] = []

    def add_issue(self, key: str, summary: str, description: str, **fields: Any) -> None:
        self.issues[key] = {"key": key, "fields": {"summary": summary, "description": description, **fields}}

    def add_page(self, page_id: str, title: str, markdown: str, html: str = "") -> None:
        """`html` is for a page that says more in that form."""
        self.pages[page_id] = {"pageId": page_id, "title": title, "markdown": markdown, **({"html": html} if html else {})}

    def run(self, args: Sequence[str], **_kwargs: Any) -> Tuple[Optional[Any], Optional[str]]:
        self.calls.append(list(args))
        if self.error:
            return None, self.error
        exit_code, answer = self._answer(args)
        if isinstance(answer, str):
            return rk.read_twg_answer(exit_code, "", answer)
        about = {name: value for part, said in self.left_out.items() if part in " ".join(args) for name, value in said.items()}
        return rk.read_twg_answer(exit_code, json.dumps({**answer, **about}))

    def _answer(self, args: Sequence[str]) -> Tuple[int, Union[Dict[str, Any], str]]:
        """The exit code, and the answer or the words of the error."""
        if args[:3] == ["jira", "workitem", "get"]:
            keys = args[3 : args.index("--site")]
            rows = [self.issues.get(k.upper()) or {"key": k, "error": {"message": self.why_not.get(k, f"{k} does not exist")}} for k in keys]
            return 0 if all(k.upper() in self.issues for k in keys) else 3, {"data": rows}
        if args[:3] == ["confluence", "content", "get"]:
            page, form = dict(self.pages.get(args[3]) or {}), args[args.index("--format") + 1]
            if form not in self.formats or not page:
                return (1, self.why_not.get(args[3], f"page {args[3]} not found")) if form in self.formats else (2, f"unknown format {form}")
            html = page.pop("html", "")
            return 0, {"data": {**page, "markdown": None, "body": {"value": html}} if html and form == "html" else page}
        if args[:4] == ["confluence", "content", "comments", "list"]:
            rows, most = self.comments.get(args[args.index("--id") + 1], []), int(args[args.index("--limit") + 1])
            more = {"nextCursor": "x"} if len(rows) > most else {}
            return (2, self.comments_error) if self.comments_error else (0, {"data": {"results": rows[:most], **more}})
        if args[:2] == ["confluence", "tree"]:
            target = args[args.index("--target") + 1]
            if target not in {**self.pages, **self.children}:
                return 1, self.why_not.get(target, f"page {target} not found")
            return 0, {"data": {"descendants": self.children.get(target, [])}}
        return 0, {"data": self.hits(self.query(args), int(args[args.index("--limit") + 1]))}

    def hits(self, query: str, most: int) -> List[Dict[str, Any]]:
        return [row for part, rows in self.found.items() if part in query for row in rows][:most]

    @staticmethod
    def query(args: Sequence[str]) -> str:
        """The text that a search command looks for; empty for other commands."""
        if args[:2] == ["rovo", "search"]:
            return args[2]
        return args[args.index("--cql") + 1] if "--cql" in args else ""

    @contextlib.contextmanager
    def installed(self) -> Iterator["FakeTwg"]:
        with mock.patch.object(rk, "twg_run_json", self.run), only_binaries({"twg": "/fake/twg"}):
            yield self


class FakeMcp:
    """An agent that looks up what the kit asks for with its MCP of Atlassian and of Figma, and saves the answers. The site is that of `twg`."""

    def __init__(self, twg: FakeTwg, designs: Sequence[Dict[str, Any]] = (), is_old: bool = False) -> None:
        self.twg = twg
        self.designs = {rk.parse_figma_url(design["figma_url"])["normalized_node_id"]: design for design in designs}  # in the form of the kit
        self.is_old = is_old  # The servers of Atlassian before 2026 have other tools. And this agent saves an answer in the blocks of the protocol.

    def can_answer(self, request: Dict[str, Any]) -> bool:
        return not self.is_old or "older_server" in request or request["capability"] == "figma"

    def save_answers(self, requests: Sequence[Dict[str, Any]]) -> int:
        """Save an answer for every request that has none yet. Return how many these were."""
        new = [request for request in requests if self.can_answer(request) and not Path(request["save_as"]).is_file()]
        for request in new:
            call = request.get("older_server", request) if self.is_old else request
            look_up = self.show if request["capability"] == "figma" else self.answer
            answer = look_up(call["tool"].rpartition("__")[2], call["arguments"])
            text = answer if isinstance(answer, str) else json.dumps(answer)
            Path(request["save_as"]).write_text(json.dumps([{"type": "text", "text": text}]) if self.is_old else text, encoding="utf-8")
        return len(new)

    def show(self, tool: str, given: Dict[str, Any]) -> Any:
        """What the MCP of Figma answers: the code of a design with its annotations, or only an outline of it. Its comments are an answer of their own."""
        design = self.designs[given["nodeId"].replace("-", ":")]
        if tool == "get_comments":
            said = [c for c in design["comments"] if not c.get("kind")]
            return {"comments": [{"message": c["message"], "user": {"handle": c["author"]}, "client_meta": {"node_id": c["node"]}} for c in said]}
        layers = [("text", row["node"], row["label"]) for row in design["items"]] + [("frame", row["node"], row["note"].split("`")[1]) for row in design["states"]]
        if tool == "get_metadata":
            rows = "\n".join(f'  <{kind} id="{node}" name="{name}" x="0" y="0" width="1" height="1" />' for kind, node, name in layers)
            return f'<frame id="1:1" name="Orders" x="0" y="0" width="1" height="1">\n{rows}\n</frame>\nIMPORTANT: After you call this tool, you MUST call get_design_context.'
        code = {"text": '<p className="flex" data-node-id="{}">{}</p>', "frame": '<div className="flex" data-node-id="{}" data-name="{}" />'}
        notes = {c["node"]: f'data-node-id="{c["node"]}" data-annotations="{c["message"]}"' for c in design["comments"] if c.get("kind")}
        rows = "\n".join("      " + code[kind].format(node, name).replace(f'data-node-id="{node}"', notes.get(node, f'data-node-id="{node}"')) for kind, node, name in layers)
        return f'export default function Orders() {{\n  return (\n    <div className="flex" data-node-id="1:1">\n{rows}\n    </div>\n  );\n}}'

    def answer(self, tool: str, given: Dict[str, Any]) -> Dict[str, Any]:
        if "cql" in given:
            return {"results": self.twg.hits(given["cql"], given["limit"])}
        wanted = str(given.get("issueIdOrKey") or given.get("contentId") or given.get("pageId"))
        found = dict((self.twg.issues if "issueIdOrKey" in given else self.twg.pages).get(wanted) or {})
        if not found:
            return {"content": [{"type": "text", "text": f"{wanted} does not exist or you do not have permission to see it."}], "isError": True}
        if "issueIdOrKey" in given:
            comments = found.pop("comments", [])
            said = {"comments": comments, "startAt": 0, "total": len(comments), "isLast": True}
            in_fields = said if "comment" in given.get("fields", ()) else {"total": len(comments)}
            return said if tool == "listJiraIssueComments" else {**found, "fields": {**found["fields"], "comment": in_fields}}
        html = found.get("html") or ((found.get("body") or {}).get("storage") or {}).get("value")
        text = html or found["markdown"]
        return {"id": wanted, "title": found["title"], "body": text if self.is_old else {"format": "html" if html else "markdown", "value": text}}


def a_reader_that_fails(name: str, number: str) -> Any:
    """A reader of tickets or pages in which nobody expected the document with this number."""
    real = getattr(document_text, name)

    def read(document: Dict[str, Any]) -> Any:
        if str(document.get("key") or document.get("id")).rpartition("-")[2] == number:
            raise ValueError("nobody expected that")
        return real(document)

    return mock.patch(f"core.spec_ingest.{name}", read)


def only_binaries(found: Dict[str, str]) -> Any:
    """Decide which Atlassian command is installed; every other command is looked up as usual."""
    real = rk.resolve_binary
    return mock.patch.object(
        rk, "resolve_binary", lambda name, *rest: found.get(name) if name in ("twg", "acli") else real(name, *rest)
    )


class FakeOSV:
    """Answers `api.osv.dev`. `vulnerable` maps `name@version` to the advisory details OSV would return."""

    def __init__(self, vulnerable: Optional[Dict[str, Dict[str, Any]]] = None, *, error: Optional[Exception] = None) -> None:
        self.vulnerable = vulnerable or {}
        self.error = error
        self.queried: List[str] = []

    def http(self, url: str, payload: Optional[Dict[str, Any]] = None, timeout: float = 8.0) -> Any:
        if self.error is not None:
            raise self.error
        if payload is None:
            vuln_id = url.rsplit("/", 1)[-1]
            return next(adv for adv in self.vulnerable.values() if adv["id"] == vuln_id)
        names = [f"{q['package']['name']}@{q['version']}" for q in payload["queries"]]
        self.queried += names
        return {"results": [{"vulns": [{"id": self.vulnerable[n]["id"]}]} if n in self.vulnerable else {} for n in names]}

    @contextlib.contextmanager
    def installed(self) -> Iterator["FakeOSV"]:
        with mock.patch.object(sca_checker, "_default_http_json", self.http):
            yield self


class PipelineTestCase(unittest.TestCase):
    """Gives every test a temp dir plus its own HOME, state dir and profiles dir."""

    def setUp(self) -> None:
        td = tempfile.TemporaryDirectory(prefix="rk-pipeline-")
        self.addCleanup(td.cleanup)
        self.tmp = Path(td.name).resolve()
        (self.tmp / "home").mkdir()
        env = {
            "HOME": str(self.tmp / "home"),
            "REVIEW_KIT_STATE_DIR": str(self.tmp / "state"),
            "REVIEW_KIT_PROFILES_DIR": str(self.tmp / "profiles"),
            "REVIEW_KIT_AUDIT_LOG": "0",
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_CONFIG_SYSTEM": "/dev/null",
        }
        for patcher in (mock.patch.dict(os.environ, env), only_binaries({})):
            patcher.start()
            self.addCleanup(patcher.stop)
        for token in ("FIGMA_ACCESS_TOKEN", "FIGMA_TOKEN"):
            os.environ.pop(token, None)

    def prepare(self, out: str = "run", **kwargs: Any) -> Tuple[Dict[str, Any], int]:
        kwargs.setdefault("audit_log", False)
        return pipeline_runner.run_prepare_pipeline(out_dir=self.tmp / out, **kwargs)

    def artifact(self, name: str, out: str = "run") -> Dict[str, Any]:
        return json.loads((self.tmp / out / name).read_text(encoding="utf-8"))

    def all_that_a_lens_can_read(self, out: str = "run") -> str:
        """The texts of the packs and of the documents as `rk pack` writes them."""
        run = self.tmp / out
        return "\n".join(path.read_text(encoding="utf-8") for path in (run / "llm-pack.json", run / "spec-pack.json", *sorted((run / "spec-texts").glob("*.txt"))) if path.exists())

    def write(self, name: str, text: str) -> Path:
        path = self.tmp / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    def write_profile(self, name: str = "acme", **fields: Any) -> str:
        """Save a profile the reviewer owns and return its name for `prepare(profile=...)`."""
        profile = {"schema": "review-kit.profile.v1", "id": name, "extends": "default", **fields}
        self.write(f"profiles/{name}/profile.json", json.dumps(profile))
        return name

    def git(self, repo: Path, *args: str) -> str:
        cmd = ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.com", *args]
        return subprocess.run(cmd, check=True, capture_output=True, text=True).stdout

    def make_repo(self, name: str, files: Dict[str, str]) -> Path:
        """Create a git repo whose `main` branch holds `files`."""
        repo = self.tmp / name
        repo.mkdir(parents=True)
        self.git(repo, "init", "-q", "-b", "main")
        self.commit(repo, files)
        return repo

    def commit(self, repo: Path, files: Dict[str, Any], message: str = "change") -> None:
        for rel, content in files.items():
            path = repo / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content if isinstance(content, bytes) else content.encode("utf-8"))
        self.git(repo, "add", "-A")
        self.git(repo, "commit", "-q", "-m", message)
