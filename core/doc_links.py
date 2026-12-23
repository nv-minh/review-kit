#!/usr/bin/env python3
"""Which documents a text links to.

A page has several addresses, and people paste any of them. `read_link` gives all of them the same name, so that a document
is not read twice, and is not called unread when it was read under another address.

Python 3.9+ standard library only.
"""

from __future__ import annotations

import base64
import binascii
import re
from typing import Dict, Iterable, List, NamedTuple, Optional
from urllib.parse import parse_qs, unquote, urlsplit

from core import rk_common as rk

# A link ends at a space, a bracket, a quotation mark or a `|`, and where Japanese goes on without a space.
_LINK_RE = re.compile(r"https?://[^\s<>\"'`|)\]\[{}^\u0080-\U0010ffff]+")
_TITLED_RE = re.compile(rf"\[([^\[\]\n]{{2,200}})\]\(<?({_LINK_RE.pattern})")
_ESCAPED_RE = re.compile(r"\\([!-/:-@\[-`{-~])")


class Link(NamedTuple):
    kind: str = ""  # a `type` of `unavailable_sources`; empty when the address leads to no document. When nobody here knows, there is only a name
    name: str = ""  # the same for all addresses of the document
    host: str = ""
    is_page: bool = False  # a Confluence page that can be fetched by its number, which is the `name`

    @property
    def key(self) -> str:
        return f"{self.kind}:{self.name}" if self.kind else ""


def site_host(site: str) -> str:
    """`https://Acme.atlassian.net/wiki`, `acme.atlassian.net` and `acme` all name the same site."""
    host = re.sub(r"^https?://", "", site.strip(), flags=re.IGNORECASE).split("/", 1)[0].lower()
    return f"{host}.atlassian.net" if host and "." not in host else host


def _clean(url: str) -> str:
    """Without the end of the sentence, and without the signs that a Markdown converter puts before `_` and `-`."""
    return _ESCAPED_RE.sub(r"\1", url.rstrip(".,;:!?*\\")).replace("&amp;", "&")


def find_links(text: str) -> List[str]:
    """The links in a text, each one once."""
    return list(dict.fromkeys(_clean(url) for url in _LINK_RE.findall(text)))


def link_titles(text: str) -> Dict[str, str]:
    """The words of the Markdown links in a text, by address."""
    titles: Dict[str, str] = {}
    for words, url in _TITLED_RE.findall(text):
        if "://" not in words:
            titles.setdefault(_clean(url), " ".join(_ESCAPED_RE.sub(r"\1", words).split()))
    return titles


def read_link(url: str, owners: Iterable[str] = ()) -> Link:
    """The document that an address leads to.

    A file or wiki page on GitHub is a document of the project only in the repositories of its `owners`.
    """
    if url.startswith("figma://"):
        file_key, _, node = url[len("figma://"):].partition("/")
        return Link("figma", f"{file_key}/{rk.normalize_figma_node_id(node)}")
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
    except ValueError:
        return Link()
    path = unquote(parts.path)
    query = {name: values[0] for name, values in parse_qs(parts.query).items()}
    for reader in (_confluence, _jira, _figma, _google):
        link = reader(host, path, query)
        if link is not None:
            return link
    if host in ("github.com", "raw.githubusercontent.com"):
        return _github(host, path, {owner.lower() for owner in owners})
    if parts.fragment.startswith(("/", "!")) or (parts.fragment and host.endswith("diagrams.net")):
        path = f"{path or '/'}#{unquote(parts.fragment)}"  # an application that runs in the browser: its documents have one address before the `#`
    return _elsewhere(host, path, parts.query)


_PAGE_RE = re.compile(r"/(?:pages|blog)/(?:edit-v2/|edit/|\d{4}/\d\d/\d\d/)?(\d+)(?:/|$)")
_TINY_RE = re.compile(r"/x/([\w-]+)/?$")
# Whiteboards and databases have no text to fetch; `display` has the title of a page, and not its number.
_NO_NUMBER_RE = re.compile(r"/((?:whiteboard|database|embed|folder|display|download/attachments|external|access-link)/.+)")
_CONFLUENCE_SERVER_RE = re.compile(r"^(?:[\w.-]+[.-])?(?:confluence|wiki)[.-]|/confluence/|/pages/viewpage\.action")


def _confluence(host: str, path: str, query: Dict[str, str]) -> Optional[Link]:
    is_wiki = path.startswith("/wiki/") if host.endswith(".atlassian.net") else _CONFLUENCE_SERVER_RE.search(f"{host}{path}")
    if not is_wiki:
        return None
    page, tiny, other = _PAGE_RE.search(path), _TINY_RE.search(path), _NO_NUMBER_RE.search(path)
    number = page.group(1) if page else query.get("pageId") or query.get("draftId") or (_tiny_number(tiny.group(1)) if tiny else "")
    if number.isdigit():
        return Link("confluence", number, host, True)
    return Link("confluence", other.group(1), host) if other else Link()


def _tiny_number(key: str) -> str:
    """The number of a page from its short address `/wiki/x/4_sXAQ`: its bytes, the lowest first, as Base64 without the zeros at the end."""
    digits = key.replace("-", "/").replace("_", "+")
    try:
        return str(int.from_bytes(base64.b64decode(digits + "A" * (-len(digits) % 4)), "little"))
    except binascii.Error:
        return ""


_TICKET_RE = re.compile(r"/(?:browse|issues|portal/\d+)/([A-Z][A-Z0-9_]+-\d+)(?:/|$)")


def _jira(host: str, path: str, query: Dict[str, str]) -> Optional[Link]:
    ticket = _TICKET_RE.search(path)
    key = ticket.group(1) if ticket else query.get("selectedIssue", "")
    if key:
        return Link("jira", key, host)
    return Link() if host.endswith(".atlassian.net") else None


_DESIGN_RE = re.compile(r"^/(?!(?:api|blog|community|developers)/)[a-z]+/([0-9A-Za-z]+)(?:/branch/([0-9A-Za-z]+))?(?:/|$)")


def _figma(host: str, path: str, query: Dict[str, str]) -> Optional[Link]:
    if host not in ("figma.com", "www.figma.com"):
        return None
    design = _DESIGN_RE.search(path)
    if not design:
        return Link()
    return Link("figma", f"{design.group(2) or design.group(1)}/{rk.normalize_figma_node_id(query.get('node-id', ''))}", host)


_GOOGLE_RE = re.compile(r"/(?:d/(?:e/)?|folders/)([\w-]+)")


def _google(host: str, path: str, query: Dict[str, str]) -> Optional[Link]:
    if host not in ("docs.google.com", "drive.google.com"):
        return None
    file = _GOOGLE_RE.search(path)
    name = file.group(1) if file else query.get("id", "")
    return Link("google_sheets" if path.startswith("/spreadsheets") else "google_drive", name, host) if name else Link()


_DOCUMENT_FILE_RE = re.compile(r"\.(?:xls[xmb]?|docx?|pptx?|pdf|rtf|od[tsp]|csv|tsv|msg|eml|mht(?:ml)?|drawio|vsdx?)$", re.IGNORECASE)
_TEXT_FILE_RE = re.compile(r"\.(?:mdx?|markdown|txt|adoc|rst|ya?ml|json|html?|puml|mmd)$", re.IGNORECASE)
_REPO_PAGE_RE = re.compile(r"^/([^/]+)/([^/]+)/(?:(issues|discussions)/(\d+)|(wiki)(?:/(.+))?|(?:blob|raw|edit|tree)/[^/]+/(.+))$")


def _github(host: str, path: str, owners: Iterable[str]) -> Link:
    if re.search(r"/files/\d+/", path):  # a file that somebody put into a comment
        return Link("document", f"{host}{path}", host)
    if host == "raw.githubusercontent.com":
        path = re.sub(r"^(/[^/]+/[^/]+)/", r"\1/raw/", path)
    page = _REPO_PAGE_RE.search(path.rstrip("/"))
    if not page:
        return Link()
    owner, repo, what, number, wiki, title, file = page.groups()
    if what == "issues":
        return Link("github_issue", f"{owner}/{repo}#{number}".lower(), host)
    if owner.lower() not in owners or (file and not (_TEXT_FILE_RE.search(file) or _DOCUMENT_FILE_RE.search(file))):
        return Link()
    return Link("github", f"{owner}/{repo}/{file or '/'.join(filter(None, (what or wiki, number or title)))}", host)


# Where teams keep documents that nothing here can open. The addresses that explain the product itself are no documents of the team.
_DOCUMENT_HOST_RE = re.compile(
    r"(?:^|\.)(?:notion\.(?:so|site)|sharepoint\.com|1drv\.ms|onedrive\.live\.com|dropbox\.com|box\.com|miro\.com|mural\.co|lucid\.app|whimsical\.com|"
    r"cacoo\.com|diagrams\.net|zeplin\.io|backlog\.(?:jp|com)|linear\.app|asana\.com|trello\.com|clickup\.com|monday\.com|coda\.io|airtable\.com|"
    r"docbase\.io|esa\.io|kibe\.la|scrapbox\.io|quip\.com|loom\.com|gist\.github\.com)$"
)
_PRODUCT_HOST_RE = re.compile(r"^(?:api|docs?|developers?|help|support|blog|community|status)\.")
_NO_HOST_RE = re.compile(r"^(?:localhost|[\d.]+|(?:.+\.)?example(?:\.\w+)?|.+\.(?:local|test|internal|invalid))$")


def _elsewhere(host: str, path: str, query: str) -> Link:
    in_a_tool = len(path) > 1 and _DOCUMENT_HOST_RE.search(host) and not _PRODUCT_HOST_RE.search(host)
    said = host.endswith(".slack.com") and path.startswith("/archives/")
    if not (in_a_tool or said or _DOCUMENT_FILE_RE.search(path)):
        return Link() if len(path) < 2 or _NO_HOST_RE.search(host) or _DOCUMENT_HOST_RE.search(host) else Link("", f"{host}{path}", host)
    in_the_query = f"?{query}" if re.search(r"\.(?:aspx|php|do)$", path) else ""
    return Link("document", f"{host}{path.rstrip('/')}{in_the_query}", host)
