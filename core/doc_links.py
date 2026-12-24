#!/usr/bin/env python3
"""Which documents a text links to.

A page has several addresses, and people paste any of them. `read_link` gives all of them the same name, so that a document
is not read twice, and is not called unread when it was read under another address.

Python 3.9+ standard library only.
"""

from __future__ import annotations

import base64
import re
from typing import Any, Dict, Iterable, Iterator, List, NamedTuple, Optional, Set, Tuple
from urllib.parse import SplitResult, parse_qs, parse_qsl, unquote, urlsplit

from core import rk_common as rk
from core.document_text import still_valid

# People leave out `https://` before a site that everybody knows, and a phone writes `Https://`.
_START = r"(?:(?i:https?)://|(?<![A-Za-z0-9_./:@%=-])(?=(?:[A-Za-z0-9-]+\.atlassian\.net|(?:www\.)?figma\.com|(?:docs|drive)\.google\.com)/))"
# In Markdown and between `<` and `>` an address has a clear end.
_IN_MARKDOWN = rf"{_START}(?:[^\s<>()\"]|\([^\s<>()\"]*\))+"
# In a text it ends at a space, a bracket, a quotation mark or a `|`, and where Japanese goes on without a space: `…/PAY-7を参照`.
# So other letters than those of Latin belong to it only behind a sign such as `/`, or before one: `/docs/注文仕様.md`, `/docs/order注文/a.md`.
# Another `https://` begins the next address, but behind `=` and `/`: there it is a part of this one.
_SIMPLE = r"(?:(?!(?<![=/])https?://)[^\s<>\"'`|)\]\[{}^\u0080-\u00bf\u00d7\u00f7\u0250-\u02ff\u0370-\u1dff\u1f00-\U0010ffff])"
_OTHER = r"[^\W\u0000-\u024f\u1e00-\u1eff]\u3099?\u309a?"
_IN_A_TEXT = (
    rf"{_START}{_SIMPLE}+(?:(?:(?<=[/_=+%&.~-])(?![をにのがへ])(?:{_OTHER})+|(?:{_OTHER})+(?=[/_=+%&-][\w%]|\.(?:[a-z][a-z0-9]{{1,4}}|[A-Z]{{2,5}})\b))(?!https?://){_SIMPLE}*)*"
)
_LINK_RE = re.compile(rf"\]\(<?({_IN_MARKDOWN})|<({_START}[^\s<>\"|]+)(?:\|[^<>\n]*)?>|({_IN_A_TEXT})")  # Slack writes `<address|words>`
_TITLED_RE = re.compile(rf"\[([^\[\]\n]{{2,200}})\]\(<?({_IN_MARKDOWN})")
_WHOLE_LINK_RE = re.compile(rf"\[[^\[\]\n]{{2,200}}\]\(<?{_IN_MARKDOWN}[^()\n]{{0,200}}\)")
_ESCAPED_RE = re.compile(r"\\([!-/:-@\[-`{-~])")


class Link(NamedTuple):
    kind: str = ""  # a `type` of `unavailable_sources`; empty when the address leads to no document. When nobody here knows, there is only a name
    name: str = ""  # the same for all addresses of the document
    host: str = ""
    is_page: bool = False  # a Confluence page that can be fetched by its number, which is the `name`

    @property
    def key(self) -> str:
        return f"{self.kind}:{self.name}" if self.kind else ""


def design_key(url: str, saved: Any) -> str:
    """The name of a design: its file and its node. One that a person wrote down without its address has the name of the file it was `saved` in."""
    link = read_link(url)
    return link.key if link.kind == "figma" else str(saved or "")


def site_host(site: str) -> str:
    """`https://Acme.atlassian.net/wiki`, `acme.atlassian.net` and `acme` all name the same site."""
    host = re.sub(r"^https?://", "", site.strip(), flags=re.IGNORECASE).split("/", 1)[0].lower()
    return f"{host}.atlassian.net" if host and "." not in host else host


def _clean(url: str) -> str:
    """Without the end of the sentence and of what is struck out there, and without the signs that a Markdown converter puts before `_` and `-`."""
    return _ESCAPED_RE.sub(r"\1", url.rstrip(".,;:!?*~\\")).replace("&amp;", "&")


# Google, Outlook and Slack put an address of their own around a link, and a design is embedded like this.
_AROUND_RE = re.compile(r"https?://(?:www\.google\.[a-z.]+/url\?|[\w.-]+\.safelinks\.protection\.outlook\.com/|slack-redir\.net/|www\.figma\.com/embed\?)")


def _split(url: str) -> SplitResult:
    """The parts of an address. What only looks like one, such as `https://[branch].acme.io`, has none."""
    try:
        parts = urlsplit(url)
        return parts._replace(netloc=parts.hostname or "")
    except ValueError:
        return SplitResult("", "", "", "", "")


def _addresses(url: str) -> List[str]:
    """An address as it stands in a text, and the one that is in its query."""
    scheme, sign, rest = _clean(url).partition("://")
    outer = (f"{scheme.lower()}://{rest}" if "/" not in scheme else f"https://{scheme}{sign}{rest}").replace("://embed.figma.com/", "://www.figma.com/")
    inner = [value for _, value in parse_qsl(_split(outer).query) if value.startswith(("https://", "http://"))]
    return inner if inner and _AROUND_RE.match(outer) else [outer, *inner]


def find_links(text: str) -> List[str]:
    """The links in a text, each one once."""
    return list(dict.fromkeys(address for forms in _LINK_RE.findall(text) for address in _addresses("".join(forms))))


def valid_links(text: str) -> List[str]:
    """The links in a text without those that stand only in words that are struck out."""
    return find_links(still_valid(text))


def struck_links(text: str) -> Set[str]:
    """The links that stand only in words that are struck out. What they lead to is no longer a part of the document."""
    return set(find_links(text)) - set(valid_links(text)) if "~~" in text else set()


def link_titles(text: str) -> Dict[str, str]:
    """The words of the Markdown links in a text, by address."""
    titles: Dict[str, str] = {}
    for words, url in _TITLED_RE.findall(text):
        for address in _addresses(url) if "://" not in words else ():
            titles.setdefault(address, " ".join(_ESCAPED_RE.sub(r"\1", words).split()))
    return titles


MOST_OF_A_LINE = 1000  # so many characters of a line are compared, for each of its links


class Mention(NamedTuple):
    """What a text says where it links a document."""

    url: str
    words: str  # those of the Markdown link, or else the line
    around: str  # the line, its place, which may be the name of a sheet, and the heading above it. All without what belongs to other links
    title: str = ""  # that of the text which has the link
    is_name: bool = False  # the words are those of the link, or its row in a table, and not a sentence such as `See …`


_CELL_LINK_RE = re.compile(r"\[link on [A-Z0-9:]+\]")


def _without_links(line: str) -> str:
    words = _CELL_LINK_RE.sub(" ", _LINK_RE.sub(" ", _WHOLE_LINK_RE.sub(" ", line))).replace("|", " ").replace("~~", "")
    return " ".join(words.strip(" #*+->:：").split())[:MOST_OF_A_LINE]


def mentions_in(lines: Iterable[Tuple[str, str]], title: str = "") -> Iterator[Mention]:
    """The links in the lines of a text with this title, each with what stands there. A line is given with its place. The address behind a cell of a workbook has a line of its own, at the place of its row."""
    heading, row = "", ("", "")
    for place, line in lines:
        row = row if place and place == row[0] else (place, line)
        urls = find_links(line)
        if urls or line.startswith("#"):
            words = _without_links(line if line == row[1] else f"{row[1]} {line}")
            heading = words if line.startswith("#") else heading
            titles, around = link_titles(line), f"{words}\n{place}\n{heading}"
            yield from (Mention(url, titles.get(url) or words, around, title, "|" in row[1] or bool(titles.get(url))) for url in urls)


def with_site(text: str, site: str) -> str:
    """A page or a ticket may link others of its own site without naming it: `[Rules](/wiki/x/tgM)`."""
    return re.sub(r"(\]\(<?)/(?!/)", rf"\1https://{site}/", text) if site else text


# A document that is linked by its place, as in `[Limits](../limits.md)`, and in the way the cells of a workbook are shown.
_PLACE_RE = re.compile(
    r"(?:(?<![A-Za-z0-9_`\\])\[(?:[^\[\]\n]|\[[^\[\]\n]{0,100}\]){1,300}\]\(<?|\[link on [A-Z0-9:]+\] )(?!#|//|[A-Za-z][\w+.-]*:)([^()<>\"\n]{1,300}(?:\([^()\n]{0,100}\)[^()<>\"\n]{0,200})?)"
)


def find_places(text: str) -> List[str]:
    """The documents that a text links by their place next to it, each one once."""
    places = (unquote(_clean(re.split("[#?]", place)[0].strip())) for place in _PLACE_RE.findall(text))
    return list(dict.fromkeys(filter(is_document, places)))


def read_link(url: str, owners: Iterable[str] = ()) -> Link:
    """The document that an address leads to.

    A file or wiki page on GitHub is a document of the project only in the repositories of its `owners`.
    """
    if url.startswith("figma://"):
        file_key, _, node = url[len("figma://"):].partition("/")
        return Link("figma", f"{file_key}/{rk.normalize_figma_node_id(node)}")
    parts = _split(url)
    host, path = parts.netloc.lower(), unquote(parts.path)
    query = {name: values[0] for name, values in parse_qs(parts.query).items()}
    for reader in (_confluence, _jira, _figma, _google):
        link = reader(host, path, query)
        if link is not None:
            return link
    if host in ("github.com", "raw.githubusercontent.com"):
        return _github(host, path, {owner.lower() for owner in owners})
    is_in_an_application = re.match(r"[/!]|[\w-]+=", parts.fragment) or (parts.fragment and host.endswith("diagrams.net"))
    return _elsewhere(host, path, parts.query, f"#{unquote(parts.fragment)}" if is_in_an_application else "")


_PAGE_RE = re.compile(r"/(?:pages|blog)/(?:edit-v2/|edit/|\d{4}/\d\d/\d\d/)?(\d+)(?![\w.-])", re.ASCII)
_TINY_RE = re.compile(r"^(?:/(?!display/|spaces/)[\w-]+)?/x/([A-Za-z0-9_-]+)")  # behind it may stand a word of the text that somebody took for a part of the address
# Whiteboards and databases have no text to fetch; `display` has the title of a page, and not its number.
# Neither has the first page of a space, and a short address does not show the number.
_NO_NUMBER_RE = re.compile(r"/((?:whiteboard|database|embed|folder|display|download/attachments|external|access-link)/.+|wiki/spaces/[^/]+(?=(?:/overview)?/?$)|l/cp?/.+)")
_CONFLUENCE_SERVER_RE = re.compile(r"^(?:[\w.-]+[.-])?(?:confluence|wiki)[.-]|/confluence/|/pages/viewpage\.action")


def _confluence(host: str, path: str, query: Dict[str, str]) -> Optional[Link]:
    is_wiki = path.startswith(("/wiki/", "/l/")) if host.endswith(".atlassian.net") else _CONFLUENCE_SERVER_RE.search(f"{host}{path}")
    if not is_wiki:
        return None
    page, tiny, other = _PAGE_RE.search(path), _TINY_RE.search(path), _NO_NUMBER_RE.search(path)
    in_the_query = next(filter(None, map(query.get, ("pageId", "draftId", "homepageId"))), "")
    number = page.group(1) if page else in_the_query or (_tiny_number(tiny.group(1)) if tiny else "")
    if number.isdecimal():
        return Link("confluence", number, host, True)
    return Link("confluence", other.group(1).rstrip("/"), host) if other else None


def _tiny_number(key: str) -> str:
    """The number of a page from its short address `/wiki/x/4_sXAQ`: its bytes, the lowest first, as Base64 without the zeros at the end."""
    digits = key.replace("-", "/").replace("_", "+")
    try:
        return str(int.from_bytes(base64.b64decode(digits + "A" * (-len(digits) % 4)), "little"))
    except ValueError:
        return ""


_TICKET_RE = re.compile(r"/(?:browse|issues|portal/\d+)/([A-Z][A-Z0-9_]+-\d+)(?![\w.-])", re.ASCII)
_TYPED_TICKET_RE = re.compile(_TICKET_RE.pattern, re.ASCII | re.IGNORECASE)  # Jira takes an address that somebody typed in small letters, too


def _jira(host: str, path: str, query: Dict[str, str]) -> Optional[Link]:
    ticket = (_TYPED_TICKET_RE if host.endswith(".atlassian.net") else _TICKET_RE).search(path)
    key = ticket.group(1) if ticket else query.get("selectedIssue", "")
    return Link("jira", key.upper(), host) if key else None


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


DOCUMENT_FILE_RE = re.compile(r"\.(?:xls[xmb]?|docx?|pptx?|pdf|rtf|od[tsp]|csv|tsv|msg|eml|mht(?:ml)?|drawio|vsdx?)$", re.IGNORECASE)
_TEXT_FILE_RE = re.compile(r"\.(?:mdx?|markdown|txt|adoc|rst|ya?ml|json|html?|puml|mmd)$", re.IGNORECASE)
_REPO_PAGE_RE = re.compile(r"^/([^/]+)/([^/]+)/(?:(issues|discussions|pull)/(\d+)(?:(?<=\d)/.*)?|(wiki)(?:/(.+))?|(?:blob|raw|edit|tree)/[^/]+/(.+))$")


def is_document(name: str) -> bool:
    return bool(_TEXT_FILE_RE.search(name) or DOCUMENT_FILE_RE.search(name))


def _github(host: str, path: str, owners: Iterable[str]) -> Link:
    if re.search(r"/files/\d+/", path):  # a file that somebody put into a comment
        return Link("document", f"{host}{path}", host)
    if host == "raw.githubusercontent.com":
        path = re.sub(r"^(/[^/]+/[^/]+)/", r"\1/raw/", path)
    page = _REPO_PAGE_RE.search(path.rstrip("/"))
    if not page:
        return Link()
    owner, repo, what, number, wiki, title, file = page.groups()
    if what in ("issues", "pull"):
        return Link("github_issue" if what == "issues" else "github_pr", f"{owner}/{repo}#{number}".lower(), host)
    is_folder = path.split("/")[3] == "tree"
    if file and not (is_folder or is_document(file)):
        return Link()
    name = file or "/".join(filter(None, (what or wiki, number or title)))
    return Link("" if is_folder or owner.lower() not in owners else "github", f"{owner}/{repo}/{name}", host)


# Where teams keep documents that nothing here can open. The addresses that explain the product itself are no documents of the team.
_DOCUMENT_HOST_RE = re.compile(
    r"(?:^|\.)(?:notion\.(?:so|site)|sharepoint\.com|1drv\.ms|onedrive\.live\.com|dropbox\.com|box\.com|miro\.com|mural\.co|lucid\.app|whimsical\.com|"
    r"cacoo\.com|diagrams\.net|zeplin\.io|backlog\.(?:jp|com)|linear\.app|asana\.com|trello\.com|clickup\.com|monday\.com|coda\.io|airtable\.com|"
    r"docbase\.io|esa\.io|kibe\.la|scrapbox\.io|quip\.com|loom\.com|gist\.github\.com)$"
)
_PRODUCT_HOST_RE = re.compile(r"^(?:api|docs?|developers?|help|support|blog|community|status)\.")
_NO_HOST_RE = re.compile(r"^(?:localhost|[\d.]+|(?:.+\.)?example(?:\.\w+)?|.+\.(?:local|test|internal|invalid))$")


# The parts of a query that say which document it is. The others say how to show it, or who sent the link.
_WHICH_RE = re.compile(
    r"(?:(?:page|doc|document|file|record|item|article|issue|ticket|task|topic|node|post|entry)[_-]?)?id"
    r"|p|page|title|record|doc|document|file|item|key|no|number|path|filter|jql",
    re.IGNORECASE,
)


def _elsewhere(host: str, path: str, query: str, place: str) -> Link:
    """An address that no one here can open. `place` is what stands behind the `#`, where that is a part of the address."""
    if (len(path) < 2 and not place) or _NO_HOST_RE.search(host):
        return Link()
    in_a_tool = _DOCUMENT_HOST_RE.search(host)
    if in_a_tool and _PRODUCT_HOST_RE.search(host):
        return Link()
    is_script = re.search(r"\.(?:aspx|php|do)$", path)
    which = query if is_script else "&".join(f"{name}={value}" for name, value in parse_qsl(query) if _WHICH_RE.fullmatch(name))
    said = host.endswith(".slack.com") and path.startswith("/archives/")
    kind = "document" if in_a_tool or said or DOCUMENT_FILE_RE.search(path) else ""
    return Link(kind, f"{host}{path.rstrip('/') or '/'}{f'?{which}' if which else ''}{place}", host)
