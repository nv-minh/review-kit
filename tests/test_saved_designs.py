#!/usr/bin/env python3
"""An agent saves what the MCP of Figma answered, or a person writes down what a design shows. Whatever form that has, its words are read, or a row says why not."""

from __future__ import annotations

import json
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from pipeline_support import PipelineTestCase
from test_tool_answers import in_blocks

from core import context_investigator, findings_verifier as fv, rk_common as rk, spec_ingest  # noqa: E402  (pipeline_support puts the repo on sys.path)
from core.spec_answers import SpecAnswers  # noqa: E402

KEY = "AbCdEf1234567890AbCdEf"


def link(node: str = "") -> str:
    return f"https://www.figma.com/design/{KEY}/Shop" + (f"?node-id={node.replace(':', '-')}" if node else "")


def design(node: str = "1:2", *labels: str, **more: Any) -> Dict[str, Any]:
    """A design in the form of the kit."""
    items = [{"label": label, "type": "text", "node": f"{node}{n}"} for n, label in enumerate(labels)]
    return {"status": "ok", "screen": "Checkout", "source": f"figma://{KEY}/{node}", "items": items, "states": [], "comments": [], **more}


WORDS = ("Pay now", "Card number")
GOOD = design("1:2", *WORDS)
CODE = '''import { imgArrow } from "./svg-80g63";
const imgIcon = "https://www.figma.com/api/mcp/asset/1-2-3";

export default function Checkout() {
  return (
    <div className="bg-white flex p-[8px]" data-name="Checkout" data-node-id="1:2">
      <img alt="" className="size-full" src={imgIcon} />
      <p className={`text-[14px] ${isBig ? "big" : ""}`} data-node-id="1:3" data-annotations="Only for guests">
        {`Pay now `}
      </p>
      <input className="border" placeholder="Card number" style={{ color: "red", "--size": "1" } as React.CSSProperties} data-node-id="1:4" />
    </div>
  );
}'''
AFTER_THE_CODE = (
    "SUPER CRITICAL: The generated React+Tailwind code MUST be converted to match the target project's technology stack and styling system.\n1. Analyze the target codebase",
    'Node ids have been added to the code as data attributes, e.g. `data-node-id="1:2"`.', "IMPORTANT: After you call this tool, you MUST call get_screenshot to get a screenshot of the node for context.",
)
OUTLINE = '''<section id="1:2" name="Checkout" x="0" y="0" width="100" height="200">
  <text id="1:3" name="Pay now" x="1" y="1" width="1" height="1" />
  <instance id="1:4" name="Card number" x="0" y="0" width="1" height="1" />
</section>'''
AFTER_AN_OUTLINE = "IMPORTANT: After you call this tool, you MUST call get_design_context if trying to implement the design, since this tool only returns metadata."
TOO_LARGE = "IMPORTANT: The design was too large to fit into context with get_design_context. Call get_design_context on the IDs of the sublayers."

ONLY_NAMES = "the annotations, and the texts that are not the names of their layers"
NO_LAYER = "its layers: the answer that was saved names none"
NO_COMMENTS = "the comments: nobody saved them"
CUT = "a part of it may be missing: what was saved is no valid JSON"

# What the file has, and what its row has to say
FORMS: Dict[str, Tuple[Any, List[str]]] = {
    "the form of the kit": (GOOD, []),
    "without a status": ({name: value for name, value in GOOD.items() if name != "status"}, []),
    "another word for its status": ({**GOOD, "status": "success"}, []),
    "without an address": ({name: value for name, value in GOOD.items() if name != "source"}, []),
    "the address of its file": ({**GOOD, "source": f"figma://{KEY}"}, []),
    "without its comments": ({name: value for name, value in GOOD.items() if name != "comments"}, [NO_COMMENTS]),
    "a design that says what it lacks": ({**GOOD, "missing": ["the second page"]}, ["the second page"]),
    "marked as something else": ({**GOOD, "status": "partial"}, ["it is marked as partial"]),
    "blocks": (in_blocks(json.dumps(GOOD)), []),
    "a file that was cut": (json.dumps(GOOD)[:-12], [CUT, NO_COMMENTS]),
    "labels without a node": ({"items": list(WORDS), "comments": []}, []),
    "labels under another name": ({"items": [{"text": word} for word in WORDS], "comments": []}, []),
    "labels by their nodes": ({"items": {"1:3": WORDS[0], "1:4": WORDS[1]}, "comments": []}, []),
    "names that nobody knows": ({"checkout": {"button": WORDS[0], "fields": [WORDS[1]]}}, [NO_COMMENTS]),
    "a list with names that nobody knows": ([{"button": WORDS[0]}, {"field": WORDS[1]}], [NO_COMMENTS]),
    "code": (CODE, [NO_COMMENTS]),
    "code in blocks": (in_blocks(CODE, *AFTER_THE_CODE), [NO_COMMENTS]),
    "code on one line": (" ".join(CODE.split()), [NO_COMMENTS]),
    "code under a name": ({"code": CODE}, [NO_COMMENTS]),
    "an outline": (OUTLINE, [ONLY_NAMES, NO_COMMENTS]),
    "an outline in blocks": (in_blocks(OUTLINE, AFTER_AN_OUTLINE), [ONLY_NAMES, NO_COMMENTS]),
    "an outline of a large design": (in_blocks(TOO_LARGE, OUTLINE), [ONLY_NAMES, NO_COMMENTS]),
    "tags without a node": ('<section name="Checkout"><text name="Pay now" /><text name="Card number" /></section>', [NO_COMMENTS]),
    "only words": ("Pay now\nCard number\n", [NO_LAYER, NO_COMMENTS]),
}

# What the file has, and why it is no design
REFUSALS: Dict[str, Tuple[Any, str]] = {
    "marked by the agent": ({**GOOD, "status": "unavailable", "reason": "no access"}, "no access"),
    "another word for that": ({"status": "error", "source": f"figma://{KEY}/1:2", "reason": "no access"}, "no access"),
    "marked without a reason": ({"status": "failed", "source": f"figma://{KEY}/1:2"}, "it is marked as failed"),
    "an error of the protocol": (in_blocks("MCP error -32603: You have no access to this file"), "is an error: MCP error -32603: You have no access"),
    "an answer that was stopped": ("Error: Aborted", "is an error: Error: Aborted"),
    "only what the tool says about its answer": (AFTER_AN_OUTLINE, "has no text of it"),
    "an empty file": ("", "is empty"), "an empty object": ({}, "is empty"),
    "an error object": ({"error": {"message": "No access"}}, "is an error: No access"),
    "no access to its file": ("This figma file could not be accessed. Check that you can open it.", "is an error: This figma file could not be accessed"),
    "nothing selected": ("You currently have nothing selected. Select a layer first.", "is an error: You currently have nothing selected"),
}
GONE = "The provided node ID was not found in the file. The node may have been deleted, or the ID was extracted incorrectly."


class SavedDesignTestCase(PipelineTestCase):
    """The agent has the MCP of Figma, and nobody has a token."""

    def setUp(self) -> None:
        super().setUp()
        (self.tmp / "home/.gemini/antigravity/mcp/figma_figma").mkdir(parents=True)
        self.investigation: Dict[str, Any] = {}

    def save(self, name: str, answer: Any) -> Path:
        return self.write(f"specs/{name}", answer if isinstance(answer, str) else json.dumps(answer))

    def read(self, *urls: str, docs: Sequence[Path] = (), limits: Optional[Dict[str, int]] = None, refresh: bool = False) -> Dict[str, Any]:
        """The contract of a change that links these designs."""
        rules = rk.load_rules(profile="default")
        rules["discovery_limits"] = {**rules.get("discovery_limits", {}), **(limits or {})}
        self.investigation = context_investigator.investigate_context(
            slice_data=None, rules=rules, explicit_figma_urls=urls, cache_dir=self.tmp / "specs", figma_token="", refresh=refresh,
        )
        return spec_ingest.ingest_specs(spec_id="t", doc_paths=docs, slice_data=None, rules=rules, discover_external=False, investigation_data=self.investigation)

    def forget(self) -> None:
        for old in (self.tmp / "specs").glob("*"):
            old.unlink()

    def asked_for(self) -> Dict[str, Tuple[str, bool]]:
        """What the agent still has to look up: the file for each answer, and whether what is in there did not help."""
        return {call["tool"]: (Path(call["save_as"]).name, bool(call.get("asked_before"))) for call in self.investigation["mcp_handoff_queries"]}


def texts(contract: Dict[str, Any]) -> Dict[str, List[str]]:
    """The text of each document, by the address of the document."""
    sources = contract["sources"]
    return {sources[d["source"]].get("url") or sources[d["source"]]["ref"]: d["text"] for d in contract["documents"]}


def unread(contract: Dict[str, Any]) -> Dict[str, str]:
    return {row["ref"]: row["reason"] for row in contract["unavailable_sources"]}


class FormTests(SavedDesignTestCase):
    FILE = f"figma-items-{KEY}_1_2.json"

    def test_a_design_is_read_in_whatever_form_it_was_saved(self) -> None:
        for form, (answer, missing) in FORMS.items():
            with self.subTest(form):
                self.forget()
                self.save(self.FILE, answer)
                contract = self.read(link("1:2"))
                self.assertEqual((list(texts(contract)), unread(contract)), ([link("1:2")], {}))
                said = "\n".join(texts(contract)[link("1:2")])
                says_the_screen = isinstance(answer, dict) and "screen" in answer or form == "blocks"
                title = "Figma Checkout" if says_the_screen else "Figma Shop: Checkout" if form.startswith(("code", "an outline")) else "Figma Shop"
                self.assertEqual(contract["sources"][0]["title"], f"{title} (1:2)", "the name of its frame, and of the screen or the file")
                self.assertEqual([word for word in WORDS if word not in said], [], said)
                self.assertEqual([word for word in ("className", "p-[8px]", "asset", "./svg", "MUST be converted", "MUST call", 'width="') if word in said], [], said)
                self.assertEqual(contract["sources"][0].get("missing", []), missing)
                self.assertEqual("get_design_context" in self.asked_for(), NO_LAYER in missing, "an answer without layers is only a part of it")
                self.assertEqual({**self.read(link("1:2")), "generated_at": contract["generated_at"]}, contract, "another run says the same")

    def test_two_states_of_a_screen_have_titles_of_their_own(self) -> None:
        """A designer copies a frame for each state, and it keeps its name. A result has to say which one it means."""
        for number, word in ((2, "Pay now"), (9, "Paid")):
            self.save(f"figma-items-{KEY}_1_{number}.json", f'<frame id="1:{number}" name="Checkout"><text id="5:{number}" name="{word}" /></frame>')
        contract = self.read(link("1:2"), link("1:9"))
        titles = [source["title"] for source in contract["sources"]]
        self.assertEqual(titles, ["Figma Shop: Checkout (1:2)", "Figma Shop: Checkout (1:9)"])
        for name in (titles[1], "Figma Shop: Checkout, 1:9", link("1:9"), "figma:Shop:5:9"):
            with self.subTest(name):
                self.assertEqual(SpecAnswers(contract, [{"not_about_this_change": [{"why": "It is paid.", "documents": [name]}]}]).not_named(), {0})
        by_name = [{"data_sources": [{"source_ref": "Figma Shop: Checkout"}]}]
        self.assertEqual(SpecAnswers(contract, by_name).not_named(), {0, 1}, "both have this name")
        self.save(f"figma-items-{KEY}_1_9.json", '<frame id="1:9" name="Receipt"><text id="5:9" name="Paid" /></frame>')
        self.assertEqual(SpecAnswers(self.read(link("1:2"), link("1:9")), by_name).not_named(), {1})

    def test_the_board_counts_the_labels_of_each_design_once(self) -> None:
        """Designs of one ticket often have the same screen, the first page of each file the same node, and `1:2` also stands in `11:23`."""
        other = link("1:2").replace(KEY, "B" * 22)
        rows = {f"{KEY}_1_2": ("1:2", 1), f"{KEY}_11_23": ("11:23", 2), f"{'B' * 22}_1_2": ("1:2", 3), f"{KEY}_root": ("", 4)}
        for name, (node, count) in rows.items():
            source = {"source": f"figma://{name.partition('_')[0]}/{node}".rstrip("/")} if count % 2 else {}  # an answer of the MCP does not say where it is from
            self.save(f"figma-items-{name}.json", {"screen": "Checkout", **source, "items": [{"label": f"Label {n}", "node": f"{node or '0:1'}{n}", "type": "text"} for n in range(count)]})
        by_hand = self.save("figma-items-receipt.json", {"screen": "Checkout", "items": [{"label": f"Row {n}"} for n in range(5)], "states": [{"name": "paid", "note": "green"}]})
        mine = self.write("mine/figma-mail.json", json.dumps({"screen": "Mail", "source": f"figma://{KEY}/3:4", "items": [{"label": f"Line {n}"} for n in range(6)]}))
        contract = self.read(link("1:2"), link("11:23"), other, link(), link("3:4"), docs=[mine])
        self.assertEqual(self.counted(contract), {link("1:2"): (1, []), link("11:23"): (2, []), other: (3, []), link(): (4, []), link("3:4"): (6, []), "": (5, ["paid"])}, by_hand.name)

    def counted(self, contract):
        shown = fv.build_baseline_ticket_brief(slice_data={}, probe_data={}, spec_data=contract, findings=[], perspective="peer")["biz_summary"]["ui_figma_highlights"]
        return {row["url"]: (row["labels_checked"], row["states_checked"]) for row in shown}

    def test_the_labels_of_a_run_folder_of_an_older_kit_are_counted(self) -> None:
        """The rows of its contract do not say of which design they are. Their node or their screen does, so far as it can."""
        for number, state in ((2, "empty"), (5, "paid")):
            items = [{"label": f"Label {n} of {number}", "node": f"{number}:1{n}", "type": "text"} for n in range(number)]
            self.save(f"figma-items-{KEY}_{number}_1.json", {"screen": f"Screen {number}", "items": items, "states": [{"name": state, "note": "green"}]})
        links = link("2:1"), link("5:1")
        contract = self.read(*links)
        self.assertEqual(self.counted(contract), {links[0]: (2, ["empty"]), links[1]: (5, ["paid"])})
        for row in contract["ui_states"]:
            del row["design"]
        self.assertEqual(self.counted(contract), {links[0]: (2, []), links[1]: (5, [])}, "a state has no node there")
        for target in contract["figma_targets"]:
            target["screen_hint"] = f"Screen {target['node_id'][0]}"
        self.assertEqual(self.counted(contract), {links[0]: (2, ["empty"]), links[1]: (5, ["paid"])})
        whole, by_hand = {"url": link()}, {"url": "", "screen_hint": "Screen 5"}
        self.assertEqual(self.counted({**contract, "figma_targets": [whole, by_hand]}), {link(): (7, ["empty", "paid"]), "": (5, ["paid"])})
        given = self.write("mine/spec-contract.json", json.dumps(contract))
        again = self.read(docs=[given])
        self.assertEqual(self.counted({**again, "figma_targets": contract["figma_targets"]}), {links[0]: (2, ["empty"]), links[1]: (5, ["paid"])}, "also when it is given as a document")

    def test_what_is_no_design_is_not_read_as_one(self) -> None:
        for form, (answer, why) in REFUSALS.items():
            with self.subTest(form):
                self.forget()
                self.save(self.FILE, answer)
                contract = self.read(link("1:2"))
                self.assertEqual((contract["documents"], list(unread(contract))), ([], [link("1:2")]))
                self.assertIn(why, unread(contract)[link("1:2")])
                self.assertEqual(self.asked_for()["get_design_context"], (self.FILE, True), "the agent can try again")

    def test_a_design_that_a_person_gives_is_read_in_every_form_too(self) -> None:
        for form, (answer, missing) in FORMS.items():
            with self.subTest(form):
                contract = self.read(docs=[self.write("figma-items.json", answer if isinstance(answer, str) else json.dumps(answer))])
                (document,) = contract["documents"]
                said = "\n".join(document["text"])
                self.assertEqual([word for word in WORDS if word not in said], [], said)
                self.assertEqual(contract["sources"][0].get("missing", []), [what for what in missing if what != NO_COMMENTS])
                self.assertEqual(contract["requirements"], [], "what the tool says about its answer is no requirement")
        for form, (answer, why) in REFUSALS.items():
            with self.subTest(form):
                contract = self.read(docs=[self.write("figma-items.json", answer if isinstance(answer, str) else json.dumps(answer))])
                (reason,) = unread(contract).values()
                self.assertEqual((contract["documents"], why in reason), ([], True), reason)

    def test_code_shows_its_words_and_names_and_not_how_it_looks(self) -> None:
        self.save(self.FILE, CODE)
        self.assertEqual(texts(self.read(link("1:2")))[link("1:2")], [
            "outside export default function Checkout() {", "1:2 [div] Checkout", "1:3 [annotation] Only for guests", "1:3 [text] Pay now", '1:4 <input placeholder="Card number" />',
        ])
        labels = [(row["element_type"], row["label"], row["figma_node"]) for row in self.read(link("1:2"))["ui_states"]]
        self.assertEqual(labels, [("text", "Pay now", "1:3")], "a label can be compared with the code of the change")

    def test_the_code_between_two_components_is_no_text_of_the_first_one(self) -> None:
        """The answer has a function for each small component, and then the page that uses them."""
        self.save(self.FILE, '''const assetPathPrefix = "https://www.figma.com/api/mcp/asset/1-2-3";
import PencilIcon from "@acme/icons"

const imgGroup = `${assetPathPrefix}/46a0.svg`;

type LogoProps = {
  className?: string;
};

function Logo({ className }: LogoProps) {
  return (
    <div className={className || "relative"} data-node-id="1:8">
      <img alt="" src={imgGroup} />
    </div>
  );
}

export default function Component() {
  return (
    <div data-node-id="1:2" data-name="Checkout">
      <p data-node-id="1:3">Pay now</p>
    </div>
  );
}''')
        contract = self.read(link("1:2"))
        self.assertEqual(texts(contract)[link("1:2")], [
            'outside import PencilIcon from "@acme/icons"', "outside type LogoProps = {", "outside className?: string;", "outside function Logo({ className }: LogoProps) {",
            "outside export default function Component() {", "1:2 [div] Checkout", "1:3 [text] Pay now",
        ])
        self.assertEqual([row["label"] for row in contract["ui_states"]], ["Pay now"])

    def test_what_the_tool_tells_the_agent_to_do_is_no_part_of_the_design(self) -> None:
        """A lens would follow it, or read for nothing where the agent has its files."""
        after = (
            "The generated code contains image and SVG URL constants, e.g. const image = `${assetPathPrefix}/<asset file name>`. Download each asset into the project with curl -L.",
            "IMPORTANT: This design contains prototype interactions. IMMEDIATELY call the `get_interaction_context` tool with the same node ID and file key.",
            "[Image: source: /tmp/shop/tool-results/blob-1.png]", "Only for buyers in Japan.",
        )
        self.save(self.FILE, "\n".join([CODE, *after]))
        self.assertEqual([line for line in texts(self.read(link("1:2")))[link("1:2")] if line.startswith("outside")], ["outside export default function Checkout() {", "outside Only for buyers in Japan."])

    def test_code_and_an_outline_that_somebody_gives_are_a_design(self) -> None:
        for name, answer in (("checkout.tsx", CODE), ("checkout.jsx", CODE), ("checkout.xml", OUTLINE)):
            with self.subTest(name):
                path = self.write(f"given/{name}", answer)
                contract = self.read(docs=[path])
                self.assertEqual([(s["type"], s["title"], s["ref"]) for s in contract["sources"]], [("figma", "Figma checkout", str(path))])
                self.assertEqual([word for word in WORDS if word not in "\n".join(contract["documents"][0]["text"])], [])

    def test_code_that_nobody_can_take_apart_stays_as_it_is(self) -> None:
        handler = "onClick={() => { if (open) { track({ step: { id: 1 } }); } }}"
        self.save(self.FILE, f'''export default function Checkout() {{
  return (
    <main>
      <button {handler} data-node-id="1:3">Open</button></Unknown>
      <input className="line-through" placeholder="Fax" data-node-id="1:4" /> Close
    </main>
  );
}}
Keep a width > 320 px.''')
        self.assertEqual(texts(self.read(link("1:2")))[link("1:2")], [
            "outside export default function Checkout() {", "root <main>", f'1:3 <button {handler} data-node-id="1:3">Open', '1:4 <input placeholder="Fax" />', "1:4 [text] Close", "outside Keep a width > 320 px.",
        ])

    def test_what_is_struck_out_in_a_design_no_longer_holds(self) -> None:
        code = '''<div data-node-id="1:2">
          <div className="flex line-through" data-node-id="1:3"><p className="leading-[20px]">{`Old rule`}</p><br /></div>
          <p data-node-id="1:4">At most <span className="decoration-solid line-through">50</span> 100 rows</p>
          <p style={{ textDecorationLine: "line-through" }} data-node-id="1:5">Fax</p>
          <p data-node-id="1:6"><del>No</del> <br>Yes</p>
          <p data-node-id="1:7">See <a className="underline" href="https://acme.io/rules">the rules</a></p>
        </div>'''
        labels = [
            {"label": "~~Fax~~", "node": "1:5", "required": True}, {"label": "At most ~~50~~ 100 rows", "node": "1:4", "required": True},
            {"label": "See [the rules](https://acme.io/rules)", "node": "1:7"}, {"label": "[New] Name (kana)", "node": "1:8"},
        ]
        states = [{"name": "error", "note": "~~Try again~~ Call us", "node": "1:9"}]
        for form, answer, lines, shown, stated in (
            ("code", code, [
                "1:3 [text] ~~Old rule~~", "1:4 [text] At most", "1:4 [text] ~~50~~ 100 rows", "1:5 [text] ~~Fax~~", "1:6 [text] ~~No~~", "1:6 [text] Yes", "1:7 [text] See", '1:7 <a href="https://acme.io/rules">', "1:7 [text] the rules",
            ], ["At most", "100 rows", "Yes", "See", "the rules"], []),
            ("the form of the kit", {**GOOD, "items": labels, "states": states}, [
                "1:5 [text, required] ~~Fax~~", "1:4 [text, required] At most ~~50~~ 100 rows", "1:7 [text] See [the rules](https://acme.io/rules)", "1:8 [text] [New] Name (kana)", "1:9 [state error] ~~Try again~~ Call us",
            ], ["At most 100 rows", "See the rules", "[New] Name (kana)", "error"], [
                "Screen Checkout renders required field labeled 'At most 100 rows' (Figma node 1:4).", "Screen Checkout handles 'error' state: Call us",
            ]),
        ):
            with self.subTest(form):
                self.save(self.FILE, answer)
                contract = self.read(link("1:2"))
                self.assertEqual(texts(contract)[link("1:2")], lines)
                self.assertEqual([row["label"] for row in contract["ui_states"]], shown)
                self.assertEqual([row["statement"] for row in contract["requirements"]], stated)

    def test_what_a_designer_writes_for_developers_is_a_rule(self) -> None:
        code = '''<p data-node-id="1:3" data-development-annotations={`Only "gold" members`} data-annotations="At most 5 &amp; 6">Pay</p>'''
        note = {"kind": "annotation", "message": "Only for guests", "node": "1:3"}
        for form, answer, rules in (
            ("code", code, ['Only "gold" members', "At most 5 & 6"]), ("the form of the kit", {**GOOD, "comments": [note]}, ["Only for guests"]),
        ):
            with self.subTest(form):
                self.save(self.FILE, answer)
                contract = self.read(link("1:2"))
                self.assertEqual([(r["rule_name"].split(" [")[0], r["condition"], r["expected_outcome"]) for r in contract["business_rules"]], [("Figma annotation", "Figma node 1:3", rule) for rule in rules])
                for rule in rules:
                    self.assertIn(f"1:3 [annotation] {rule}", texts(contract)[link("1:2")])

    def test_an_outline_shows_the_names_of_its_layers(self) -> None:
        self.save(self.FILE, OUTLINE)
        self.assertEqual(texts(self.read(link("1:2")))[link("1:2")], ["1:2 [section] Checkout", "1:3 [text] Pay now", "1:4 [instance] Card number"])
        self.save(self.FILE, '<sticky id="1:3" name="Sticky">Ask the bank</sticky>')
        contract = self.read(link("1:2"))
        self.assertEqual((texts(contract)[link("1:2")], contract["sources"][0]["missing"]), (["1:3 [sticky] Sticky", "1:3 [text] Ask the bank"], [NO_COMMENTS]), "a board has its texts")

    def test_words_that_have_no_place_in_the_form_are_kept(self) -> None:
        card = {"label": "Card", "type": "input", "node": "1:3", "required": True, "placeholder": "1234 5678", "options": ["Visa", "Amex"]}
        error = {"name": "error", "note": "Declined", "node": "1:4", "color": "red"}
        name = {"label": {"en": "Name", "ja": "名前"}, "node": "1:5", "required": "for guests"}
        self.save(self.FILE, {**GOOD, "items": [card, 7, None, name, {"label": "Fax", "hint": "old"}], "states": [error], "notes": {"by": "Ann", "text": "Only for buyers in Japan"}})
        self.assertEqual(texts(self.read(link("1:2")))[link("1:2")], [
            "1:3 [input, required] Card", "root [text] 7", "root [text] Fax", "1:4 [state error] Declined",
            "1:3 placeholder: 1234 5678", "1:3 options: Visa", "1:3 options: Amex", "1:5 en: Name", "1:5 ja: 名前", "1:5 required: for guests", "root hint: old", "1:4 color: red", "L1 by: Ann", "L2 text: Only for buyers in Japan",
        ])

    def test_a_field_with_another_kind_of_value_is_no_name(self) -> None:
        self.save(self.FILE, {"status": "ok", "reason": "Read with the MCP", "screen": {"title": "Pay now", "fields": ["Card number"]}, "screenshot": "iVBORw0KGgo" * 200, "comments": []})
        contract = self.read(link("1:2"))
        self.assertEqual(texts(contract), {link("1:2"): ["L1 title: Pay now", "L2 fields: Card number", "root reason: Read with the MCP"]})
        self.assertEqual((contract["sources"][0].get("missing"), contract["figma_targets"][0]["screenshot_path"]), (None, ""), "a picture is no path")
        self.save(self.FILE, {**GOOD, "screenshot": "shots/checkout.png"})
        self.assertEqual(self.read(link("1:2"))["figma_targets"][0]["screenshot_path"], "shots/checkout.png")

    def test_the_pages_of_a_file_are_not_what_is_in_them(self) -> None:
        for answer in (OUTLINE, design("", "Checkout")):
            self.save(f"figma-items-{KEY}_root.json", answer)
            contract = self.read(link())
            self.assertEqual((list(texts(contract)), contract["sources"][0]["missing"][0]), ([link()], "what is in the pages of the file: only their names were asked for (link a frame of it)"))
        self.forget()
        self.save("figma-items-checkout.json", {**GOOD, "source": f"figma://{KEY}"})
        self.assertEqual(self.read(link())["sources"][0].get("missing"), None, "a person wrote down what is in there")

    def test_an_outline_that_was_asked_for_names_the_limit(self) -> None:
        for form, answer in (("an outline", OUTLINE), ("the form of the kit", GOOD)):
            with self.subTest(form):
                self.save(self.FILE, answer)
                (missing, *_) = self.read(link("1:2"), limits={"max_figma_design_context_nodes": 0})["sources"][0]["missing"]
                self.assertEqual(missing, f"{ONLY_NAMES}: only an outline of it was asked for (over the limit max_figma_design_context_nodes=0)")
        self.save(self.FILE, CODE)
        self.assertEqual(self.read(link("1:2"), limits={"max_figma_design_context_nodes": 0})["sources"][0]["missing"], [NO_COMMENTS], "it is more than that")
        self.forget()
        self.save("figma-items-checkout.json", GOOD)
        self.assertEqual(self.read(link("1:2"), limits={"max_figma_design_context_nodes": 0})["sources"][0].get("missing"), None, "a person wrote it down")

    def test_for_a_design_that_is_gone_the_next_one_is_read(self) -> None:
        """In one review half of the designs had been deleted. The kit read their errors as designs, and four that are there stayed unread."""
        links = [link(f"{n}:1") for n in range(1, 7)]

        def review(*gone: int, in_full: int = 2) -> Tuple[List[str], List[str], Dict[str, str]]:
            """The designs that are read, those that are asked for, and why the others are neither."""
            for n in gone:
                self.save(f"figma-items-{KEY}_{n}_1.json", GONE)
                self.save(f"figma-comments-{KEY}_{n}_1.json", "The node ID provided was invalid. Please ensure the node ID was extracted correctly from the URL.")
            contract = self.read(*links, limits={"max_figma_nodes": 2, "max_figma_design_context_nodes": in_full})
            asked = [f"{call['tool']} {call['arguments']['nodeId']}" for call in self.investigation["mcp_handoff_queries"] if call["tool"] in ("get_design_context", "get_metadata")]
            return list(texts(contract)), asked, {ref[-3:]: reason for ref, reason in unread(contract).items() if "Ready for" not in reason}

        is_gone, no_room = f"the answer that was saved is an error: {GONE}", "over the limit max_figma_nodes=2"
        self.save(f"figma-items-{KEY}_2_1.json", design("2:1", *WORDS))
        self.assertEqual(review(1), ([links[1]], ["get_design_context 3:1"], {"1-1": is_gone, "4-1": no_room, "5-1": no_room, "6-1": no_room}))
        self.assertEqual([(t["status"], t["normalized_node_id"]) for t in self.investigation["figma_targets"]], [("unavailable", "1:1"), ("parsed", "2:1"), ("pending_mcp", "3:1")])
        self.assertEqual(review(1, in_full=1)[1], ["get_design_context 3:1"], "the one that is gone was to be read in full, and nobody has to ask for the second one")
        self.assertEqual(review(3), ([links[1]], ["get_design_context 4:1"], {"1-1": is_gone, "3-1": is_gone, "5-1": no_room, "6-1": no_room}))
        self.assertEqual(review(4), ([links[1]], [], {"1-1": is_gone, "3-1": is_gone, "4-1": is_gone, "5-1": no_room, "6-1": no_room}), "there is an end: as many again as the limit allows")

    def test_a_design_without_words_does_not_look_like_a_whole_one(self) -> None:
        self.save(self.FILE, design("1:2"))
        contract = self.read(link("1:2"))
        self.assertEqual((contract["sources"][0]["missing"], unread(contract)), (["what it shows: the answer that was saved has no words of it"], {}))
        self.assertEqual(self.asked_for(), {"get_design_context": (self.FILE, True), "get_screenshot": (f"fig-{KEY}_1_2.png", False)})
        self.save(self.FILE, design("1:2", missing=[]))
        self.assertEqual(self.read(link("1:2"))["sources"][0].get("missing"), None, "it says itself that nothing is missing")
        self.save(self.FILE, {"status": "ok", "source": f"figma://{KEY}/1:2", "reason": "Only the comments", "comments": [{"message": "Use the red one"}]})
        self.assertEqual(texts(self.read(link("1:2"))), {link("1:2"): ["root [comment] Use the red one", "root reason: Only the comments"]})

    def test_an_answer_of_an_earlier_review_may_be_old(self) -> None:
        self.save(self.FILE, GOOD)
        (missing,) = self.read(link("1:2"), refresh=True)["sources"][0]["missing"]
        self.assertTrue(missing.startswith("what changed since an earlier run"), missing)
        self.assertIn("it can only be read through the Figma MCP", missing)


class OneFileForEachAnswerTests(SavedDesignTestCase):
    """An agent that saves each answer where the kit asks for it loses none of them."""

    FILES = {"get_design_context": f"figma-items-{KEY}_1_2.json", "get_comments": f"figma-comments-{KEY}_1_2.json", "get_screenshot": f"fig-{KEY}_1_2.png"}

    def outcome(self, comments: Any = None) -> Tuple[List[str], List[str]]:
        """The lines about comments, and what is missing."""
        self.forget()
        self.save(self.FILES["get_design_context"], in_blocks(CODE, *AFTER_THE_CODE))
        if comments is not None:
            self.save(self.FILES["get_comments"], comments)
        contract = self.read(link("1:2"))
        return [line for line in texts(contract)[link("1:2")] if "comment" in line.partition("]")[0]], contract["sources"][0].get("missing", [])

    def test_each_call_has_a_file_of_its_own(self) -> None:
        self.read(link("1:2"))
        self.assertEqual(self.asked_for(), {tool: (name, False) for tool, name in self.FILES.items()})
        self.assertEqual([Path(call["save_as"]).name for call in self.investigation["figma_targets"][0]["mcp_calls"]], list(self.FILES.values()))
        self.assertEqual(self.outcome({"comments": [{"message": "Use the red one", "user": {"handle": "ux"}}]}), (["root [comment by ux] Use the red one"], []))
        self.save(self.FILES["get_screenshot"], GONE)
        self.assertEqual(self.read(link("1:2"))["figma_targets"][0]["screenshot_path"], "", "an error is no picture")
        self.save(self.FILES["get_screenshot"], "").write_bytes(b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR")
        contract = self.read(link("1:2"))
        (target,) = contract["figma_targets"]
        self.assertEqual((self.asked_for(), target["status"], Path(target["screenshot_path"]).name), ({}, "parsed", self.FILES["get_screenshot"]))
        self.assertIn("1:3 [text] Pay now", texts(contract)[link("1:2")])

    def test_comments_are_read_in_whatever_form_they_were_saved(self) -> None:
        told = {"message": "Use the red one", "user": {"handle": "ux"}, "client_meta": {"node_id": "1:3"}, "id": "1", "created_at": "2026-01-01", "order_id": "1", "parent_id": "", "resolved_at": None}
        told["reactions"] = [{"emoji": ":+1:", "user": {"handle": "dev"}}]
        done = {"message": "Old", "resolved_at": "2026-01-01"}
        for form, answer, lines in (
            ("the API of Figma", {"comments": [done, told]}, ["1:3 [comment by ux] Use the red one", "root [resolved comment] Old"]), ("a list", [told], ["1:3 [comment by ux] Use the red one"]),
            ("blocks", in_blocks(json.dumps({"comments": [told]})), ["1:3 [comment by ux] Use the red one"]),
            ("replies as rows", {"comments": [{"message": "Since when?", "user": {"name": "dev"}, "id": "2", "parent_id": "1", "client_meta": None}, told, {**done, "id": "3"}, {"message": "Yes", "id": "4", "parent_id": "3"}]}, ["1:3 [comment by ux] Use the red one", "1:3 [comment by dev] Since when?", "root [resolved comment] Old", "root [resolved comment] Yes"]),
            ("replies", {"comments": [{**told, "replies": [{"message": "Since when?", "user": {"name": "dev"}}]}, {**done, "replies": [told]}]}, ["1:3 [comment by ux] Use the red one", "1:3 [comment by dev] Since when?", "root [resolved comment] Old", "1:3 [resolved comment by ux] Use the red one"]),
            ("other names", {"threads": [{"who": "ux", "said": "Use the red one"}]}, ["L1 [comment] who: ux", "L2 [comment] said: Use the red one"]),
            ("other names in a list", {"comments": [{"who": "ux", "said": "Use the red one"}]}, ["root [comment] who: ux; said: Use the red one"]),
            ("only words in a list", {"comments": ["Use the red one"]}, ["root [comment] Use the red one"]), ("a list in a comment", {"comments": [{"message": "Use the red one", "tags": ["style"]}]}, ["root [comment] Use the red one (tags: style)"]),
            ("words", "ux: Use the red one\n\ndev: Done", ["L1 [comment] ux: Use the red one", "L3 [comment] dev: Done"]), ("none", {"comments": []}, []), ("an empty list", [], []),
        ):
            with self.subTest(form):
                self.assertEqual(self.outcome(answer), (lines, []))
                self.assertEqual(self.asked_for(), {})

    def test_what_is_resolved_is_there_to_read_and_no_rule(self) -> None:
        self.save(self.FILES["get_design_context"], {**GOOD, "comments": [{"message": "At most 50"}, {"message": "At most 30", "resolved_at": "2026-01-01"}]})
        contract = self.read(link("1:2"))
        self.assertEqual([rule["expected_outcome"] for rule in contract["business_rules"]], ["At most 50"])
        self.assertIn("root [resolved comment] At most 30", texts(contract)[link("1:2")])

    def test_the_names_of_the_layers_come_last(self) -> None:
        layers = [{"name": "SCR-012 Refund, managers only", "type": "frame", "node": "1:3"}, {"name": "Refund flow", "note": "only for managers"}, "Cart"]
        self.save(self.FILES["get_design_context"], {**GOOD, "layers": layers, "notes": {"component Card": "Only one"}})
        contract = self.read(link("1:2"))
        self.assertEqual(texts(contract)[link("1:2")][-5:], ["root note: only for managers", "L1 component Card: Only one", "1:3 [frame] SCR-012 Refund, managers only", "root [layer] Refund flow", "root [layer] Cart"])
        self.assertNotIn("structure", [state["state_name"] for state in contract["ui_states"]], "the labels say more")

    def test_a_large_design_in_several_answers_is_read_whole(self) -> None:
        self.save(self.FILES["get_design_context"], in_blocks(OUTLINE, TOO_LARGE))
        self.save(f"figma-items-{KEY}_1_2-1_3.json", '<p data-node-id="1:3">Pay now, or later</p>')
        self.save(f"figma-items-{KEY}_1_2-1_4.json", "403 Forbidden")
        self.save(self.FILES["get_comments"], [])
        contract = self.read(link("1:2"))
        self.assertEqual((list(texts(contract)), unread(contract), self.asked_for()), ([link("1:2")], {}, {}))
        self.assertIn("1:3 [text] Pay now, or later", texts(contract)[link("1:2")])
        self.assertEqual(contract["sources"][0]["missing"], [f"what figma-items-{KEY}_1_2-1_4.json has: the answer that was saved is an error: 403 Forbidden"])
        self.save(f"figma-items-{KEY}_1_2-1_4.json", {"items": [{"label": "Country", "node": "1:4"}], "missing": ["the list of countries"]})
        contract = self.read(link("1:2"))
        self.assertEqual(contract["sources"][0]["missing"], ["the list of countries"], "what one answer lacks, and no other has")
        (old, *_) = self.read(link("1:2"), refresh=True)["sources"][0]["missing"]
        self.assertTrue(old.startswith("what changed since an earlier run"), old)

    def test_comments_that_nobody_read_are_missing(self) -> None:
        for form, answer, missing in (
            ("nobody asked", None, NO_COMMENTS), ("an error", "403 Forbidden", "the comments: the answer that was saved is an error: 403 Forbidden"),
            ("an error object", {"error": {"message": "No access"}}, "the comments: the answer that was saved is an error: No access"), ("nothing", "", "the comments: the answer that was saved is empty"),
        ):
            with self.subTest(form):
                self.assertEqual(self.outcome(answer), ([], [missing]))
                self.assertEqual(self.asked_for(), {"get_comments": (self.FILES["get_comments"], answer is not None)}, "the design itself is there")
        self.assertEqual(self.outcome({"comments": [{"message": "Use the red one"}], "failures": ["timeout"]})[1], ["the comments: the MCP returned partial results: timeout"])
        self.outcome()
        self.save(f"figma-variables-{KEY}_1_2.json", {"color/primary": "#ff0000"})
        contract = self.read(link("1:2"))
        self.assertEqual(contract["sources"][0]["missing"], [NO_COMMENTS], "variables say nothing about comments")
        self.assertIn("L1 [variable] color/primary: #ff0000", texts(contract)[link("1:2")])

    def test_comments_without_the_design_are_not_the_design(self) -> None:
        comments = {"comments": [{"message": "Use the red one"}]}
        for name in ("get_comments", "get_design_context"):
            with self.subTest(f"in the file for {name}"):
                self.forget()
                self.save(self.FILES[name], comments)
                contract = self.read(link("1:2"))
                self.assertEqual((texts(contract), unread(contract)), ({link("1:2"): ["root [comment] Use the red one"]}, {}))
                self.assertEqual(contract["sources"][0]["missing"], ["what it shows: only its comments were saved"])
                self.assertEqual(set(self.asked_for()), {"get_design_context", "get_screenshot"})

    def test_two_designs_with_long_names_have_files_of_their_own(self) -> None:
        nodes = [f"I{';'.join(['1234:56789'] * 6)};1:{n}" for n in (1, 2)]
        self.read(*map(link, nodes))
        files = [call["save_as"] for call in self.investigation["mcp_handoff_queries"]]
        self.assertEqual((len(files), len(set(files))), (6, 6))


class WhichDesignTests(SavedDesignTestCase):
    """A saved design is the answer to its own link, and to no other one. When nobody links it, it is read as well."""

    def test_a_design_answers_only_its_own_link(self) -> None:
        self.save("figma-items-refund.json", design("1:23", "Refund"))
        contract = self.read(link("1:2"), link("1:23"), link())
        self.assertEqual((texts(contract), sorted(unread(contract))), ({link("1:23"): ["1:230 [text] Refund"]}, [link(), link("1:2")]))

    def test_the_address_in_a_file_counts_more_than_its_name(self) -> None:
        self.save(f"figma-items-{KEY}_1_2.json", design("1:5", "Refund"))
        contract = self.read(link("1:2"))
        self.assertEqual((list(texts(contract).values()), list(unread(contract))), ([["1:50 [text] Refund"]], [link("1:2")]))

    def test_all_files_about_a_design_are_read(self) -> None:
        self.save("figma-items-1.json", design("1:2", "Pay now"))
        self.save("figma-items-2.json", {"figma_url": link("1:2"), "states": [{"name": "error", "note": "Declined", "node": "1:9"}], "comments": [{"author": "Ann", "message": "Red", "node": "1:9"}]})
        self.save(f"figma-items-{KEY}_1_2.json", CODE)
        said = texts(self.read(link("1:2")))
        self.assertEqual(list(said), [link("1:2")])
        for line in ("1:20 [text] Pay now", "1:9 [state error] Declined", "1:9 [comment by Ann] Red", '1:4 <input placeholder="Card number" />'):
            self.assertIn(line, said[link("1:2")])

    def test_a_design_that_nobody_links_is_read_too(self) -> None:
        self.save("figma-items-checkout.json", design("1:2", "Pay now"))
        contract = self.read()
        self.assertEqual(texts(contract), {f"https://www.figma.com/design/{KEY}?node-id=1-2": ["1:20 [text] Pay now"]})
        self.assertEqual(contract["sources"][0]["from"], "background", "nobody says that it is about this change")
        contract = self.read(link())
        self.assertEqual(("from" in contract["sources"][0], list(unread(contract))), (False, [link()]), "the change links its file")

    def test_what_a_person_saved_counts_for_no_limit(self) -> None:
        for name in ("1:2", "1:5"):
            self.save(f"figma-items-{name[-1]}.json", design(name, "Pay now"))
        contract = self.read(link("1:2"), link("3:4"), limits={"max_figma_nodes": 0})
        self.assertEqual((len(texts(contract)), unread(contract)), (2, {link("3:4"): "over the limit max_figma_nodes=0"}), "there is nothing to ask for")
        self.assertEqual(unread(self.read(link("1:2"), link("3:4"), link("5:6"), limits={"max_figma_nodes": 1}))[link("5:6")], "over the limit max_figma_nodes=1")
        self.assertNotIn("over the limit", unread(self.read(link("1:2"), link("3:4"), limits={"max_figma_nodes": 1}))[link("3:4")])

    def test_the_design_of_an_earlier_review_is_not_about_this_change(self) -> None:
        """Two pull requests were reviewed in the same folder."""
        for name in (f"figma-items-{KEY}_1_2.json", f"figma-comments-{KEY}_1_2.json"):
            self.save(name, design("1:2", "Pay now"))
        why = "an earlier run saved it, and nothing in this change links it"
        contract = self.read(refresh=True)
        self.assertEqual((texts(contract), unread(contract)), ({}, {f"https://www.figma.com/design/{KEY}?node-id=1-2": why}))
        self.assertEqual(list(texts(self.read(link(), refresh=True)).values()), [["1:20 [text] Pay now"]], "this change links its file")
        self.assertEqual(list(texts(self.read()).values()), [["1:20 [text] Pay now"]], "the agent has saved it just now")
        self.forget()
        self.save("figma-items-checkout.json", design("1:2", "Pay now"))
        self.assertEqual(list(texts(self.read(refresh=True)).values()), [["1:20 [text] Pay now"]], "a person saved it for this change")

    def test_a_file_that_does_not_say_which_design_it_has_is_read_too(self) -> None:
        path = self.save("figma-items-checkout.json", {"screen": "Checkout", "items": ["Pay now"], "comments": []})
        contract = self.read(link("1:2"))
        self.assertEqual((texts(contract), list(unread(contract))), ({str(path): ["root [text] Pay now"]}, [link("1:2")]))
        path = self.save("figma-items-checkout.json", "403 Forbidden")
        self.assertEqual(unread(self.read()), {str(path): "the answer that was saved is an error: 403 Forbidden"})

    def test_a_design_whose_file_is_gone_is_not_lost(self) -> None:
        for urls in ([link("1:2")], []):
            path = self.save("figma-items-checkout.json", design("1:2" if urls else "", "Pay now"))
            self.read(*urls)
            path.unlink()
            contract = spec_ingest.ingest_specs(spec_id="t", doc_paths=[], slice_data=None, rules=rk.load_rules(profile="default"), discover_external=False, investigation_data=self.investigation)
            self.assertEqual((contract["documents"], list(unread(contract).values())), ([], [f"what was saved of it is no longer there: {path}"]))

    def test_a_design_of_which_one_file_is_gone_says_so(self) -> None:
        first, second = (self.save(f"figma-items-{name}.json", design("1:2", words)) for name, words in (("checkout", "Pay now"), ("errors", "Card refused")))
        self.read(link("1:2"))
        second.unlink()
        contract = spec_ingest.ingest_specs(spec_id="t", doc_paths=[], slice_data=None, rules=rk.load_rules(profile="default"), discover_external=False, investigation_data=self.investigation)
        self.assertEqual((texts(contract), contract["sources"][0]["missing"]), ({link("1:2"): ["1:20 [text] Pay now"]}, [f"what was saved of it is no longer there: {second}"]))

    def test_a_design_that_is_given_too_is_read_once(self) -> None:
        path = self.save("figma-items-checkout.json", design("1:2", "Pay now"))
        self.assertEqual(texts(self.read(link("1:2"), docs=[path])), {link("1:2"): ["1:20 [text] Pay now"]})
        self.assertEqual(list(texts(self.read(link("3:4"), docs=[path], limits={"max_figma_nodes": 1})).values()), [["1:20 [text] Pay now"]], "over a limit it is only read because it was given")


if __name__ == "__main__":
    unittest.main()
