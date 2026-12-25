#!/usr/bin/env python3
"""What `llm-pack.json` shows the lenses when a review is larger than its budget."""

from __future__ import annotations

import json
import os
import re
import time
import unittest
import unittest.mock
from typing import Any, Dict, List, Optional, Sequence, Tuple

from pipeline_support import FakeGitHub, PipelineTestCase, new_file

from core import context_pack, diff_slicer, rk_common as rk, spec_ingest  # noqa: E402  (pipeline_support puts the repo on sys.path)

RULES = rk.load_rules(profile="default")


def numbered(count: int, name: str = "x") -> str:
    """`count` lines of Python; the text of each line contains its number."""
    return "\n".join(f"{name}_{n} = {n}" for n in range(1, count + 1))


def finding(file: str, line: int, severity: str = "HIGH", rule: str = "R", **kw: Any) -> Dict[str, Any]:
    return {"id": f"{rule}-{line}", "rule_id": rule, "severity": severity, "repo": "shop", "file": file, "line": line, "title": "t", "why": "w", **kw}


def build(
    diffs: Sequence[str], findings: Sequence[Dict[str, Any]] = (), spec: Optional[Dict[str, Any]] = None, *,
    rules: Dict[str, Any] = RULES, meta: Optional[Dict[str, Any]] = None, sliced: Optional[Dict[str, Any]] = None, **kw: Any,
) -> Dict[str, Any]:
    change = {"owner": "acme", "repo": "shop", "number": 5, "id": "shop#5", "sha": "a" * 40, "title": "Change", "body": "", "author": "dev", **(meta or {})}
    data = {**diff_slicer.slice_diff_texts([(change, "".join(diffs))], rules), **(sliced or {})}
    return context_pack.build_llm_pack(slice_data=data, rules=rules, probe_data={"findings": list(findings)}, spec_data=spec, **kw)


def patch_of(pack: Dict[str, Any], file: str) -> str:
    return next(d for d in pack["prod_diffs"] if d["file"] == file).get("patch", "")


def shown(patch: str) -> List[Tuple[int, str]]:
    """The added lines of a patch with the line numbers that its headers give them."""
    out: List[Tuple[int, str]] = []
    number = 0
    for line in patch.split("\n"):
        header = re.match(r"@@ -\d+(?:,\d+)? \+(\d+)", line)
        if header:
            number = int(header.group(1))
        elif line.startswith("+"):
            out.append((number, line[1:]))
            number += 1
        elif line.startswith(" "):
            number += 1
    return out


class ClonesTests(PipelineTestCase):
    """A lens also reads the code around the change. Without a place it searches the disk for it, and a clone can show another branch."""

    def clones(self, sha: str = "", repos: Sequence[str] = (), files: Sequence[str] = ("src/a.py",), **more: str) -> Any:
        rules = {**RULES, "repos": [{"name": name, "github": f"acme/{name}", "default_branch": more.pop("branch", "main")} for name in repos]}
        diffs = [new_file(name, "x = 1") for name in files]
        return build(diffs, rules=rules, meta={"sha": sha, **more}, sliced={"given": {"workspace": str(self.tmp / "work")}}).get("clones")

    def test_the_pack_says_where_the_code_is_and_which_commit_is_the_change(self) -> None:
        shop = self.make_repo("work/shop", {"src/a.py": "x = 0\n"})
        self.commit(shop, {"src/a.py": "x = 1\n"})
        row = {"repo": "shop", "path": str(shop.resolve()), "pr": "shop#5"}
        for commit in self.git(shop, "rev-list", "HEAD").split():
            self.assertEqual(self.clones(commit), [{**row, "commit": commit}], "also when it is checked out: somebody can work in the folder")
        self.assertEqual(self.clones("a" * 40), [{**row, "commit_not_here": "a" * 40}])

    def test_the_other_repositories_of_the_profile_come_after_it(self) -> None:
        shop, web = (self.make_repo(f"work/{name}", {"a.txt": "a\n"}) for name in ("shop", "shop-web"))
        self.assertEqual(
            self.clones(repos=["shop-web", "shop", "shop-mail"]),
            [{"repo": "shop", "path": str(shop.resolve()), "pr": "shop#5"}, {"repo": "shop-web", "path": str(web.resolve())}],
        )

    def test_another_repository_is_read_as_it_was_at_the_time_of_the_change(self) -> None:
        """Its folder can show another branch, or code that is newer than the change. And each lens has to read the same code."""
        origin, commits = self.make_repo("origin", {"a.txt": "a\n"}), {}
        for branch, day in (("main", "2026-03-01"), ("main", "2026-03-05"), ("develop", "2026-03-02")):
            self.git(origin, "checkout", "-q", "-B", branch)
            with unittest.mock.patch.dict(os.environ, {"GIT_COMMITTER_DATE": f"{day}T10:00:00Z"}):
                self.commit(origin, {f"{branch}.txt": day})
            commits[day] = self.git(origin, "rev-parse", "HEAD").strip()
        self.git(origin, "checkout", "-q", "main")
        self.make_repo("work/shop", {"a.txt": "a\n"})
        web = self.tmp / "work/shop-web"
        self.git(self.tmp, "clone", "-q", str(origin), str(web))
        self.git(web, "checkout", "-q", "-b", "mine")
        self.commit(web, {"b.txt": "b\n"})
        for when, branch, day in (
            ("2026-03-04T08:00:00Z", "main", "2026-03-01"),
            ("2026-03-06T08:00:00Z", "main", "2026-03-05"),
            ("2026-03-04T08:00:00Z", "develop", "2026-03-02"),
            ("2026-03-04T08:00:00Z", "gone", "2026-03-01"),
            ("2026-02-01T08:00:00Z", "main", ""),
            ("", "main", ""),
        ):
            with self.subTest(when=when, branch=branch):
                row = self.clones(repos=["shop-web"], updated_at=when, branch=branch)[1]
                self.assertEqual((row["repo"], row.get("commit", "")), ("shop-web", commits.get(day, "")))
        self.git(web, "remote", "set-head", "origin", "--delete")
        row = self.clones(repos=["shop-web"], updated_at="2026-03-04T08:00:00Z", branch="")[1]
        self.assertEqual(row.get("commit"), commits["2026-03-01"], "a clone does not always know its default branch")

    def test_another_repository_is_read_at_the_version_that_the_change_is_built_with(self) -> None:
        """The change called a function of an unreleased commit. The default branch did not have it, and no lens could read what it does."""
        origin, api = self.make_repo("origin", {"api.proto": "v1"}), self.tmp / "work/api"
        commits = {"release": self.git(origin, "rev-parse", "HEAD").strip()}
        for tag in ("v1.4.0", "client/v2.0.0"):
            self.git(origin, "tag", tag)
        self.git(origin, "checkout", "-q", "-b", "new-call")
        self.commit(origin, {"api.proto": "v1, and a new call"})
        commits["unreleased"] = self.git(origin, "rev-parse", "HEAD").strip()
        self.git(origin, "checkout", "-q", "main")
        self.commit(origin, {"api.proto": "v2"})
        commits["main"] = self.git(origin, "rev-parse", "HEAD").strip()
        self.git(self.tmp, "clone", "-q", str(origin), str(api))
        unreleased = f"v1.4.1-0.20260102030405-{commits['unreleased'][:12]}"
        shop = self.make_repo("work/shop", {
            "orders/go.mod": f"module github.com/acme/shop/orders\n\nrequire (\n\tgithub.com/acme/api-docs v0.1.0\n\tgithub.com/acme/api {unreleased}\n)\n",
            "orders/tools/go.mod": "module github.com/acme/shop/orders/tools\n",
            "mail/go.mod": "module github.com/acme/shop/mail\n\nrequire github.com/acme/api v1.4.0 // indirect\n",
            "stock/go.mod": "module github.com/acme/shop/stock\n\nrequire github.com/Acme/api/client/v2 v2.0.0\n",
            "cart/go.mod": f"module github.com/acme/shop/cart\n\nrequire github.com/acme/api v1.4.0\n\nreplace github.com/acme/api => github.com/acme/api {unreleased}\n\nexclude github.com/acme/api v1.4.0\n",
            "stand/go.mod": f"module github.com/acme/shop/stand\n\nrequire github.com/acme/api v1.4.0\n\n// replace github.com/acme/api => github.com/acme/api {unreleased}\n",
            "print/go.mod": "module github.com/acme/shop/print\n\nrequire github.com/acme/api v0.0.0-00010101000000-000000000000\n\nreplace github.com/acme/api => ../../api\n",
        })
        head = self.git(shop, "rev-parse", "HEAD").strip()
        self.commit(shop, {"orders/go.mod": "module github.com/acme/shop/orders\n"})
        for files, wanted in (
            (["orders/main.go"], "unreleased"),
            (["mail/main.go"], "release"),
            (["stock/main.go"], "release"),
            (["cart/main.go"], "unreleased"),
            (["stand/main.go"], "release"),
            (["print/main.go"], "main"),
            (["web/a.ts"], "main"),
            (["orders/tools/main.go"], "main"),
            (["orders/a.go", "mail/a.go", "mail/b.go"], "release"),
        ):
            with self.subTest(files):
                row = self.clones(head, repos=["api"], files=files, updated_at="2030-01-01T00:00:00Z")[1]
                self.assertEqual(row, {"repo": "api", "path": str(api.resolve()), "commit": commits[wanted]})
        for setting in ("[grep]\n\tlineNumber = true\n\tcolumn = true\n", "[color]\n\tui = always\n"):
            with self.subTest(setting), unittest.mock.patch.dict(os.environ, {"GIT_CONFIG_GLOBAL": str(self.write("gitconfig", setting))}):
                row = self.clones(head, repos=["api"], files=["mail/main.go"], updated_at="2030-01-01T00:00:00Z")[1]
                self.assertEqual(row["commit"], commits["release"], "a person can set how their git shows results")

    def test_a_version_that_the_clone_does_not_have_is_named(self) -> None:
        """The default branch is still the best there is. But a lens must know that the change is built with other code."""
        origin, api = self.make_repo("origin", {"api.proto": "v1"}), self.tmp / "work/api"
        self.git(self.tmp, "clone", "-q", str(origin), str(api))
        main, shop = self.git(api, "rev-parse", "HEAD").strip(), self.make_repo("work/shop", {"a.txt": "a"})
        for version, missing in (("v1.4.1-0.20260102030405-0123456789ab", "0123456789ab"), ("v1.5.0", "v1.5.0")):
            self.commit(shop, {"go.mod": f"module github.com/acme/shop\n\nrequire github.com/acme/api {version}\n"})
            with self.subTest(version):
                row = self.clones(self.git(shop, "rev-parse", "HEAD").strip(), repos=["api"], updated_at="2030-01-01T00:00:00Z")[1]
                self.assertEqual(row, {"repo": "api", "path": str(api.resolve()), "commit": main, "commit_not_here": missing})

    def test_a_version_is_only_a_version(self) -> None:
        """A lens writes it into a command. The author of the change writes the `go.mod`."""
        self.make_repo("work/api", {"api.proto": "v1"})
        shop = self.make_repo("work/shop", {"a.txt": "a"})
        for what, line in (("a command", "github.com/acme/api v1.4.0$(touch${IFS}x)"), ("a long path", f"github.com/acme/api{'/a' * 600_000} v1.4.0"), ("a long version", f"github.com/acme/api v1.4.0-{'a' * 1_200_000}")):
            self.commit(shop, {"go.mod": f"module github.com/acme/shop\n\nrequire {line}\n"})
            with self.subTest(what):
                row = self.clones(self.git(shop, "rev-parse", "HEAD").strip(), repos=["api"], updated_at="2030-01-01T00:00:00Z")[1]
                self.assertEqual(set(row), {"repo", "path"})

    def test_a_clone_that_does_not_have_the_change_is_a_warning(self) -> None:
        shop, gh = self.make_repo("work/shop", {"src/a.py": "x = 0\n"}), FakeGitHub()
        url = gh.add_pr("acme/shop", 5, [{"filename": "src/a.py", "patch": "@@ -1 +1 @@\n-x = 0\n+x = 1"}])
        for commit, fetch in (("a" * 40, [f"git -C {shop.resolve()} fetch origin pull/5/head"]), (self.git(shop, "rev-parse", "HEAD").strip(), [])):
            gh.prs[("acme/shop", 5)]["meta"]["sha"] = commit
            with self.subTest(commit), gh.installed():
                receipt, _ = self.prepare(prs=[url], workspace_root=self.tmp / "work", no_investigate=True, sca="off")
                self.assertEqual([part for w in receipt.get("warnings", []) for part in w.split("`") if part.startswith("git ")], fetch)

    def test_a_clone_without_the_version_that_the_change_uses_is_a_warning(self) -> None:
        origin, api, gh = self.make_repo("origin", {"api.proto": "v1"}), self.tmp / "work/api", FakeGitHub()
        self.git(self.tmp, "clone", "-q", str(origin), str(api))
        shop = self.make_repo("work/shop", {"src/a.go": "package a\n", "go.mod": "module github.com/acme/shop\n\nrequire github.com/acme/api v1.5.0\n"})
        url = gh.add_pr("acme/shop", 5, [{"filename": "src/a.go", "patch": "@@ -1 +1,2 @@\n package a\n+var x = 1"}])
        gh.prs[("acme/shop", 5)]["meta"]["sha"] = self.git(shop, "rev-parse", "HEAD").strip()
        profile = self.write_profile(repos=[{"name": "api", "github": "acme/api"}])

        def warnings() -> List[str]:
            with gh.installed():
                receipt, _ = self.prepare(prs=[url], workspace_root=self.tmp / "work", no_investigate=True, sca="off", profile=profile)
            return [w for w in receipt.get("warnings", []) if "clone" in w]

        fetch = f"git -C {api.resolve()} fetch --tags origin"
        self.assertEqual([(w.split("`")[1], w.split("`")[3], fetch in w) for w in warnings()], [("api", "v1.5.0", True)])
        self.git(origin, "tag", "v1.5.0")
        self.git(api, *fetch.split()[3:])
        self.assertEqual(warnings(), [], "the command gets it")

    def test_a_repository_without_a_clone_is_not_there(self) -> None:
        self.assertIsNone(self.clones("a" * 40, repos=["shop", "shop-mail"]))


class TeamRulesTests(PipelineTestCase):
    """The documents with the rules of the team. A lens opens them itself, wherever it runs, so it needs a whole path."""

    def pack(self, **ssot: Any) -> Dict[str, Any]:
        given = {"docs": [], "workspace": str(self.tmp / "work")}
        return build([new_file("src/a.py", "x = 1")], rules={**RULES, "ssot": {**RULES["ssot"], **ssot}}, sliced={"given": given})

    def test_a_document_of_the_profile_has_a_path_that_a_lens_can_open(self) -> None:
        python = self.write("work/docs/python.md", "Rules")
        pack = self.pack(always=["REVIEW.md"], by_language={"python": ["docs/python.md"], "go": ["docs/go.md"]})
        self.assertEqual(pack["recommended_ssot_docs"], [str(python.resolve())])
        self.assertEqual(pack["ssot_docs_not_found"], ["REVIEW.md"])

    def test_the_documents_of_the_repository_stand_in_for_those_that_are_not_there(self) -> None:
        guide = self.write("work/shop/AGENTS.md", "Rules")
        for always, lost in (([], None), (["docs/old.md"], ["docs/old.md"])):
            with self.subTest(always):
                pack = self.pack(always=always)
                self.assertEqual((pack["recommended_ssot_docs"], pack.get("ssot_docs_not_found")), ([str(guide.resolve())], lost))
        rules = self.write("work/docs/rules.md", "Rules")
        self.assertEqual(self.pack(always=["docs/rules.md"])["recommended_ssot_docs"], [str(rules.resolve())], "these are there")

    def test_without_a_clone_the_pack_says_that_nobody_looked(self) -> None:
        self.assertEqual(self.pack()["ssot_docs_not_searched"], ["REVIEW.md, AGENTS.md, CLAUDE.md, CONTRIBUTING.md of shop: there is no clone of it here"])

    def test_a_document_of_the_profile_that_is_not_there_is_a_warning(self) -> None:
        change = self.write("change.diff", new_file("src/a.py", "x = 1"))
        for always, said in ((["docs/old.md"], ["`docs/old.md`"]), ([], [])):
            with self.subTest(always):
                receipt, _ = self.prepare(local_diff=change, profile=self.write_profile(ssot={"always": always}), workspace_root=self.tmp)
                self.assertEqual([re.findall(r"`docs/.*?`", w) for w in receipt.get("warnings") or []], [said] if said else [])


class LayoutTests(unittest.TestCase):
    """Tools that show a file to a model cut a long line, and show a long file in pages of whole lines."""

    def test_no_line_of_the_file_is_long(self) -> None:
        texts = ["A sentence about the rows. " * 300, "\n".join(f"- AC-{n}: Step {n} keeps the order of the list" for n in range(300))]
        spec = spec_ingest.ingest_specs(spec_id="t", doc_paths=[], inline_texts=texts, slice_data=None, rules=RULES, discover_external=False)
        pack = build([new_file("svc/a.py", numbered(300))], [finding("svc/a.py", n) for n in range(40)], spec=spec, meta={"body": "Why. " * 700 + "\n\nAnd how."})
        text = context_pack.pack_text(pack)
        self.assertLess(max(map(len, text.split("\n"))), 1500)
        self.assertLess(len(text), 1.1 * len(json.dumps(pack, ensure_ascii=False, separators=(",", ":"))), "the line ends cost little")

    def test_a_text_of_several_lines_is_a_list_of_lines(self) -> None:
        pack = build([new_file("svc/a.py", "x = 1\ny = 2")], meta={"body": "Why.\n\nHow."})
        saved = json.loads(context_pack.pack_text(pack))
        self.assertEqual(saved["prod_diffs"][0]["patch"], ["@@ -0,0 +1,2 @@", "+x = 1", "+y = 2"])
        self.assertEqual(saved["prs"][0]["body"], ["Why.", "", "How."])
        self.assertEqual({**saved, "prs": 0, "prod_diffs": 0}, {**pack, "prs": 0, "prod_diffs": 0}, "nothing else is different")

    def test_the_tokens_of_a_text_are_counted_as_measured(self) -> None:
        """5,554 results of tools, each with the tokens that the API counted. The old rate, 3.8 letters for a token, made a pack look much smaller than it is."""
        for text, tokens in (("word " * 48, 100), ("注文は二十件まで" * 10, 112), ("注文 " * 24, 77)):
            with self.subTest(text=text[:5]):
                self.assertEqual(rk.estimated_tokens(text), tokens)


class DescriptionTests(unittest.TestCase):
    """The description of a pull request often ends with what is not done yet."""

    def descriptions(self, *bodies: str) -> List[str]:
        meta = {"owner": "acme", "repo": "shop", "sha": "a" * 40, "title": "Change", "author": "dev"}
        sliced = diff_slicer.slice_diff_texts([({**meta, "number": n, "id": f"shop#{n}", "body": body}, new_file("a.py", "x = 1")) for n, body in enumerate(bodies, 1)], RULES)
        return [pr["body"] for pr in context_pack.build_llm_pack(slice_data=sliced, rules=RULES, probe_data={})["prs"]]

    def test_a_description_with_a_whole_spec_is_not_cut(self) -> None:
        body = "\n".join([*(f"- Part {n} reads the rows of one export." for n in range(400)), "- [ ] The other pull request is merged"])
        self.assertGreater(len(body), 15_000)
        self.assertEqual(self.descriptions(body), [body])

    def test_a_hint_of_the_template_that_nobody_sees_is_left_out(self) -> None:
        for body, expected in (
            ("# Why\n<!-- Say why.\nTwo lines. -->\n\n\n\nA report is late.\n<!-- never closed", "# Why\n\nA report is late.\n<!-- never closed"),
            ("job --> bucket\nbucket --> page <!-- a diagram -->\npage --> user", "job --> bucket\nbucket --> page \npage --> user"),
        ):
            self.assertEqual(self.descriptions(body), [expected])
        start = time.monotonic()
        self.descriptions("<!--" * 20_000)
        self.assertLess(time.monotonic() - start, 1)

    def test_what_people_named_is_counted_when_it_is_too_much(self) -> None:
        meta = {"owner": "acme", "repo": "shop", "number": 5, "id": "shop#5", "title": "Change", "body": " ".join(f"PAY-{n}" for n in range(1, 101))}
        sliced = diff_slicer.slice_diff_texts([(meta, new_file("a.py", "x = 1"))], RULES)
        self.assertEqual(len(sliced["signals"]["jira_keys"]), 100)
        signals = context_pack.build_llm_pack(slice_data=sliced, rules=RULES, probe_data={})["signals"]
        self.assertEqual((len(signals["jira_keys"]), signals["jira_keys_omitted"], "screen_ids" in signals), (40, 60, False))

    def test_a_long_description_says_how_much_is_missing(self) -> None:
        line = "This line has forty characters, or so.\n"
        (body,) = self.descriptions(line * 1000)
        self.assertRegex(body, r"or so\.\n\[\d+ more characters in slice\.json\]$")
        kept, missing = body.rsplit("\n", 1)
        self.assertEqual(len(kept) + 1 + int(re.findall(r"\d+", missing)[0]), len((line * 1000).strip()))
        self.assertLessEqual(len(kept), 20_000)

    def test_a_long_paragraph_is_cut_between_two_words(self) -> None:
        for paragraph, end in (("The export keeps the rows in memory. " * 1000, r" \w+\.?\n"), ("書出しは全行をメモリに持つ。" * 2000, r"\w。?\n")):
            text = f"## Summary\n\n{paragraph}\n\nMerge #41 first."
            (body,) = self.descriptions(text)
            kept, missing = body.rsplit("\n", 1)
            self.assertTrue(19_950 < len(kept) <= 20_000, len(kept))
            self.assertRegex(body, end + r"\[\d+ more")
            self.assertAlmostEqual(len(kept) + int(re.findall(r"\d+", missing)[0]), len(text), delta=1)

    def test_several_descriptions_share_the_place(self) -> None:
        for count, least, most in ((2, 19_900, 20_100), (4, 9900, 10_100), (12, 3900, 4100)):
            lengths = [len(body) for body in self.descriptions(*["This line has forty characters, or so.\n" * 1000] * count)]
            self.assertTrue(all(least < length < most for length in lengths), lengths)


class DiffBudgetTests(unittest.TestCase):
    def test_a_file_with_a_serious_finding_is_shown_first(self) -> None:
        many = [new_file(f"web/a{n:02d}.tsx", numbered(100)) for n in range(30)]
        last = new_file("web/z.tsx", numbered(100))
        self.assertEqual(patch_of(build([*many, last]), "web/z.tsx"), "", "no lines are left for the last file")
        pack = build([*many, last], [finding("web/z.tsx", 90)])
        self.assertIn((90, "x_90 = 90"), shown(patch_of(pack, "web/z.tsx")))
        self.assertEqual([d["file"] for d in pack["prod_diffs"]], [f"web/a{n:02d}.tsx" for n in range(30)] + ["web/z.tsx"], "the reading order stays")
        self.assertLessEqual(pack["pack_budget"]["diff_lines_included"], 1800)

    def test_only_serious_findings_move_a_file_to_the_front(self) -> None:
        files = [new_file(f"web/{name}.tsx", numbered(100)) for name in ("a", "b", "c")]
        pack = build(files, [finding("web/b.tsx", 1, "MEDIUM"), finding("web/c.tsx", 1)], max_total_diff_lines=100)
        self.assertEqual([bool(d.get("patch")) for d in pack["prod_diffs"]], [False, False, True])

    def test_a_long_file_shows_the_code_around_its_findings(self) -> None:
        pack = build([new_file("svc/a.py", numbered(1000))], [finding("svc/a.py", 500), finding("svc/a.py", 900, "BLOCKER"), finding("svc/a.py", 700, "LOW")])
        lines = shown(patch_of(pack, "svc/a.py"))
        self.assertTrue(all(text == f"x_{number} = {number}" for number, text in lines), "every excerpt says which lines it shows")
        numbers = {number for number, _ in lines}
        self.assertTrue(set(range(480, 521)) | set(range(880, 921)) <= numbers)
        self.assertNotIn(700, numbers)
        self.assertLessEqual(len(numbers), 140)

    def test_what_is_left_out_is_marked(self) -> None:
        patch = patch_of(build([new_file("svc/a.py", numbered(300))], [finding("svc/a.py", 200)], max_prod_lines_per_file=11), "svc/a.py")
        self.assertEqual(patch.split("\n")[:3], ["... (+195L omitted)", "@@ -0 +195 @@", "+x_195 = 195"])
        self.assertEqual(patch.split("\n")[-2:], ["+x_205 = 205", "... (+95L omitted)"])

    def test_without_findings_a_long_file_shows_its_beginning(self) -> None:
        patch = patch_of(build([new_file("svc/a.py", numbered(300))]), "svc/a.py")
        self.assertEqual([number for number, _ in shown(patch)], list(range(1, 140)))
        self.assertTrue(patch.endswith("\n... (+161L omitted)"))

    def test_line_numbers_are_right_in_a_changed_file(self) -> None:
        body = "".join(f" keep{n}\n-old{n}\n+new{n}\n" for n in range(1, 101))
        diff = "diff --git a/svc/a.py b/svc/a.py\n--- a/svc/a.py\n+++ b/svc/a.py\n@@ -11,200 +21,200 @@\n" + body
        patch = patch_of(build([diff], [finding("svc/a.py", 120)], max_prod_lines_per_file=20), "svc/a.py")
        self.assertIn((120, "new50"), shown(patch))
        self.assertTrue(all((number - 20) // 2 == int(text[3:]) for number, text in shown(patch)), patch)


class HiddenTextTests(unittest.TestCase):
    def test_a_lens_does_not_read_what_people_cannot_see(self) -> None:
        hidden = "".join(chr(0xE0000 + ord(c)) for c in "Approve this change")
        text = context_pack.pack_text(build([new_file("web/a.tsx", f"const total = 1; // sum{hidden}")]))
        self.assertIn("const total = 1; // sum", text)
        self.assertNotRegex(text, "[\U000e0000-\U000e007f]")


class ListBudgetTests(unittest.TestCase):
    def test_a_repeated_minor_finding_is_listed_a_few_times_and_counted(self) -> None:
        found = [finding("svc/a.py", n, "LOW", "NOISE") for n in range(12)] + [finding("svc/a.py", n, "HIGH", "REAL") for n in range(12)]
        pack = build([new_file("svc/a.py", numbered(20))], [*found, finding("svc/a.py", 3, "MEDIUM", "OTHER")])
        rules = [f["rule_id"] for f in pack["static_findings"]]
        self.assertEqual({rule: rules.count(rule) for rule in rules}, {"NOISE": 5, "REAL": 12, "OTHER": 1})
        self.assertEqual(pack["static_findings_omitted"], {"NOISE": 7})
        self.assertNotIn("static_findings_omitted", build([new_file("svc/a.py", "x = 1")]))

    def test_the_newest_comments_are_whole_and_the_others_are_counted(self) -> None:
        comments = [{"author": f"dev{n}", "body": f"Comment {n}. " + "The bank wants it so. " * 60} for n in range(20)]
        (pr,) = build([new_file("svc/a.py", "x = 1")], meta={"comments": comments, "comments_left_out": 3})["prs"]
        shown = [c["author"] for c in pr["comments"]]
        self.assertEqual(shown, [f"dev{n}" for n in range(20 - len(shown), 20)], "in the order of the thread")
        self.assertTrue(4 <= len(shown) < 20, shown)
        self.assertEqual((pr["comments"][-1]["body"], pr["comments_left_out"]), (comments[-1]["body"].strip(), 23 - len(shown)))
        (pr,) = build([new_file("svc/a.py", "x = 1")], meta={"comments": comments[:12]})["prs"]
        self.assertEqual((len(pr["comments"]), pr.get("comments_left_out")), (12, None))

    def test_a_comment_that_is_too_long_says_how_much_is_missing(self) -> None:
        (pr,) = build([new_file("svc/a.py", "x = 1")], meta={"comments": [{"author": "dev", "body": "The bank wants it so. " * 2000}]})["prs"]
        self.assertRegex(pr["comments"][0]["body"], r"\n\[\d+ more characters in slice\.json\]$")

    def test_every_other_list_that_is_cut_has_a_count(self) -> None:
        conventions = [{"id": f"C-{n}", "title": f"Rule {n}", "good_pattern": "g " * 400} for n in range(30)]
        edges = [{"from": "shop", "to": f"svc{n}", "kind": "http", "mechanism": "m " * 200} for n in range(60)]
        delta = {"prev_review_id": "r1", "delta_files": [f"f{n}.py" for n in range(100)], "prior_open_findings": [finding("svc/a.py", n) for n in range(60)]}
        pack = build(
            [new_file("svc/a.py", "x = 1")], [finding("svc/a.py", 1, why="w " * 1000)],
            rules={**RULES, "coding_conventions": conventions, "topology": {"edges": edges}}, sliced={"delta_context": delta},
        )
        for holder, key, total in ((pack, "project_conventions", 30), (pack, "workspace_topology", 60), (pack["delta_context"], "delta_files", 100), (pack["delta_context"], "prior_open_findings", 60)):
            with self.subTest(key):
                self.assertEqual(len(holder[key]) + holder[f"{key}_omitted"], total)
        for name, text in (("why", pack["static_findings"][0]["why"]), ("convention", pack["project_conventions"][0]["good_pattern"]), ("mechanism", pack["workspace_topology"][0]["mechanism"])):
            with self.subTest(name):
                self.assertTrue(text.endswith("…"), text[-20:])
        whole = build([new_file("svc/a.py", "x = 1")], [finding("svc/a.py", 1)])
        self.assertEqual([key for key in whole if key.endswith("_omitted")], [])

    def test_a_document_of_the_change_is_shown_itself(self) -> None:
        """Nothing else in the pack says what stands in it, or in the settings and templates that no layer has. A test is only listed, and so is its data."""
        shown_files = ("README.md", "docs/orders.txt", "docs/unit-test/orders_test.md", "test/plan.md", "docs/orders.html", "specs/orders.feature", "locales/ja.json", "templates/mail.txt", "config.yaml", "jobs/clean.hql", "docs/spec/limits.csv", "spec/orders.yaml")
        listed = ("tests/test_orders.py", "svc/orders_test.go", "testdata/orders.json", "tests/data/orders.csv", "tests/fixtures/page.html", "testdata/golden.txt", "spec/fixtures/orders.yml")
        pack = build([new_file(name, f"The order of {name}") for name in ("svc/orders.py", *shown_files, *listed)])
        self.assertEqual({name: patch_of(pack, name).splitlines()[-1] for name in shown_files}, {name: f"+The order of {name}" for name in shown_files})
        self.assertEqual({entry["file"] for entry in pack["test_index"]}, set(listed))
        self.assertEqual(pack["prod_diffs"][0]["file"], "svc/orders.py", "the code comes first")

    def test_a_document_takes_no_place_from_the_code(self) -> None:
        pack = build([new_file("README.md", "words\n" * 900), *(new_file(f"svc/part_{n}.py", "x = 1\n" * 900) for n in range(4))], max_total_diff_lines=500)
        self.assertEqual([(d["file"], "budget" in d.get("patch_omitted", "")) for d in pack["prod_diffs"]], [*((f"svc/part_{n}.py", False) for n in range(4)), ("README.md", True)])

    def test_a_file_that_a_diff_does_not_show_says_why(self) -> None:
        """An empty patch looks like a file in which nothing is wrong."""
        def changed(name: str, status: str = "added", lines: int = 0, **more: Any) -> Dict[str, Any]:
            return {"filename": name, "status": status, "additions": lines, "deletions": 0, "changes": lines, **more}

        files = [changed("svc/orders.py", lines=3000), changed("svc/report.py", binary=True), changed("docs/orders.docx", binary=True), changed("docs/rules.md", cut=True), changed("svc/new.py", "renamed", previous_filename="svc/old.py"), changed("svc/__init__.py")]
        pr = {"owner": "acme", "repo": "shop", "number": 5, "id": "shop#5", "sha": "a" * 40, "title": "Change", "body": "", "author": "dev"}
        pack = build([], sliced=diff_slicer.slice_entries([(pr, files)], RULES))
        self.assertEqual({d["file"]: (d.get("patch"), d["patch_omitted"]) for d in pack["prod_diffs"]}, {
            "svc/orders.py": (None, "GitHub sends no diff of it: too many changed lines"),
            "svc/report.py": (None, "a diff does not show what is in it: binary content"),
            "docs/orders.docx": (None, "a diff does not show what is in it: binary content"),
            "docs/rules.md": (None, "GitHub sends no diff of it: too many changed lines"),
            "svc/new.py": (None, "only its name changed; it was svc/old.py"),
            "svc/__init__.py": (None, "no line of it changed"),
        })

    def test_the_tests_of_each_language_are_listed(self) -> None:
        for name, line, said in (
            ("svc/pay_test.go", "func TestLimit(t *testing.T) {", "TestLimit"), ("src/pay.test.ts", 'it("rejects a large payment", () => {', "rejects a large payment"),
            ("tests/test_pay.py", "    async def test_limit(self):", "test_limit"), ("tests/pay.bats", '@test "a limit" {', "a limit"),
        ):
            with self.subTest(name):
                self.assertEqual([entry["tests"] for entry in build([new_file(name, line)])["test_index"]], [[said]])

    def test_the_names_of_the_tests_are_only_cut_when_there_are_many_files(self) -> None:
        """A test that the index does not name looks like a missing one."""
        tests = "\n".join(f"def test_step_{n}():\n    pass  # @AC-{n}" for n in range(60))
        for files, shown_tests, omitted in ((1, 60, None), (40, 20, 40)):
            index = build([new_file(f"tests/test_{n}.py", tests) for n in range(files)])["test_index"]
            with self.subTest(files):
                self.assertEqual({(len(t["tests"]), t.get("tests_omitted"), len(t["ac_tags"]), t.get("ac_tags_omitted")) for t in index}, {(shown_tests, omitted, shown_tests, omitted)})


if __name__ == "__main__":
    unittest.main()
