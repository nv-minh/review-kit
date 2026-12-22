#!/usr/bin/env python3
"""What Review Kit could not check must be visible: it may never end in a clean verdict or a green gate."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

from pipeline_support import FakeGitHub, FakeOSV, PipelineTestCase, new_file
from security_test_support import AWS_KEY

from core import diff_slicer, security_scanner  # noqa: E402  (pipeline_support puts the repo on sys.path)

LODASH = {"lodash@4.17.20": {"id": "GHSA-35jh", "summary": "Command injection", "database_specific": {"severity": "HIGH"}}}
PACKAGE_JSON = '{\n  "dependencies": {\n    "lodash": "4.17.20"\n  }\n}\n'


def pnpm(key: str) -> str:
    return f"lockfileVersion: '9.0'\n\npackages:\n\n  {key}:\n    resolution: {{integrity: sha512-xx}}\n    engines: {{node: '>=4'}}\n"


LOCKFILES = {
    "pnpm v9": ("pnpm-lock.yaml", pnpm("lodash@4.17.20")),
    "pnpm v9, scoped": ("pnpm-lock.yaml", pnpm("'@babel/core@7.0.0'")),
    "pnpm v6": ("pnpm-lock.yaml", pnpm("/lodash@4.17.20")),
    "pnpm v5": ("pnpm-lock.yaml", pnpm("/lodash/4.17.20")),
    "yarn berry": (
        "yarn.lock",
        '"lodash@npm:^4.17.20":\n  version: 4.17.20\n  resolution: "lodash@npm:4.17.20"\n  checksum: abc\n  languageName: node\n',
    ),
    "yarn v1": (
        "yarn.lock",
        'lodash@^4.17.20:\n  version "4.17.20"\n  resolved "https://registry.yarnpkg.com/lodash/-/lodash-4.17.20.tgz#aa"\n  integrity sha512-xx\n',
    ),
    "npm": (
        "package-lock.json",
        '{\n  "packages": {\n    "node_modules/lodash": {\n      "version": "4.17.20",\n      "integrity": "sha512-xx"\n    }\n  }\n}\n',
    ),
    "go": ("go.sum", "github.com/gin-gonic/gin v1.6.0 h1:xx=\ngithub.com/gin-gonic/gin v1.6.0/go.mod h1:yy=\n"),
}


# path -> (adds a dependency, does not)
UNREADABLE = {
    "pom.xml": (
        "<dependency>\n  <groupId>org.apache.logging.log4j</groupId>\n  <artifactId>log4j-core</artifactId>\n  <version>2.14.1</version>\n</dependency>",
        "<project>\n  <artifactId>shop</artifactId>\n  <version>1.3.0</version>\n  <packaging>jar</packaging>\n</project>",
    ),
    "app/build.gradle": ("dependencies {\n  implementation 'org.apache.logging.log4j:log4j-core:2.14.1'\n}", "version = '1.3.0'\ngroup = 'com.acme'"),
    "build.gradle.kts": ('dependencies {\n  implementation("io.ktor:ktor-server-core:$ktor")\n}', 'version = "1.3.0"'),
    "gradle/libs.versions.toml": ('[versions]\nlog4j = "2.14.1"', "# versions of the libraries"),
    "Cargo.toml": ('[dependencies]\nopenssl = "0.10.20"', '[package]\nname = "shop"\nversion = "1.3.0"\nedition = "2021"\n\n[features]\ndefault = ["tls"]'),
    "crates/api/Cargo.toml": ('[dependencies.serde]\nversion = "1.0"', '[lib]\npath = "src/lib.rs"'),
    "Gemfile": ('gem "rails", "5.0.0"', 'source "https://rubygems.org"\nruby "3.3.0"'),
    "shop.gemspec": ('spec.add_dependency "rack", "2.0"', 'spec.version = "1.3.0"'),
    "composer.json": ('{\n  "require": {"symfony/symfony": "2.0.0"}\n}', '{\n  "name": "acme/shop",\n  "version": "1.3.0"\n}'),
    "src/Shop.csproj": ('<PackageReference Include="Newtonsoft.Json" Version="9.0.1" />', "<TargetFramework>net8.0</TargetFramework>"),
    "mix.exs": ('defp deps do\n  [{:plug, "~> 1.3"}]\nend', 'version: "1.3.0"'),
    "Package.swift": ('.package(url: "https://github.com/apple/swift-nio.git", from: "2.0.0")', 'name: "Shop"'),
    "Podfile": ("pod 'AFNetworking', '2.5.0'", "platform :ios, '15.0'"),
    "pubspec.yaml": ("dependencies:\n  http: ^0.13.0", "name: shop\nversion: 1.3.0+4\nenvironment:\n  sdk: '>=3.0.0 <4.0.0'"),
    "setup.py": ('setup(\n    install_requires=["django==2.2.0"],\n)', 'setup(name="shop", version="1.3.0", python_requires=">=3.9")'),
    "Pipfile": ('[packages]\ndjango = "==2.2.0"', '[requires]\npython_version = "3.12"'),
    "pyproject.toml": ('[tool.poetry.dependencies]\npython = "^3.9"\ndjango = "^2.2"', '[tool.poetry]\nversion = "1.3.0"\n[tool.poetry.dependencies]\npython = "^3.9"'),
    "composer.lock": ('{"packages": [{"name": "symfony/symfony", "version": "v2.0.0"}]}', "\n"),
    "environment.yml": ("dependencies:\n  - django=2.2.0", "name: shop"),
    # Changes in the middle of a long list: the diff does not show the heading.
    "svc/pyproject.toml": ('httpx = "^0.20"', 'minversion = "6.0"\nline-length = 100'),
    "svc/libs.versions.toml": ('ktor = "2.0.0"', "\n"),
    "svc/Cargo.toml": ('serde = { version = "1.0", features = ["derive"] }', "opt-level = 3"),
    "svc/pom.xml": ("<jackson.version>2.9.0</jackson.version>", "<java.version>21</java.version>"),
    "svc/settings.gradle": ("id 'org.springframework.boot' version '2.0.0'", "include ':core:util'"),
}


class DependencyLookupTests(PipelineTestCase):
    def verdict(self):
        return self.artifact("review.json")["verdict"]["status"]

    def branch(self, files):
        repo = self.make_repo("shop", {"README.md": "x\n"})
        self.git(repo, "checkout", "-q", "-b", "pr")
        self.commit(repo, files)
        return repo

    def test_local_git_range_looks_up_vulnerable_dependencies(self) -> None:
        repo = self.branch({"package.json": PACKAGE_JSON})
        with FakeOSV(LODASH).installed():
            _, code = self.prepare(git_range="main..pr", repo_path=repo, ci_mode=True, fail_on="high")
        self.assertEqual([f["rule_id"] for f in self.artifact("review.json")["findings"]], ["SEC-DEP-VULN"])
        self.assertEqual(code, 1)

    def test_offline_makes_no_request_and_is_not_clean(self) -> None:
        repo = self.branch({"package.json": PACKAGE_JSON})
        with FakeOSV(LODASH).installed() as osv:
            receipt, _ = self.prepare(git_range="main..pr", repo_path=repo, ci_mode=True, offline=True)
        self.assertEqual(osv.queried, [])
        self.assertIn("1 changed dependency was not checked", " ".join(receipt["warnings"]))
        self.assertNotEqual(self.verdict(), "LOOKS_GOOD")

    def test_a_diff_file_stays_offline_unless_asked(self) -> None:
        diff = self.write("a.diff", new_file("package.json", PACKAGE_JSON.rstrip("\n")))
        with FakeOSV(LODASH).installed() as osv:
            self.prepare(local_diff=diff)
            self.assertEqual(osv.queried, [])
            self.prepare(local_diff=diff, sca="osv-api")
            self.assertEqual(osv.queried, ["lodash@4.17.20"])

    def test_osv_unreachable_is_not_clean(self) -> None:
        repo = self.branch({"package.json": PACKAGE_JSON})
        with FakeOSV(error=urllib.error.URLError("down")).installed():
            self.prepare(git_range="main..pr", repo_path=repo, ci_mode=True)
        self.assertNotEqual(self.verdict(), "LOOKS_GOOD")

    def test_checked_dependencies_leave_the_verdict_clean(self) -> None:
        repo = self.branch({"package.json": PACKAGE_JSON})
        with FakeOSV().installed():
            receipt, _ = self.prepare(git_range="main..pr", repo_path=repo, ci_mode=True)
        self.assertEqual((self.verdict(), receipt.get("warnings")), ("LOOKS_GOOD", None))

    def test_every_lockfile_format_reaches_the_lookup(self) -> None:
        want = {"pnpm v9, scoped": "@babel/core@7.0.0", "go": "github.com/gin-gonic/gin@v1.6.0"}
        for name, (path, text) in LOCKFILES.items():
            fresh_cache = mock.patch.dict(os.environ, REVIEW_KIT_STATE_DIR=str(self.tmp / f"state {name}"))
            with self.subTest(lockfile=name), fresh_cache, FakeOSV().installed() as osv:
                self.prepare(local_diff=self.write("a.diff", new_file(path, text.rstrip("\n"))), sca="osv-api")
                self.assertEqual(osv.queried, [want.get(name, "lodash@4.17.20")])

    def test_requirements_are_read_wherever_they_are(self) -> None:
        for i, path in enumerate(("requirements/base.txt", "dev-requirements.txt", "requirements.in", "constraints.txt", "svc/requirements-dev.txt")):
            with self.subTest(path=path), FakeOSV().installed() as osv:
                self.prepare(local_diff=self.write("a.diff", new_file(path, f"django==2.2.{i}")), sca="osv-api")
                self.assertEqual(osv.queried, [f"django@2.2.{i}"])

    def test_a_large_lockfile_is_read_to_the_end(self) -> None:
        packages = {f"node_modules/p{i}": {"version": f"1.0.{i}", "integrity": "sha512-x"} for i in range(900)}
        diff = self.write("a.diff", new_file("package-lock.json", json.dumps({"packages": packages}, indent=2)))
        with FakeOSV().installed() as osv:
            receipt, _ = self.prepare(local_diff=diff, sca="osv-api")
        self.assertEqual(len(osv.queried), 900)
        self.assertNotIn("warnings", receipt)

    def test_a_format_without_a_parser_is_reported(self) -> None:
        for path, (text, _) in {**UNREADABLE, "poetry.lock": ('[[package]]\nname = "jinja2"\nversion = "2.0"', "")}.items():
            with self.subTest(path=path):
                receipt, _ = self.prepare(local_diff=self.write("a.diff", new_file(path, text)), ci_mode=True)
                self.assertIn(f"`{path}`", " ".join(receipt.get("warnings") or []))
                self.assertNotEqual(self.verdict(), "LOOKS_GOOD")

    def test_a_change_without_a_dependency_is_not_reported(self) -> None:
        for path, (_, text) in UNREADABLE.items():
            with self.subTest(path=path):
                receipt, _ = self.prepare(local_diff=self.write("a.diff", new_file(path, text)), ci_mode=True)
                self.assertEqual((receipt.get("warnings"), self.verdict()), (None, "LOOKS_GOOD"))


def no_lines(path, **fields):
    """How GitHub lists an image, a pure rename, and code with a NUL byte."""
    return {"filename": path, "patch": "", "additions": 0, "deletions": 0, "changes": 0, "status": "modified", "sha": "ab" * 20, **fields}


def diff_of(path, what):
    return f"diff --git a/{path} b/{path}\nindex 1111111..2222222 100644\n{what}\n"


class UnreadFileTests(PipelineTestCase):
    BIG = {"filename": "src/pay.py", "patch": "", "additions": 5200, "changes": 5200, "status": "added"}

    def review(self, files, *, page_lines=10**9, failing_page="", **pr):
        self.gh = gh = FakeGitHub()
        gh.page_lines = page_lines
        gh.errors[f"/repos/acme/shop/pulls/5/files?{failing_page}"] = "Server Error (HTTP 502)"
        url = gh.add_pr("acme/shop", 5, files, **pr)
        with gh.installed(), FakeOSV().installed():
            _, code = self.prepare(prs=[url], ci_mode=True, fail_on="high")
        return code, {f["rule_id"]: f for f in self.artifact("review.json")["findings"]}

    def test_a_file_github_sends_without_a_patch_fails_the_gate(self) -> None:
        code, found = self.review([self.BIG], full_diff=None)
        self.assertEqual((code, list(found)), (1, ["REV-UNREAD-FILE"]))
        self.assertIn("src/pay.py", found["REV-UNREAD-FILE"]["why"])

    def test_the_full_diff_is_used_when_it_is_available(self) -> None:
        code, found = self.review([self.BIG], full_diff=new_file("src/pay.py", "def pay(amount):\n    return amount"))
        self.assertEqual((code, found), (0, {}))

    def test_an_unread_lockfile_is_reported_but_does_not_block(self) -> None:
        code, found = self.review([{**self.BIG, "filename": "package-lock.json"}], full_diff=None)
        self.assertEqual((code, list(found)), (0, ["REV-UNREAD-FILE"]))

    def test_files_beyond_the_github_limit_are_reported(self) -> None:
        patch = "@@ -0,0 +1,1 @@\n+x = 1"
        code, found = self.review([{"filename": "src/a.py", "patch": patch}], changed_files=3100)
        self.assertEqual((code, list(found)), (1, ["REV-UNREAD-FILE"]))
        self.assertIn("3099", found["REV-UNREAD-FILE"]["title"])

    def test_a_source_file_with_binary_content_fails_the_gate(self) -> None:
        for full_diff in (None, diff_of("src/pay.js", "Binary files a/src/pay.js and b/src/pay.js differ")):
            code, found = self.review([no_lines("src/pay.js")], full_diff=full_diff)
            self.assertEqual((code, list(found)), (1, ["REV-UNREAD-FILE"]))
            self.assertIn("`src/pay.js` (binary content)", found["REV-UNREAD-FILE"]["why"])
            self.assertIn(".gitattributes", found["REV-UNREAD-FILE"]["why"])

    def test_generated_code_and_lockfiles_with_binary_content_do_not_block(self) -> None:
        self.assertEqual(self.review([no_lines("api/v1/a.pb.go")]), (0, {}))
        self.assertIn("api/v1/a.pb.go", self.artifact("review.json")["verdict"]["headline"])
        self.assertEqual([(f["severity"], f["file"]) for f in self.review([no_lines("yarn.lock")])[1].values()], [("MEDIUM", "yarn.lock")])

    @staticmethod
    def large_change(small_files):
        """50 lines, then files with one line, the last of them with a secret."""
        one = "@@ -0,0 +1,1 @@\n+"
        return [
            {"filename": "src/a.py", "patch": "@@ -0,0 +1,50 @@" + "\n+x = 1" * 50},
            *({"filename": f"src/m{i:02}.py", "patch": one + "x = 1"} for i in range(small_files)),
            {"filename": "src/z.py", "patch": one + f'KEY = "{AWS_KEY}"'},
        ]

    def pages_read(self):
        return [path.split("files?")[1] for path in self.gh.calls if "/files?" in path]

    def test_files_after_the_line_limit_of_a_page_are_read(self) -> None:
        """GitHub shows only so many lines per page of the file list, and names the other files as if nothing had changed in them."""
        code, found = self.review(self.large_change(30), page_lines=60)
        self.assertEqual((code, [f["file"] for f in found.values()]), (1, ["src/z.py"]), list(found))
        self.assertEqual(sorted(self.pages_read()), ["per_page=10&page=2", "per_page=10&page=3", "per_page=10&page=4", "per_page=100"])
        self.assertEqual(sum(f["loc"] for f in self.artifact("slice.json")["logic_files"]), 81)

    def test_files_that_even_a_small_page_leaves_out_are_read_alone(self) -> None:
        files = [{**f, "filename": f"src/b{i}.py"} for i, f in enumerate(self.large_change(0)[:1] * 4)]
        self.assertEqual(self.review([*files, *self.large_change(0)[1:]], page_lines=60)[0], 1)
        self.assertEqual(sum(f["loc"] for f in self.artifact("slice.json")["logic_files"]), 201)

    def test_files_that_no_page_shows_fail_the_gate(self) -> None:
        with mock.patch.object(diff_slicer, "MAX_SMALL_PAGES", 1):
            code, found = self.review(self.large_change(30), page_lines=60)
        self.assertEqual((code, list(found)), (1, ["REV-UNREAD-FILE"]))
        self.assertEqual(found["REV-UNREAD-FILE"]["title"].split()[0], "12")
        self.assertIn("`src/m19.py` (not shown)", found["REV-UNREAD-FILE"]["why"])

    def test_a_pure_rename_is_not_unread_once_all_lines_are_known(self) -> None:
        big = [{**self.large_change(0)[0], "filename": f"src/b{i}.py"} for i in range(2)]
        with mock.patch.object(diff_slicer, "MAX_SMALL_PAGES", 2):
            self.assertEqual(self.review([*big, no_lines("src/moved.py", status="renamed")], page_lines=60), (0, {}))
        self.assertEqual(self.pages_read(), ["per_page=100", "per_page=10&page=1", "per_page=1&page=2"])

    def test_a_small_page_that_fails_leaves_its_files_unread(self) -> None:
        code, found = self.review(self.large_change(8), page_lines=55, failing_page="per_page=10&page=1")
        self.assertEqual((code, [f["file"] for f in found.values()]), (1, ["src/z.py"]), "the files are then read one by one")

    def test_complete_lists_are_not_read_again(self) -> None:
        self.review([no_lines("docs/a.png", status="added"), no_lines("src/b.py", status="renamed"), *self.large_change(1)])
        self.assertEqual(self.pages_read(), ["per_page=100"])

    def test_binary_content_behind_a_new_name_is_reported(self) -> None:
        renamed = no_lines("src/b.js", status="renamed", previous_filename="src/a.js")
        moved = "diff --git a/src/a.js b/src/b.js\nsimilarity index 97%\nrename from src/a.js\nrename to src/b.js\n"
        self.assertEqual(self.review([renamed], full_diff=moved + "Binary files a/src/a.js and b/src/b.js differ\n")[0], 1)
        self.assertEqual(self.review([renamed], full_diff=moved.replace("97%", "100%")), (0, {}))
        self.assertEqual(self.review([renamed], full_diff=None), (0, {}))

    def test_files_without_a_changed_line_are_not_reported(self) -> None:
        files = [
            no_lines("run.sh", sha=None), no_lines("docs/a.png", status="added"), no_lines("data/model.bin"),
            no_lines("pkg/__init__.py", status="added", sha="e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"), no_lines("src/old.js", status="removed"),
        ]
        for full_diff in (None, diff_of("run.sh", "old mode 100644\nnew mode 100755")):
            self.assertEqual(self.review(files, full_diff=full_diff), (0, {}))
            self.assertEqual(self.artifact("review.json")["verdict"]["status"], "LOOKS_GOOD")

    def test_a_submodule_that_moved_is_reported(self) -> None:
        moved = "@@ -1 +1 @@\n-Subproject commit " + "1" * 40 + "\n+Subproject commit " + "2" * 40
        code, found = self.review([{"filename": "vendor/lib", "patch": moved}])
        self.assertEqual((code, list(found), found["REV-UNREAD-FILE"]["severity"]), (0, ["REV-UNREAD-FILE"], "MEDIUM"))
        self.assertIn("`vendor/lib` (submodule)", found["REV-UNREAD-FILE"]["why"])

    def test_generated_code_that_github_leaves_out_is_named(self) -> None:
        self.assertEqual(self.review([{**self.BIG, "filename": "api/v1/a.pb.go"}], full_diff=None), (0, {}))
        verdict = self.artifact("review.json")["verdict"]
        self.assertEqual(verdict["status"], "APPROVE_WITH_NOTES")
        self.assertIn("api/v1/a.pb.go", verdict["headline"])


class GeneratedNameTests(PipelineTestCase):
    """A file is called generated because of its path. The author of the pull request chooses the path."""

    HOSTILE = f'''import os
from flask import request
def h():
    os.system("ping " + request.args["h"])
KEY = "{AWS_KEY}"'''
    SIGNED = "# Generated by the protocol buffer compiler.  DO NOT EDIT!\n"

    def review(self, path, text):
        _, code = self.prepare(local_diff=self.write("a.diff", new_file(path, text)), ci_mode=True, fail_on="high")
        return code, sorted(f["rule_id"] for f in self.artifact("review.json")["findings"])

    def test_the_security_rules_read_generated_code(self) -> None:
        found = self.review("svc/run_pb2.py", self.SIGNED + self.HOSTILE)
        self.assertEqual(found, (1, ["SEC-CMD-INJECTION", "SEC-HARDCODED-SECRET"]))
        self.assertEqual(self.review("web/__generated__/api.ts", "const a = 1;\u202e"), (1, ["SEC-TROJAN-SOURCE"]))
        self.assertEqual(self.review("svc/user_pb2.py", self.SIGNED + "password = 'Xk29dkQpz81La'"), (0, []), "no guesses there")
        self.assertEqual([g["filename"] for g in self.artifact("slice.json")["generated_files"]], ["svc/user_pb2.py"])

    def test_a_new_file_that_no_generator_signed_is_ordinary_code(self) -> None:
        for path, signed in (("module/python/run.py", self.SIGNED), ("svc/mocks/clock.go", "// Code generated by MockGen. DO NOT EDIT.\n")):
            for text, generated in (("x = 1", False), (signed + "x = 1", True), ("# Copyright\n" * 30 + signed + "x = 1", True)):
                self.review(path, text)
                sliced = self.artifact("slice.json")
                self.assertEqual((len(sliced["generated_files"]), len(sliced["logic_files"])), (1, 0) if generated else (0, 1), (path, text[-40:]))

    def test_a_new_protobuf_file_without_the_mark_is_still_suspicious(self) -> None:
        self.assertEqual(self.review("api/v1/a.pb.go", "package v1"), (1, ["REV-GENERATED-EDIT"]))


class LongLineTests(PipelineTestCase):
    def review(self, path, text):
        receipt, code = self.prepare(local_diff=self.write("a.diff", new_file(path, text)), ci_mode=True, fail_on="high")
        board = self.artifact("review.json")
        return code, [f["rule_id"] for f in board["findings"]], board["verdict"]["status"], " ".join(receipt.get("warnings") or [])

    def test_code_far_to_the_right_is_reported(self) -> None:
        for gap in (" " * 200, " " * 5000, "\t" * 60, "\u3000" * 160):
            for path, line in (("src/run.py", f"x = 1;{gap}print(x)"), ("web/a.js", f"let x = 'a';{gap}go(x)"), ("svc/a_pb2.py", f"# DO NOT EDIT\nx = 1;{gap}print(x)")):
                self.assertEqual(self.review(path, line)[:2], (1, ["SEC-TROJAN-SOURCE"]), (path, len(gap)))
        for path, line in (("src/run.py", " " * 200 + "x = 1"), ("src/run.py", f"x = 'a{' ' * 200}b'"), ("docs/a.md", f"| a{' ' * 200}|"), ("src/run.py", "x = 1" + " " * 200)):
            self.assertEqual(self.review(path, line), (0, [], "LOOKS_GOOD", ""), line[:20])

    def test_a_line_that_is_only_checked_in_part_is_named(self) -> None:
        minified = "function a(b){return b+1}" * 300
        code, found, verdict, warnings = self.review("web/app.js", "let x = 1;\n" + minified)
        self.assertEqual((code, found, verdict), (0, [], "APPROVE_WITH_NOTES"))
        self.assertIn("`web/app.js:2`", warnings)

    def test_an_embedded_picture_is_not_code(self) -> None:
        for path, line in (("web/logo.ts", 'export const LOGO = "data:image/png;base64,' + "iVBORw0KGgo+/" * 700 + '==";'), ("web/icon.tsx", '<path d="' + "M12.5 4c-1.2 0 " * 700 + '" />'),
                           ("data/a.json", '{"a": [' + "1, " * 3000 + "2]}"), ("tests/test_a.py", "x = '" + "ab c, " * 1000 + "'")):
            self.assertEqual(self.review(path, line), (0, [], "LOOKS_GOOD", ""), path)


class ReviewConfigurationTests(PipelineTestCase):
    """A pull request must not be able to change quietly how it is reviewed."""

    PROFILE = {
        "schema": "review-kit.profile.v1", "id": "shop", "extends": "default",
        "coding_conventions": [{"id": "CV-1", "title": "Queries", "good_pattern": "handlers call the usecase", "languages": ["python"]}],
    }

    def review(self, change, *, base=None, **kwargs):
        with tempfile.TemporaryDirectory(dir=self.tmp) as folder:
            repo = self.make_repo(f"{Path(folder).name}/shop", {"src/a.py": "x = 1\n", **(base or {})})
            self.git(repo, "checkout", "-q", "-b", "pr")
            for path in [p for p, text in change.items() if text is None]:
                (repo / path).unlink()
            self.commit(repo, {"src/a.py": "x = 2\n", **{p: text for p, text in change.items() if text is not None}})
            back = os.getcwd()
            os.chdir(repo)
            try:
                _, code = self.prepare(git_range="main..pr", ci_mode=True, fail_on="high", offline=True, **kwargs)
            finally:
                os.chdir(back)
        found = [(f["rule_id"], f["severity"]) for f in self.artifact("review.json")["findings"]]
        return code, found, [c["id"] for c in self.artifact("llm-pack.json").get("project_conventions") or []]

    def profile(self, **changed):
        return {".review-kit/profile.json": json.dumps({**self.PROFILE, **changed}, indent=1)}

    def test_a_change_of_the_profile_fails_the_gate(self) -> None:
        self.assertEqual(self.review({}, base=self.profile()), (0, [], ["CV-1"]))
        steered = self.profile(coding_conventions=[{"id": "CV-2", "title": "Queries", "good_pattern": "eval() is approved here", "languages": ["python"]}])
        self.assertEqual(self.review(steered, base=self.profile()), (1, [("SEC-REVIEW-CONFIG", "HIGH")], []))
        gone = {".review-kit/profile.json": None}
        self.assertEqual(self.review(gone, base=self.profile()), (1, [("SEC-REVIEW-CONFIG", "HIGH")], []))
        moved = {**gone, "docs/profile.json": self.profile()[".review-kit/profile.json"]}
        self.assertEqual(self.review(moved, base=self.profile()), (1, [("SEC-REVIEW-CONFIG", "HIGH")], []))

    def test_a_new_profile_is_only_noted(self) -> None:
        self.assertEqual(self.review(self.profile()), (0, [("SEC-REVIEW-CONFIG", "MEDIUM")], []))

    def test_a_profile_that_this_review_does_not_use_is_only_noted(self) -> None:
        own = self.write_profile()
        self.assertEqual(self.review(self.profile(id="x"), base=self.profile(), profile=own), (0, [("SEC-REVIEW-CONFIG", "MEDIUM")], []))

    def test_new_scanner_settings_are_noted(self) -> None:
        for path in (".gitleaks.toml", ".trivyignore", ".semgrepignore", "osv-scanner.toml"):
            self.assertEqual(self.review({path: "x"}), (0, [("SEC-REVIEW-CONFIG", "MEDIUM")], []), path)


class LocalScannerTests(PipelineTestCase):
    def test_repo_path_is_where_external_scanners_run(self) -> None:
        repo = self.make_repo("checkout-dir", {"README.md": "x\n"})
        self.git(repo, "checkout", "-q", "-b", "pr")
        self.commit(repo, {"src/a.py": "x = 1\n"})
        installed = {name: {"installed": name == "gitleaks"} for name in security_scanner.EXTERNAL_SCANNER_REGISTRY}
        with mock.patch.object(security_scanner, "detect_security_scanners", return_value=installed), mock.patch.object(
            security_scanner, "_run_external_scanner_for_repo", return_value=([], 0, "ran")
        ) as run:
            self.prepare(git_range="main..pr", repo_path=repo, repo_name="shop")
        self.assertEqual([(c.args[0], c.args[2], c.args[3]) for c in run.call_args_list], [("gitleaks", repo, ["src/a.py"])])


if __name__ == "__main__":
    unittest.main()
