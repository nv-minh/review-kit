#!/usr/bin/env python3
"""What Review Kit could not check must be visible: it may never end in a clean verdict or a green gate."""

from __future__ import annotations

import json
import os
import unittest
import urllib.error
from unittest import mock

from pipeline_support import FakeGitHub, FakeOSV, PipelineTestCase, new_file

from core import security_scanner  # noqa: E402  (pipeline_support puts the repo on sys.path)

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

    def test_a_large_lockfile_is_read_to_the_end(self) -> None:
        packages = {f"node_modules/p{i}": {"version": f"1.0.{i}", "integrity": "sha512-x"} for i in range(900)}
        diff = self.write("a.diff", new_file("package-lock.json", json.dumps({"packages": packages}, indent=2)))
        with FakeOSV().installed() as osv:
            receipt, _ = self.prepare(local_diff=diff, sca="osv-api")
        self.assertEqual(len(osv.queried), 900)
        self.assertNotIn("warnings", receipt)

    def test_a_lockfile_format_without_a_parser_is_reported(self) -> None:
        diff = self.write("a.diff", new_file("poetry.lock", '[[package]]\nname = "jinja2"\nversion = "2.0"'))
        receipt, _ = self.prepare(local_diff=diff, ci_mode=True)
        self.assertIn("poetry.lock", " ".join(receipt["warnings"]))
        self.assertNotEqual(self.verdict(), "LOOKS_GOOD")


class UnreadFileTests(PipelineTestCase):
    BIG = {"filename": "src/pay.py", "patch": "", "additions": 5200, "changes": 5200, "status": "added"}

    def review(self, files, **pr):
        gh = FakeGitHub()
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

    def test_renames_binaries_and_generated_code_are_not_reported(self) -> None:
        rename = {"filename": "src/b.py", "patch": "", "additions": 0, "deletions": 0, "status": "renamed"}
        self.assertEqual(self.review([rename, {**self.BIG, "filename": "api/v1/a.pb.go"}], full_diff=None), (0, {}))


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
