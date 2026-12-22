#!/usr/bin/env python3
"""Diff-scoped SCA: dependency extraction, OSV batching, caching and severity mapping (no network)."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

import security_test_support as sup
from core import sca_checker, security_scanner


def lock_slice(filename, lines, repo="api"):
    return {
        "logic_files": [],
        "lockfile_security_diffs": [
            {"pr_id": f"{repo}#1", "repo": repo, "filename": filename, "added_lines": [{"line": i + 1, "text": t} for i, t in enumerate(lines)]}
        ],
    }


def dep_map(deps):
    return {(d["name"], d["version"]): d for d in deps}


class FakeOsv:
    """Records queries; `vulns` maps (name, version) -> list of vuln ids; `details` maps id -> detail."""

    def __init__(self, vulns=None, details=None, short=False):
        self.vulns = vulns or {}
        self.details = details or {}
        self.short = short
        self.queries = []
        self.detail_calls = []

    def __call__(self, url, payload=None, timeout=8.0):
        if payload is None:
            vid = url.rsplit("/", 1)[-1]
            self.detail_calls.append(vid)
            return self.details.get(vid, {"id": vid})
        qs = payload["queries"]
        self.queries.extend((q["package"]["name"], q["version"]) for q in qs)
        results = [{"vulns": [{"id": v} for v in self.vulns.get((q["package"]["name"], q["version"]), [])]} if self.vulns.get((q["package"]["name"], q["version"])) else {} for q in qs]
        if self.short:
            results = results[:1]
        return {"results": results}


class LockfileParsingTests(unittest.TestCase):
    def test_yarn_v1_bump_with_unchanged_header_uses_resolved_url(self):
        s = lock_slice("yarn.lock", ['  version "4.17.21"', '  resolved "https://registry.yarnpkg.com/lodash/-/lodash-4.17.21.tgz#abc"', '  integrity sha512-x'])
        deps = dep_map(sca_checker.extract_all_added_dependencies(s))
        self.assertIn(("lodash", "4.17.21"), deps)

    def test_yarn_v1_scoped_package(self):
        s = lock_slice("yarn.lock", ['  resolved "https://registry.yarnpkg.com/@babel/core/-/core-7.24.0.tgz#abc"'])
        self.assertIn(("@babel/core", "7.24.0"), dep_map(sca_checker.extract_all_added_dependencies(s)))

    def test_yarn_v1_header_and_version_in_diff(self):
        s = lock_slice("yarn.lock", ['lodash@^4.17.20, lodash@^4.17.21:', '  version "4.17.21"'])
        self.assertIn(("lodash", "4.17.21"), dep_map(sca_checker.extract_all_added_dependencies(s)))

    def test_yarn_berry_resolution_and_version(self):
        s = lock_slice("yarn.lock", ['"lodash@npm:^4.17.21":', "  version: 4.17.21", '  resolution: "lodash@npm:4.17.21"'])
        self.assertIn(("lodash", "4.17.21"), dep_map(sca_checker.extract_all_added_dependencies(s)))
        s = lock_slice("yarn.lock", ['  resolution: "@scope/pkg@npm:1.2.3"'])
        self.assertIn(("@scope/pkg", "1.2.3"), dep_map(sca_checker.extract_all_added_dependencies(s)))

    def test_package_lock_bump_without_package_header(self):
        s = lock_slice("package-lock.json", ['      "version": "4.17.21",', '      "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",'])
        self.assertIn(("lodash", "4.17.21"), dep_map(sca_checker.extract_all_added_dependencies(s)))

    def test_package_lock_with_header_still_works(self):
        s = lock_slice("package-lock.json", ['    "node_modules/@scope/pkg": {', '      "version": "1.0.0",'])
        self.assertIn(("@scope/pkg", "1.0.0"), dep_map(sca_checker.extract_all_added_dependencies(s)))

    def test_pnpm_unscoped_and_scoped_and_peer_suffix(self):
        s = lock_slice(
            "pnpm-lock.yaml",
            ["  lodash@4.17.21:", "  /express@4.18.2:", "  '@scope/pkg@1.2.3':", "  /react-dom@18.2.0(react@18.2.0):", "  /left-pad/1.3.0:"],
        )
        deps = dep_map(sca_checker.extract_all_added_dependencies(s))
        for key in (("lodash", "4.17.21"), ("express", "4.18.2"), ("@scope/pkg", "1.2.3"), ("react-dom", "18.2.0"), ("left-pad", "1.3.0")):
            self.assertIn(key, deps)


class PinningTests(unittest.TestCase):
    def deps_for(self, filename, lines):
        sliced = sup.make_slice({filename: lines})
        return dep_map(sca_checker.extract_all_added_dependencies(sliced))

    def test_npm_ranges_are_not_exact_pins(self):
        deps = self.deps_for("package.json", ['  "dependencies": {', '    "lodash": "^4.17.20",', '    "express": "4.18.2",', '    "left-pad": ">=1.0.0"', "  }"])
        self.assertFalse(deps[("lodash", "4.17.20")]["pinned"])
        self.assertTrue(deps[("express", "4.18.2")]["pinned"])
        self.assertFalse(deps[("left-pad", "1.0.0")]["pinned"])

    def test_python_specifiers(self):
        deps = self.deps_for("requirements.txt", ["requests==2.0.0", "flask>=2.0.0", "django~=4.0.0"])
        self.assertTrue(deps[("requests", "2.0.0")]["pinned"])
        self.assertFalse(deps[("flask", "2.0.0")]["pinned"])
        self.assertFalse(deps[("django", "4.0.0")]["pinned"])

    def test_range_findings_are_not_proven(self):
        sliced = sup.make_slice({"package.json": ['  "dependencies": {', '    "lodash": "^4.17.20",', '    "express": "4.18.2"', "  }"]})
        osv = FakeOsv(vulns={("lodash", "4.17.20"): ["GHSA-1"], ("express", "4.18.2"): ["GHSA-2"]}, details={"GHSA-1": {"id": "GHSA-1", "database_specific": {"severity": "HIGH"}}, "GHSA-2": {"id": "GHSA-2", "database_specific": {"severity": "HIGH"}}})
        with tempfile.TemporaryDirectory() as td:
            res = sca_checker.run_diff_sca(sliced, http_fn=osv, cache_path=Path(td) / "c.json")
        by = {f["title"].split("`")[1]: f for f in res["findings"]}
        self.assertEqual(by["express@4.18.2"]["verification_status"], "PROVEN")
        self.assertEqual(by["lodash@4.17.20"]["verification_status"], "LIKELY")
        self.assertLess(by["lodash@4.17.20"]["confidence"], by["express@4.18.2"]["confidence"])
        self.assertIn("range", by["lodash@4.17.20"]["why"].lower())


class SeverityTests(unittest.TestCase):
    def sev(self, vector=None, **extra):
        detail = dict(extra)
        if vector is not None:
            detail["severity"] = [{"type": "CVSS_V3", "score": vector}]
        return sca_checker._map_osv_severity(detail)[:2]

    def test_cvss31_critical_vector(self):
        self.assertEqual(self.sev("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), ("CRITICAL", "9.8"))

    def test_cvss30_medium_scope_changed_vector(self):
        self.assertEqual(self.sev("CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"), ("MEDIUM", "6.1"))

    def test_cvss31_low_vector(self):
        self.assertEqual(self.sev("CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N"), ("LOW", "1.8"))

    def test_cvss31_high_with_privileges_scope_changed(self):
        self.assertEqual(self.sev("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H"), ("CRITICAL", "9.9"))

    def test_numeric_score_still_supported(self):
        self.assertEqual(self.sev("7.4"), ("HIGH", "7.4"))

    def test_database_specific_severity_wins(self):
        self.assertEqual(self.sev("CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", database_specific={"severity": "CRITICAL"})[0], "CRITICAL")

    def test_unknown_severity_is_not_defaulted_to_high(self):
        self.assertEqual(self.sev(None)[0], "MEDIUM")
        self.assertEqual(self.sev("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N")[0], "MEDIUM")
        self.assertEqual(self.sev("garbage")[0], "MEDIUM")


class FixedVersionTests(unittest.TestCase):
    def detail(self, *ranges, name="lodash"):
        return {"affected": [{"package": {"name": name}, "ranges": list(ranges)}]}

    def test_commit_hash_is_never_advice(self):
        d = self.detail(
            {"type": "GIT", "events": [{"introduced": "0"}, {"fixed": "0123456789abcdef0123456789abcdef01234567"}]},
            {"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.21"}]},
        )
        self.assertEqual(sca_checker._extract_fixed_version(d, "lodash", "4.17.20"), "4.17.21")

    def test_hash_only_yields_no_version(self):
        d = self.detail({"type": "SEMVER", "events": [{"fixed": "0123456789abcdef0123456789abcdef01234567"}]})
        self.assertEqual(sca_checker._extract_fixed_version(d, "lodash", "1.0.0"), "")

    def test_picks_lowest_fix_above_installed(self):
        d = self.detail({"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.2.3"}, {"introduced": "2.0.0"}, {"fixed": "2.0.5"}]})
        self.assertEqual(sca_checker._extract_fixed_version(d, "lodash", "2.0.1"), "2.0.5")
        self.assertEqual(sca_checker._extract_fixed_version(d, "lodash", "1.0.0"), "1.2.3")

    def test_other_packages_are_ignored(self):
        d = {"affected": [{"package": {"name": "other"}, "ranges": [{"type": "SEMVER", "events": [{"fixed": "9.9.9"}]}]}]}
        self.assertEqual(sca_checker._extract_fixed_version(d, "lodash", "1.0.0"), "")


class OsvCacheTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.cache = Path(self.td.name) / "osv.json"
        self.sliced = sup.make_slice({"requirements.txt": ["requests==2.0.0", "flask==1.0.0"]})

    def tearDown(self):
        self.td.cleanup()

    def test_short_response_is_not_cached_as_clean(self):
        osv = FakeOsv(short=True)
        res = sca_checker.run_diff_sca(self.sliced, http_fn=osv, cache_path=self.cache)
        cached = json.loads(self.cache.read_text())["queries"] if self.cache.exists() else {}
        self.assertEqual(len(cached), 1)
        self.assertEqual(res["status"], "degraded_network")
        self.assertTrue(any("incomplete" in w.lower() for w in res["warnings"]))

    def test_malformed_response_is_not_cached(self):
        res = sca_checker.run_diff_sca(self.sliced, http_fn=lambda *a, **k: {"unexpected": True}, cache_path=self.cache)
        self.assertFalse(self.cache.exists() and json.loads(self.cache.read_text())["queries"])
        self.assertEqual(res["status"], "degraded_network")

    def test_bad_cache_timestamp_does_not_crash(self):
        self.cache.write_text(json.dumps({"queries": {"PyPI|requests|2.0.0": {"ts": "yesterday", "vuln_ids": ["X"]}, "PyPI|flask|1.0.0": {"ts": None, "vuln_ids": "oops"}}, "vulns": {"X": {"ts": [], "detail": {}}}}))
        osv = FakeOsv()
        res = sca_checker.run_diff_sca(self.sliced, http_fn=osv, cache_path=self.cache)
        self.assertEqual(res["status"], "ran")
        self.assertEqual(sorted(osv.queries), [("flask", "1.0.0"), ("requests", "2.0.0")])

    def test_bad_ts_survives_cache_trimming_on_save(self):
        queries = {f"PyPI|p{i}|1.0.0": {"ts": "bad" if i % 2 else 1.0, "vuln_ids": []} for i in range(2100)}
        self.cache.write_text(json.dumps({"queries": queries, "vulns": {}}))
        sca_checker.run_diff_sca(self.sliced, http_fn=FakeOsv(), cache_path=self.cache)
        self.assertLessEqual(len(json.loads(self.cache.read_text())["queries"]), 2000)

    def test_clean_complete_response_is_cached(self):
        sca_checker.run_diff_sca(self.sliced, http_fn=FakeOsv(), cache_path=self.cache)
        self.assertEqual(len(json.loads(self.cache.read_text())["queries"]), 2)


class SilentCapTests(unittest.TestCase):
    def test_dependency_cap_is_reported(self):
        lines = [f"pkg{i}==1.0.{i}" for i in range(sca_checker.MAX_DEPENDENCIES + 5)]
        sliced = sup.make_slice({"requirements.txt": lines})
        osv = FakeOsv()
        with tempfile.TemporaryDirectory() as td:
            res = sca_checker.run_diff_sca(sliced, http_fn=osv, cache_path=Path(td) / "c.json")
        self.assertEqual(res["dependencies_checked"], sca_checker.MAX_DEPENDENCIES)
        self.assertTrue(any("5" in w and "not checked" in w for w in res["warnings"]), res["warnings"])

    def test_all_advisories_for_a_dependency_are_reported(self):
        sliced = sup.make_slice({"requirements.txt": ["requests==2.0.0"]})
        ids = [f"GHSA-{i}" for i in range(5)]
        osv = FakeOsv(vulns={("requests", "2.0.0"): ids}, details={i: {"id": i, "database_specific": {"severity": "HIGH"}} for i in ids})
        with tempfile.TemporaryDirectory() as td:
            res = sca_checker.run_diff_sca(sliced, http_fn=osv, cache_path=Path(td) / "c.json")
        self.assertEqual(len(res["findings"]), 5)

    def test_advisory_overflow_is_warned(self):
        sliced = sup.make_slice({"requirements.txt": ["requests==2.0.0"]})
        n = sca_checker.MAX_ADVISORIES_PER_DEP + 3
        ids = [f"GHSA-{i}" for i in range(n)]
        osv = FakeOsv(vulns={("requests", "2.0.0"): ids})
        with tempfile.TemporaryDirectory() as td:
            res = sca_checker.run_diff_sca(sliced, http_fn=osv, cache_path=Path(td) / "c.json")
        self.assertEqual(len(res["findings"]), sca_checker.MAX_ADVISORIES_PER_DEP)
        self.assertTrue(any("3 more advisor" in w for w in res["warnings"]), res["warnings"])


class PrivatePackageTests(unittest.TestCase):
    def test_owner_derived_prefixes_cover_unscoped_internal_names(self):
        sliced = sup.make_slice({"requirements.txt": ["acme-internal-billing==1.0.0", "acme_private_sdk==2.0.0", "requests==2.0.0"]})
        rules = dict(sup.RULES)
        rules["owner"] = "acme"
        osv = FakeOsv()
        with sup.throwaway_state():
            res = security_scanner.run_security_scan(sliced, rules, scanners="none", sca="auto", sca_http_fn=osv)
        sent = [name for name, _ in osv.queries]
        self.assertEqual(sent, ["requests"])
        self.assertEqual(next(s for s in res["scanner_status"] if s["scanner"] == "osv-api")["private_skipped"], 2)

    def test_generic_internal_markers_are_private(self):
        for name in ("billing-internal", "internal-billing", "corp-sdk-private", "@org/internal-tools"):
            with self.subTest(name=name):
                self.assertTrue(sca_checker._is_private_package({"name": name, "ecosystem": "npm"}, ()))
        self.assertFalse(sca_checker._is_private_package({"name": "requests", "ecosystem": "PyPI"}, ()))

    def test_glob_prefixes_and_goprivate(self):
        self.assertTrue(sca_checker._is_private_package({"name": "acme-billing", "ecosystem": "PyPI"}, ("acme-*",)))
        import os
        from unittest import mock

        with mock.patch.dict(os.environ, {"GOPRIVATE": "git.acme.io/*,example.com/priv"}):
            self.assertTrue(sca_checker._is_private_package({"name": "git.acme.io/team/lib", "ecosystem": "Go"}, ()))
            self.assertTrue(sca_checker._is_private_package({"name": "example.com/priv/x", "ecosystem": "Go"}, ()))
            self.assertFalse(sca_checker._is_private_package({"name": "github.com/pkg/errors", "ecosystem": "Go"}, ()))


class AdvisoryTests(unittest.TestCase):
    def scan(self, details, fail=()):
        class Osv(FakeOsv):
            def __call__(self, url, payload=None, timeout=8.0):
                if payload is None and url.rsplit("/", 1)[-1] in fail:
                    raise OSError("timed out")
                return super().__call__(url, payload, timeout)

        osv = Osv(vulns={("requests", "2.0.0"): list(details)}, details={k: {"id": k, **v} for k, v in details.items()})
        with tempfile.TemporaryDirectory() as td:
            return sca_checker.run_diff_sca(sup.make_slice({"requirements.txt": ["requests==2.0.0"]}), http_fn=osv, cache_path=Path(td) / "c.json")

    def test_a_malicious_package_is_a_blocker(self):
        res = self.scan({"MAL-2025-1": {"summary": "Malicious code in requests"}})
        self.assertEqual([(f["severity"], f["advisory"]) for f in res["findings"]], [("BLOCKER", "MAL-2025-1")])
        self.assertIn("Remove", res["findings"][0]["action"])

    def test_one_vulnerability_published_under_two_ids_is_one_finding(self):
        res = self.scan({
            "PYSEC-2024-1": {"aliases": ["CVE-2024-1", "GHSA-aaaa"]},
            "GHSA-aaaa": {"aliases": ["CVE-2024-1"], "database_specific": {"severity": "HIGH"}},
            "GHSA-bbbb": {"aliases": ["CVE-2024-2"], "database_specific": {"severity": "LOW"}},
        })
        self.assertEqual([(f["severity"], f["advisory"]) for f in res["findings"]], [("HIGH", "GHSA-aaaa"), ("LOW", "GHSA-bbbb")])

    def test_a_failed_advisory_lookup_is_reported(self):
        res = self.scan({"GHSA-aaaa": {}}, fail=("GHSA-aaaa",))
        self.assertEqual(len(res["findings"]), 1)
        self.assertIn("GHSA-aaaa", " ".join(res["warnings"]))


class DedupTests(unittest.TestCase):
    def test_distinct_dependencies_are_not_merged(self):
        lines = ["    " + f'"pkg{i}": "1.0.{i}",' for i in range(5)]
        sliced = sup.make_slice({"package.json": ['  "dependencies": {', *lines, "  }"]})
        osv = FakeOsv(vulns={(f"pkg{i}", f"1.0.{i}"): ["GHSA-x"] for i in range(5)}, details={"GHSA-x": {"id": "GHSA-x", "database_specific": {"severity": "HIGH"}}})
        rules = dict(sup.RULES)
        with sup.throwaway_state():
            res = security_scanner.run_security_scan(sliced, rules, scanners="none", sca="auto", sca_http_fn=osv)
        self.assertEqual(len([f for f in res["findings"] if f["rule_id"] == "SEC-DEP-VULN"]), 5)

    def test_same_dependency_same_advisory_still_deduplicates(self):
        f = {"repo": "a", "file": "package.json", "line": 3, "cwe": "CWE-1", "rule_id": "SEC-DEP-VULN", "severity": "HIGH", "scanner": "osv", "dependency": "npm|x|1", "advisory": "G-1"}
        out = security_scanner._deduplicate_security_findings([dict(f), dict(f, scanner="osv-scanner")])
        self.assertEqual(len(out), 1)


if __name__ == "__main__":
    unittest.main()
