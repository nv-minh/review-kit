#!/usr/bin/env python3
"""Tests for `core.onboard_scanner` edge detection, remote parsing and scan safety."""

from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

KIT_ROOT = Path(__file__).resolve().parent.parent
if str(KIT_ROOT) not in sys.path:
    sys.path.insert(0, str(KIT_ROOT))

from core import onboard_scanner as ob  # noqa: E402


def _repo(name, github="", **kw):
    base = {
        "name": name,
        "github": github or f"acme/{name}",
        "role_guess": "backend",
        "manifests": {},
        "service_dirs": [],
        "has_proto": False,
    }
    base.update(kw)
    return base


def _edges(scans):
    edges, _ = ob._detect_deterministic_edges(scans)
    return {(e["from"], e["to"], e["kind"]) for e in edges}


class EdgeMatchingTests(unittest.TestCase):
    def test_go_require_of_a_longer_repo_name_is_not_an_edge(self):
        web = _repo("web", manifests={"go_mods": [{"file": "web/go.mod", "module": "github.com/acme/web", "requires": ["github.com/acme/api-client"]}]})
        api = _repo("api")
        self.assertEqual(_edges([web, api]), set())

    def test_go_require_of_the_exact_repo_is_an_edge(self):
        web = _repo("web", manifests={"go_mods": [{"file": "web/go.mod", "module": "github.com/acme/web", "requires": ["github.com/acme/api/v2"]}]})
        api = _repo("api")
        self.assertEqual(_edges([web, api]), {("web", "api", "package_dep")})

    def test_package_json_git_dep_matches_on_slug_boundary_only(self):
        def web(version):
            return _repo("web", manifests={"package_jsons": [{"file": "web/package.json", "name": "web", "key_deps": {"lib": version}}]})

        api = _repo("api")
        self.assertEqual(_edges([web("github:acme/api-client#v1"), api]), set())
        self.assertEqual(_edges([web("github:acme/api.js#v1"), api]), set())
        self.assertEqual(_edges([web("github:acme/api#v1"), api]), {("web", "api", "package_dep")})
        self.assertEqual(_edges([web("git+https://github.com/acme/api.git#v1"), api]), {("web", "api", "package_dep")})

    def test_python_git_ref_matches_on_slug_boundary_only(self):
        def svc(ref):
            return _repo("svc", manifests={"python_manifests": [{"file": "svc/pyproject.toml", "git_refs": [ref]}]})

        api = _repo("api")
        self.assertEqual(_edges([svc("git+https://github.com/acme/api-client.git"), api]), set())
        self.assertEqual(_edges([svc("git+https://github.com/acme/api.git@v1"), api]), {("svc", "api", "package_dep")})

    def test_infra_reference_to_docker_io_is_not_a_docker_repo_edge(self):
        infra = _repo("platform", role_guess="infra", has_helm=True, _infra_text_samples=[("platform/values.yaml", "image: docker.io/library/nginx:1.25\n")])
        docker = _repo("docker")
        self.assertEqual(_edges([infra, docker]), set())

    def test_infra_reference_to_service_image_is_an_edge(self):
        infra = _repo("platform", role_guess="infra", has_helm=True, _infra_text_samples=[("platform/values.yaml", "image: registry.example/acme/api:1.2\n")])
        api = _repo("api")
        self.assertEqual(_edges([infra, api]), {("platform", "api", "deploy_helm")})


class RemoteParsingTests(unittest.TestCase):
    def _m(self, url):
        m = ob.GH_REMOTE_RE.search(url)
        return (m.group(1), m.group(2)) if m else None

    def test_plain_forms(self):
        self.assertEqual(self._m("git@github.com:acme/api.git"), ("acme", "api"))
        self.assertEqual(self._m("https://github.com/acme/api"), ("acme", "api"))

    def test_ssh_host_alias(self):
        self.assertEqual(self._m("git@github-work:acme/api.git"), ("acme", "api"))
        self.assertEqual(self._m("git@github-mvn-minhngo-hn:acme/api"), ("acme", "api"))

    def test_ssh_url_and_https_with_user(self):
        self.assertEqual(self._m("ssh://git@github.com/acme/api.git"), ("acme", "api"))
        self.assertEqual(self._m("https://x-access-token@github.com/acme/api.git"), ("acme", "api"))

    def test_other_hosts_are_not_github(self):
        self.assertIsNone(self._m("git@gitlab.com:acme/api.git"))

    def test_default_branch_keeps_slashes(self):
        self.assertEqual(ob._parse_default_branch("origin/main\n"), "main")
        self.assertEqual(ob._parse_default_branch("origin/release/2024\n"), "release/2024")
        self.assertEqual(ob._parse_default_branch(""), "main")


class ScanSafetyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="rk-onboard-test-")).resolve()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.ws = self.tmp / "ws"
        self.repo = self.ws / "app"
        self.repo.mkdir(parents=True)
        (self.repo / ".git").mkdir()

    def test_symlink_escaping_the_repo_is_never_read(self):
        outside = self.tmp / "outside"
        outside.mkdir()
        (outside / "secret.yml").write_text("aws_secret_access_key = SUPERSECRET123\n", encoding="utf-8")
        os.symlink(outside / "secret.yml", self.repo / "codegen.yml")
        os.symlink(outside, self.repo / "linked-dir")
        scan = ob._scan_single_repo(self.repo, self.ws)
        self.assertNotIn("SUPERSECRET123", json.dumps(scan, default=str))
        self.assertEqual(scan["manifests"]["codegen_snippets"], [])

    def test_symlink_inside_the_repo_is_still_allowed(self):
        (self.repo / "real.yml").write_text("generates: {}\n", encoding="utf-8")
        os.symlink(self.repo / "real.yml", self.repo / "codegen.yml")
        scan = ob._scan_single_repo(self.repo, self.ws)
        self.assertEqual([c["file"] for c in scan["manifests"]["codegen_snippets"]], ["app/codegen.yml"])

    def test_binary_assets_do_not_consume_the_file_cap(self):
        for i in range(30):
            (self.repo / f"a{i:02d}.png").write_bytes(b"\x89PNG\r\n")
        (self.repo / "go.mod").write_text("module github.com/acme/app\n\ngo 1.22\n", encoding="utf-8")
        scan = ob._scan_single_repo(self.repo, self.ws, max_files=5)
        self.assertIn("go", scan["languages"])


if __name__ == "__main__":
    unittest.main()
