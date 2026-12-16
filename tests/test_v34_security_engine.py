#!/usr/bin/env python3
"""Unit & integration tests for Review Kit v3.4 Layered Hybrid Security Architecture.

Covers:
  1. CWE/OWASP catalog enrichment & GitHub SARIF 2.1.0 `security-severity` + `external/cwe/cwe-*` export
  2. Universal SARIF 2.1.0 ingestion with strict diff-scoping & cross-scanner CWE deduplication
  3. Diff-scoped SCA manifest/lockfile parsing + mocked OSV.dev batch query + cache + offline bypass
  4. Optional external scanner adapter detection, read-only command safety & graceful degradation
  5. `llm-pack` `security_surface` scoring & adaptive `rk-sec` routing (0 extra tokens on clean UI PRs)
  6. Cockpit HTML rendering (CWE/OWASP pills, Exploit Scenario, Security Layers strip) + Monthly Audit CWE stats
  7. `rk doctor` `security_scanners` discovery output
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

KIT_ROOT = Path(__file__).resolve().parent.parent
if str(KIT_ROOT) not in sys.path:
    sys.path.insert(0, str(KIT_ROOT))

from core import (  # noqa: E402
    audit_logger,
    audit_report,
    cli,
    context_pack,
    cwe_catalog,
    diff_slicer,
    exporters,
    findings_verifier,
    pipeline_runner,
    probe_runner,
    render_board,
    rk_common as rk,
    sca_checker,
    security_scanner,
)


class SecurityArchitectureV34Tests(unittest.TestCase):
    def setUp(self) -> None:
        self.default_rules = rk.load_rules(profile="default")

    def test_cwe_catalog_and_sarif_security_severity_export(self) -> None:
        diff = (
            "diff --git a/internal/repo/user.go b/internal/repo/user.go\n"
            "new file mode 100644\n--- /dev/null\n+++ b/internal/repo/user.go\n"
            "@@ -0,0 +1,8 @@\n+package repo\n+import \"fmt\"\n+"
            "// QueryUser finds a user.\n"
            "+func QueryUser(email string) string {\n"
            "+\treturn fmt.Sprintf(\"SELECT id FROM users WHERE email = '%s'\", email)\n"
            "+}\n"
        )
        sliced = diff_slicer.slice_diff_texts(
            [({"repo": "api", "number": 1, "id": "api#1", "title": "feat: query"}, diff)],
            self.default_rules,
        )
        probed = probe_runner.run_probes(sliced, self.default_rules, enable_local_repo_grep=False)
        board = findings_verifier.verify_and_assemble(
            slice_data=sliced,
            probe_data=probed,
            rules=self.default_rules,
        )
        sqli = [f for f in board["findings"] if f["rule_id"] == "REV-SQL-INJECTION"]
        self.assertEqual(len(sqli), 1)
        self.assertEqual(sqli[0].get("cwe"), "CWE-89")
        self.assertEqual(sqli[0].get("owasp"), "A03:2021")
        self.assertEqual(sqli[0].get("scanner"), "builtin")

        sarif = exporters.export_sarif(board)
        rules = {r["id"]: r for r in sarif["runs"][0]["tool"]["driver"]["rules"]}
        rprops = rules["REV-SQL-INJECTION"]["properties"]
        self.assertEqual(rprops["security-severity"], "9.8")
        self.assertIn("security", rprops["tags"])
        self.assertIn("external/cwe/cwe-089", rprops["tags"])
        self.assertIn("OWASP-A03:2021", rprops["tags"])
        res_props = sarif["runs"][0]["results"][0]["properties"]
        self.assertEqual(res_props["cwe"], "CWE-89")
        self.assertEqual(res_props["owasp"], "A03:2021")

    def test_sarif_ingestion_diff_scoping_and_cross_scanner_dedup(self) -> None:
        diff = (
            "diff --git a/api/auth.py b/api/auth.py\n"
            "new file mode 100644\n--- /dev/null\n+++ b/api/auth.py\n"
            "@@ -0,0 +1,6 @@\n+import os\n+"
            "def run_export(name: str):\n"
            "+    return os.system(f\"tar -czf out.tgz {name}\")\n"
        )
        sliced = diff_slicer.slice_diff_texts(
            [({"repo": "backend", "number": 7, "id": "backend#7", "title": "feat: export"}, diff)],
            self.default_rules,
        )
        mock_sarif = {
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "Semgrep",
                            "rules": [
                                {
                                    "id": "python.lang.security.audit.os-system",
                                    "shortDescription": {"text": "OS command injection via os.system"},
                                    "properties": {
                                        "security-severity": "9.1",
                                        "tags": ["CWE-78", "OWASP-A03:2021"],
                                    },
                                }
                            ],
                        }
                    },
                    "results": [
                        {
                            # In-diff hit matching built-in SEC-CMD-INJECTION (same CWE-78)
                            "ruleId": "python.lang.security.audit.os-system",
                            "level": "error",
                            "message": {"text": "Untrusted string flows into os.system"},
                            "locations": [
                                {
                                    "physicalLocation": {
                                        "artifactLocation": {"uri": "api/auth.py"},
                                        "region": {"startLine": 3},
                                    }
                                }
                            ],
                        },
                        {
                            # Legacy untouched file -> MUST be filtered out!
                            "ruleId": "python.lang.security.audit.os-system",
                            "level": "error",
                            "message": {"text": "Legacy untouched repo issue"},
                            "locations": [
                                {
                                    "physicalLocation": {
                                        "artifactLocation": {"uri": "legacy/old_worker.py"},
                                        "region": {"startLine": 88},
                                    }
                                }
                            ],
                        },
                    ],
                }
            ],
        }
        with tempfile.TemporaryDirectory() as td:
            sarif_file = Path(td) / "semgrep.sarif"
            sarif_file.write_text(json.dumps(mock_sarif), encoding="utf-8")
            sec_res = security_scanner.run_security_scan(
                sliced,
                self.default_rules,
                sarif_paths=[sarif_file],
                scanners="builtin",
                sca="off",
                offline=True,
            )
            self.assertEqual(sec_res["sarif_out_of_diff_filtered"], 1)
            self.assertEqual(len(sec_res["findings"]), 1)
            self.assertEqual(sec_res["findings"][0]["cwe"], "CWE-78")
            self.assertEqual(sec_res["findings"][0]["scanner"], "semgrep")

            # Verify cross-scanner corroboration & dedup in findings_verifier
            probed = probe_runner.run_probes(sliced, self.default_rules, enable_local_repo_grep=False)
            board = findings_verifier.verify_and_assemble(
                slice_data=sliced,
                probe_data=probed,
                security_data=sec_res,
                rules=self.default_rules,
            )
            cwe78 = [f for f in board["findings"] if f.get("cwe") == "CWE-78"]
            self.assertEqual(len(cwe78), 1)
            self.assertIn("builtin", cwe78[0].get("corroborated_by", []))
            self.assertIn("semgrep", cwe78[0].get("corroborated_by", []))
            self.assertEqual(board["security_posture"]["sarif_out_of_diff_filtered"], 1)

    def test_diff_scoped_sca_parser_osv_batch_cache_and_offline(self) -> None:
        diff = (
            "diff --git a/package.json b/package.json\n"
            "new file mode 100644\n--- /dev/null\n+++ b/package.json\n"
            "@@ -0,0 +1,6 @@\n+{\n+  \"dependencies\": {\n+    \"lodash\": \"^4.17.15\"\n+  }\n+}\n"
            "diff --git a/go.mod b/go.mod\n"
            "new file mode 100644\n--- /dev/null\n+++ b/go.mod\n"
            "@@ -0,0 +1,4 @@\n+module example.com/svc\n+go 1.22\n+require github.com/gin-gonic/gin v1.9.0\n"
            "diff --git a/requirements.txt b/requirements.txt\n"
            "new file mode 100644\n--- /dev/null\n+++ b/requirements.txt\n"
            "@@ -0,0 +1,2 @@\n+requests==2.19.0\n"
        )
        sliced = diff_slicer.slice_diff_texts(
            [({"repo": "poly", "number": 3, "id": "poly#3", "title": "chore: add deps"}, diff)],
            self.default_rules,
        )
        deps = sca_checker.extract_added_dependencies(sliced)
        triples = {(d["ecosystem"], d["name"], d["version"]) for d in deps}
        self.assertIn(("npm", "lodash", "4.17.15"), triples)
        self.assertIn(("Go", "github.com/gin-gonic/gin", "v1.9.0"), triples)
        self.assertIn(("PyPI", "requests", "2.19.0"), triples)

        # Offline bypass skips network cleanly
        off_res = sca_checker.run_diff_sca(sliced, mode="auto", offline=True)
        self.assertEqual(off_res["status"], "skipped_offline")
        self.assertEqual(off_res["findings"], [])

        # Mocked OSV.dev batch + detail query + 24h local cache
        calls = []

        def fake_http(url: str, payload=None, timeout: float = 8.0):
            calls.append(url)
            if url.endswith("/querybatch"):
                res_list = []
                for q in payload["queries"]:
                    if q["package"]["name"] == "lodash":
                        res_list.append({"vulns": [{"id": "GHSA-jf85-cpcp-j695"}]})
                    else:
                        res_list.append({})
                return {"results": res_list}
            if "GHSA-jf85-cpcp-j695" in url:
                return {
                    "id": "GHSA-jf85-cpcp-j695",
                    "aliases": ["CVE-2019-10744"],
                    "summary": "Prototype Pollution in lodash",
                    "database_specific": {"severity": "CRITICAL", "cwe_ids": ["CWE-1321"]},
                    "affected": [
                        {
                            "package": {"name": "lodash"},
                            "ranges": [{"events": [{"introduced": "0"}, {"fixed": "4.17.19"}]}],
                        }
                    ],
                }
            return {}

        with tempfile.TemporaryDirectory() as td:
            cpath = Path(td) / "osv-cache.json"
            res1 = sca_checker.run_diff_sca(sliced, mode="auto", offline=False, cache_path=cpath, http_fn=fake_http)
            self.assertEqual(res1["status"], "ran")
            self.assertEqual(len(res1["findings"]), 1)
            f0 = res1["findings"][0]
            self.assertEqual(f0["rule_id"], "SEC-DEP-VULN")
            self.assertEqual(f0["severity"], "CRITICAL")
            self.assertEqual(f0["cwe"], "CWE-1321")
            self.assertIn("4.17.19", f0["action"])
            self.assertEqual(len(calls), 2)

            # Second run hits cache -> 0 network calls!
            res2 = sca_checker.run_diff_sca(sliced, mode="auto", offline=False, cache_path=cpath, http_fn=fake_http)
            self.assertEqual(len(res2["findings"]), 1)
            self.assertEqual(len(calls), 2)

    def test_security_surface_gates_rk_sec_adaptively(self) -> None:
        # 1. Pure styling/UI component -> 0 security surface triggers -> rk-sec SKIPPED
        clean_ui_diff = (
            "diff --git a/src/components/Badge.tsx b/src/components/Badge.tsx\n"
            "new file mode 100644\n--- /dev/null\n+++ b/src/components/Badge.tsx\n"
            "@@ -0,0 +1,4 @@\n+export function Badge({ label }: { label: string }) {\n"
            "+  return <span className=\"pill\">{label}</span>;\n"
            "+}\n"
        )
        sl_ui = diff_slicer.slice_diff_texts(
            [({"repo": "web", "number": 10, "id": "web#10", "title": "ui: add badge"}, clean_ui_diff)],
            self.default_rules,
        )
        pk_ui = context_pack.build_llm_pack(slice_data=sl_ui, rules=self.default_rules)
        self.assertEqual(pk_ui["security_surface"]["score"], 0)
        self.assertEqual(pk_ui["security_surface"]["triggers"], [])
        self.assertNotIn("rk-sec", pk_ui["routing"]["active_lenses"])
        self.assertIn("rk-sec", pk_ui["routing"]["skipped_lenses"])

        # 2. Auth handler touching L2/L5 + JWT -> security_surface fires -> rk-sec ACTIVATED
        auth_diff = (
            "diff --git a/internal/middleware/authz.go b/internal/middleware/authz.go\n"
            "new file mode 100644\n--- /dev/null\n+++ b/internal/middleware/authz.go\n"
            "@@ -0,0 +1,6 @@\n+package middleware\n+"
            "func RequireTenant(token string, orgID string) bool {\n"
            "+\treturn token != \"\" && orgID != \"\"\n"
            "+}\n"
        )
        sl_auth = diff_slicer.slice_diff_texts(
            [({"repo": "api", "number": 11, "id": "api#11", "title": "feat: add authz"}, auth_diff)],
            self.default_rules,
        )
        pk_auth = context_pack.build_llm_pack(slice_data=sl_auth, rules=self.default_rules)
        self.assertGreater(pk_auth["security_surface"]["score"], 0)
        self.assertIn("L2_AUTH_INFRA", pk_auth["security_surface"]["triggers"])
        self.assertIn("rk-sec", pk_auth["routing"]["active_lenses"])

    def test_cockpit_html_audit_cwe_and_doctor_scanners(self) -> None:
        diff = (
            "diff --git a/server/app.py b/server/app.py\n"
            "new file mode 100644\n--- /dev/null\n+++ b/server/app.py\n"
            "@@ -0,0 +1,5 @@\n+import requests\n+"
            "def proxy(request):\n"
            "+    return requests.get(request.args.get(\"url\"), verify=False, timeout=5)\n"
        )
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            diff_file = td_path / "pr.diff"
            diff_file.write_text(diff, encoding="utf-8")
            run_dir = td_path / "run"
            audit_dir = td_path / "audit"

            with mock.patch.dict(os.environ, {"REVIEW_KIT_AUDIT_LOG": "1"}):
                receipt, code = pipeline_runner.run_prepare_pipeline(
                    out_dir=run_dir,
                    local_diff=diff_file,
                    repo_name="gateway",
                    title="feat: add proxy",
                    no_investigate=True,
                    offline=True,
                    scanners="builtin",
                    sca="off",
                    ci_mode=True,
                    ci_format="sarif",
                    fail_on="critical",
                    audit_log=True,
                    audit_dir=audit_dir,
                )
            self.assertEqual(code, 1)  # BLOCKER TLS bypass trips fail_on=critical
            self.assertIn("security", receipt["artifacts"])

            board = json.loads((run_dir / "review.json").read_text(encoding="utf-8"))
            self.assertIn("CWE-295", board["security_posture"]["cwe_counts"])
            self.assertIn("CWE-918", board["security_posture"]["cwe_counts"])

            # Cockpit HTML includes Security Layers strip, CWE badges & Exploit Scenario
            html, _ = render_board.render_html(board, rules=self.default_rules)
            self.assertIn("c-sec-strip", html)
            self.assertIn("Exploit Scenario", html)
            self.assertIn("CWE-295", html)

            # Monthly audit ledger aggregates security CWEs cleanly
            cur_ev, prev_ev, w_lbl, p_lbl = audit_report.load_window_events(audit_dir)
            rep = audit_report.build_audit_report(cur_ev, prev_events=prev_ev, window_label=w_lbl, prev_label=p_lbl)
            sec_s = rep["security_summary"]
            self.assertGreaterEqual(sec_s["total_security_findings"], 2)
            self.assertIn("CWE-295", sec_s["by_cwe"])
            md = audit_report.format_audit_markdown(rep)
            self.assertIn("Security Posture", md)
            self.assertIn("CWE-295", md)

            # `rk doctor` exposes security_scanners map
            proc = subprocess.run(
                [sys.executable, str(KIT_ROOT / "bin" / "rk"), "doctor", "--profile", "default"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            doc = json.loads(proc.stdout)
            self.assertIn("security_scanners", doc)
            self.assertTrue(doc["security_scanners"]["builtin-diff-sec"]["installed"])
            self.assertTrue(doc["security_scanners"]["osv-api"]["installed"])
            self.assertIn("semgrep", doc["security_scanners"])
            self.assertIn("gitleaks", doc["security_scanners"])

    def test_external_scanner_adapter_read_only_and_graceful_skip(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo_dir = Path(td) / "demo-svc"
            (repo_dir / "src").mkdir(parents=True)
            (repo_dir / "src" / "app.py").write_text("import os\nos.system('id')\n", encoding="utf-8")
            diff = (
                "diff --git a/src/app.py b/src/app.py\n"
                "new file mode 100644\n--- /dev/null\n+++ b/src/app.py\n"
                "@@ -0,0 +1,2 @@\n+import os\n+os.system('id')\n"
            )
            sliced = diff_slicer.slice_diff_texts(
                [({"repo": "demo-svc", "number": 2, "id": "demo-svc#2", "title": "test"}, diff)],
                self.default_rules,
            )
            recorded_cmds = []

            class DummyProc:
                returncode = 0
                stdout = json.dumps(
                    {
                        "version": "2.1.0",
                        "runs": [
                            {
                                "tool": {"driver": {"name": "bandit", "rules": [{"id": "B605", "properties": {"tags": ["CWE-78"]}}]}},
                                "results": [
                                    {
                                        "ruleId": "B605",
                                        "level": "error",
                                        "message": {"text": "Starting a process with a shell"},
                                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": "src/app.py"}, "region": {"startLine": 2}}}],
                                    }
                                ],
                            }
                        ],
                    }
                )
                stderr = ""

            def fake_runner(cmd, check=False, timeout=30):
                recorded_cmds.append(cmd)
                return DummyProc()

            findings, filt, st = security_scanner._run_external_scanner_for_repo(
                "bandit",
                "demo-svc",
                repo_dir,
                ["src/app.py"],
                sliced,
                cmd_runner=fake_runner,
            )
            self.assertEqual(st, "ran")
            self.assertEqual(filt, 0)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0]["cwe"], "CWE-78")
            self.assertEqual(recorded_cmds[0][0], "bandit")
            # Ensure output path stays in temp dir, never inside repo_dir
            out_idx = recorded_cmds[0].index("-o") + 1
            self.assertFalse(str(recorded_cmds[0][out_idx]).startswith(str(repo_dir)))

            # Explicit unavailable scanner degrades gracefully without error
            res = security_scanner.run_security_scan(
                sliced,
                self.default_rules,
                scanners="semgrep",
                sca="off",
                offline=True,
                workspace_root=Path(td),
            )
            st_map = {x["scanner"]: x["status"] for x in res["scanner_status"]}
            self.assertIn(st_map.get("semgrep"), ("skipped_not_installed", "ran"))

    def test_v341_l2_classification_and_cicd_hardening_rules(self) -> None:
        diff = (
            "diff --git a/.github/actions/install-yq/action.yml b/.github/actions/install-yq/action.yml\n"
            "new file mode 100644\n--- /dev/null\n+++ b/.github/actions/install-yq/action.yml\n"
            "@@ -0,0 +1,8 @@\n"
            "+name: Install yq\n+runs:\n+  using: composite\n+  steps:\n"
            "+    - run: |\n"
            "+        sudo wget -qO /usr/local/bin/yq \"https://github.com/mikefarah/yq/releases/download/v4.44.2/yq_linux_amd64\"\n"
            "+        sudo chmod +x /usr/local/bin/yq\n"
            "diff --git a/products/bot/registry/actions.yaml b/products/bot/registry/actions.yaml\n"
            "new file mode 100644\n--- /dev/null\n+++ b/products/bot/registry/actions.yaml\n"
            "@@ -0,0 +1,3 @@\n+actions:\n+  deploy:\n+    redeliver: false\n"
            "diff --git a/.github/workflows/promote.yml b/.github/workflows/promote.yml\n"
            "new file mode 100644\n--- /dev/null\n+++ b/.github/workflows/promote.yml\n"
            "@@ -0,0 +1,14 @@\n"
            "+name: Promote\n+on: [workflow_call]\n+jobs:\n+  run:\n+    steps:\n"
            "+      - uses: docker/build-push-action@v7\n"
            "+      - run: |\n"
            "+          echo \"${{ inputs.component }}\"\n"
            "+  sub:\n+    uses: ./.github/workflows/sub.yml\n+    secrets: inherit\n"
        )
        sliced = diff_slicer.slice_diff_texts(
            [({"repo": "infra", "number": 300, "id": "infra#300", "title": "ci"}, diff)],
            self.default_rules,
        )
        layers = {f["filename"]: f["layer_id"] for f in sliced["logic_files"]}
        self.assertEqual(layers[".github/actions/install-yq/action.yml"], "L2")
        self.assertEqual(layers["products/bot/registry/actions.yaml"], "L2")

        probe = probe_runner.run_probes(sliced, self.default_rules)
        rids = {f["rule_id"] for f in probe["findings"]}
        self.assertIn("SEC-UNVERIFIED-BINARY-DL", rids)
        self.assertIn("SEC-GHA-INPUT-INJECTION", rids)
        self.assertIn("SEC-GHA-SECRETS-INHERIT", rids)
        self.assertIn("SEC-GHA-UNPINNED-ACTION", rids)

    def test_v341_sca_skips_private_org_packages_without_network(self) -> None:
        diff = (
            "diff --git a/service/go.mod b/service/go.mod\n"
            "--- a/service/go.mod\n+++ b/service/go.mod\n"
            "@@ -1,3 +1,5 @@\n module example.com/svc\n require (\n"
            "+\tgithub.com/acme-private/protobuf v1.2.3\n"
            "+\tinternal.corp/shared/auth v0.5.0\n )\n"
        )
        rules = dict(self.default_rules)
        rules["owner"] = "acme-private"
        sliced = diff_slicer.slice_diff_texts(
            [({"repo": "svc", "number": 88, "id": "svc#88", "title": "bump proto"}, diff)],
            rules,
        )
        http_calls = []

        def fail_if_called(url, payload=None, timeout=8.0):
            http_calls.append((url, payload))
            raise AssertionError("OSV.dev must not be called for private org packages")

        res = security_scanner.run_security_scan(
            sliced,
            rules,
            scanners="builtin",
            sca="auto",
            offline=False,
            sca_http_fn=fail_if_called,
        )
        self.assertEqual(http_calls, [])
        osv_st = next(s for s in res["scanner_status"] if s["scanner"] == "osv-api")
        self.assertEqual(osv_st["status"], "skipped_private_only")
        self.assertEqual(osv_st["dependencies_checked"], 0)
        self.assertEqual(osv_st["private_skipped"], 2)

    def test_v341_context_pack_compacts_removed_files_and_extracts_python_bats_tests(self) -> None:
        removed_body = "\n".join(f"-line_{i} = {i}" for i in range(1, 60))
        diff = (
            "diff --git a/worker/auth.py b/worker/auth.py\n"
            "deleted file mode 100644\n--- a/worker/auth.py\n+++ /dev/null\n"
            f"@@ -1,59 +0,0 @@\n{removed_body}\n"
            "diff --git a/worker/client.py b/worker/client.py\n"
            "deleted file mode 100644\n--- a/worker/client.py\n+++ /dev/null\n"
            f"@@ -1,59 +0,0 @@\n{removed_body}\n"
            "diff --git a/tests/test_api.py b/tests/test_api.py\n"
            "new file mode 100644\n--- /dev/null\n+++ b/tests/test_api.py\n"
            "@@ -0,0 +1,5 @@\n"
            "+def test_create_case_sends_token():\n+    assert True\n"
            "+async def test_retry_permanent():\n+    assert True\n"
            "diff --git a/.github/scripts/tests/promote.bats b/.github/scripts/tests/promote.bats\n"
            "new file mode 100644\n--- /dev/null\n+++ b/.github/scripts/tests/promote.bats\n"
            "@@ -0,0 +1,3 @@\n"
            "+@test \"promotes dev image directly\" {\n+  true\n+}\n"
        )
        sliced = diff_slicer.slice_diff_texts(
            [({"repo": "infra", "number": 329, "id": "infra#329", "title": "refactor"}, diff)],
            self.default_rules,
        )
        pack = context_pack.build_llm_pack(slice_data=sliced, rules=self.default_rules)
        self.assertIn("L2_AUTH_REMOVED", pack["security_surface"]["triggers"])

        by_file = {d["file"]: d for d in pack["prod_diffs"]}
        # L2 deleted auth file keeps a bounded 24-line preview
        self.assertIn("patch", by_file["worker/auth.py"])
        self.assertLessEqual(len(by_file["worker/auth.py"]["patch"].splitlines()), 26)
        # L3 deleted file is compacted to tombstone (zero raw deletion lines)
        self.assertNotIn("patch", by_file["worker/client.py"])
        self.assertIn("fully deleted", by_file["worker/client.py"]["patch_omitted"])

        tests_by_file = {t["file"]: t.get("tests", []) for t in pack["test_index"]}
        self.assertIn("test_create_case_sends_token", tests_by_file["tests/test_api.py"])
        self.assertIn("test_retry_permanent", tests_by_file["tests/test_api.py"])
        self.assertIn("promotes dev image directly", tests_by_file[".github/scripts/tests/promote.bats"])

    def test_v341_prepare_cli_pr_and_out_aliases(self) -> None:
        ns = pipeline_runner.parse_args(["--pr", "acme/app#42", "--out", "/tmp/demo-run"])
        self.assertEqual(ns.prs, ["acme/app#42"])
        self.assertEqual(ns.out_dir, "/tmp/demo-run")


if __name__ == "__main__":
    unittest.main()
