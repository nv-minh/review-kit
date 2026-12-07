#!/usr/bin/env python3
"""Infrastructure-as-Code, Container & CI/CD deterministic stack pack (`infra`).

Auto-activates on L2 files, Dockerfiles, Terraform (`*.tf`/`*.tfvars`),
Kubernetes/Helm YAML manifests, and GitHub Actions workflows:
  - INFRA-DOCKER-ROOT (HIGH, SECURITY): final stage `USER root`/`USER 0` or newly added Dockerfile with no `USER`
  - INFRA-DOCKER-LATEST (MEDIUM, QUALITY): unpinned `FROM <image>:latest` base image
  - INFRA-K8S-PRIVILEGED (BLOCKER, SECURITY): `privileged: true`, `hostNetwork: true`, `hostPID: true`, or `runAsUser: 0`
  - INFRA-TF-PUBLIC-CIDR (CRITICAL, SECURITY): Terraform ingress exposing sensitive admin/DB ports to `0.0.0.0/0` or `::/0`
  - INFRA-GHA-INJECTION (BLOCKER, SECURITY): untrusted GitHub event fields interpolated directly inside `run:` shell scripts

Python 3.9+ standard library only.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Dict, List, Tuple

from packs.stacks import ProbeContext

DOCKER_FROM_LATEST_RE = re.compile(r"^\s*FROM\s+(?:--platform=\S+\s+)?([A-Za-z0-9._/-]+:latest)\b", re.IGNORECASE)
DOCKER_USER_RE = re.compile(r"^\s*USER\s+(\S+)", re.IGNORECASE)
K8S_DANGEROUS_RE = re.compile(
    r"^\s*(?:privileged\s*:\s*true|hostNetwork\s*:\s*true|hostPID\s*:\s*true|runAsUser\s*:\s*0)\b",
    re.IGNORECASE,
)
TF_PUBLIC_CIDR_RE = re.compile(r"""["'](?:0\.0\.0\.0/0|::/0)["']""")
TF_SENSITIVE_PORT_RE = re.compile(
    r"\b(?:from_port|to_port|port)\s*=\s*(22|3389|5432|3306|6379|27017|9200)\b"
    r"|\bports\s*=\s*\[[^\]]*[\"']?(22|3389|5432|3306|6379|27017|9200)[\"']?[^\]]*\]"
)
GHA_UNTRUSTED_EXPR_RE = re.compile(
    r"\$\{\{\s*(?:"
    r"github\.(?:head_ref|base_ref)"
    r"|github\.event\.(?:"
    r"pull_request\.(?:title|body|head\.ref|head\.label)"
    r"|issue\.(?:title|body)"
    r"|comment\.body"
    r"|review\.body"
    r"|review_comment\.body"
    r"|discussion\.(?:title|body)"
    r"|head_commit\.(?:message|author\.name|author\.email)"
    r"|inputs\.[A-Za-z0-9_.-]+"
    r")"
    r")\s*\}\}"
)


def _is_dockerfile(fname: str) -> bool:
    base = Path(fname).name.lower()
    return base == "dockerfile" or base.startswith("dockerfile.") or base.endswith(".dockerfile")


def _is_k8s_or_helm_yaml(fname: str) -> bool:
    low = fname.lower()
    if not low.endswith((".yml", ".yaml")):
        return False
    if ".github/workflows/" in low:
        return False
    return any(
        tok in low
        for tok in ("/k8s/", "/kubernetes/", "/helm/", "/charts/", "deploy/charts/", "deployment", "statefulset", "daemonset", "pod", "values")
    ) or low.startswith(("k8s/", "kubernetes/", "helm/", "charts/", "deploy/"))


def _check_dockerfile(ctx: ProbeContext, fentry: Dict, hunks: List[Dict]) -> None:
    repo = str(fentry.get("repo") or "")
    fname = str(fentry.get("filename") or "")
    pr_id = str(fentry.get("pr_id") or "")
    status = str(fentry.get("status") or "modified").lower()

    added_lines: List[Tuple[int, str, Dict]] = [
        (int(a["line"]), str(a["text"]), h)
        for h in hunks
        for a in h.get("added", [])
    ]
    if not added_lines:
        return

    # 1. INFRA-DOCKER-LATEST
    for ln, txt, h in added_lines:
        if txt.strip().startswith("#"):
            continue
        m = DOCKER_FROM_LATEST_RE.match(txt)
        if m:
            ctx.add_finding(
                severity="MEDIUM",
                pass_name="Infra & Supply Chain",
                rule_id="INFRA-DOCKER-LATEST",
                category="QUALITY",
                repo=repo,
                filename=fname,
                line=ln,
                pr_id=pr_id,
                title=f"Unpinned container base image `{m.group(1)}` in Dockerfile",
                why="Using `:latest` produces non-reproducible builds and can silently pull breaking upstream changes.",
                action="Pin the base image to an explicit minor version tag or immutable `@sha256:...` digest.",
                evidence_tier="T4",
                confidence=92,
                snippet=ctx.slice_hunk_snippet(h, ln),
                draft_comment=f"Can we pin `{m.group(1)}` to a specific version tag or `@sha256` digest for reproducible builds?",
            )
            break

    # 2. INFRA-DOCKER-ROOT
    users_seen: List[Tuple[int, str, Dict]] = []
    has_from = False
    first_ln, _, first_h = added_lines[0]
    for ln, txt, h in added_lines:
        if txt.strip().startswith("#"):
            continue
        if re.match(r"^\s*FROM\s+", txt, re.IGNORECASE):
            has_from = True
            first_ln, first_h = ln, h
        um = DOCKER_USER_RE.match(txt)
        if um:
            users_seen.append((ln, um.group(1).strip(), h))

    if users_seen:
        last_ln, last_user, last_h = users_seen[-1]
        if last_user.lower() in ("root", "0", "0:0"):
            ctx.add_finding(
                severity="HIGH",
                pass_name="Infra Security",
                rule_id="INFRA-DOCKER-ROOT",
                category="SECURITY",
                cwe="CWE-250",
                owasp="A05:2021",
                scanner="builtin",
                repo=repo,
                filename=fname,
                line=last_ln,
                pr_id=pr_id,
                title=f"Container final stage runs as privileged `{last_user}` user",
                why="Running containers as root widens blast radius if an application vulnerability is exploited.",
                action="Switch to a dedicated non-root `USER` (e.g. `USER nonroot` or UID `>= 1000`) in the final stage.",
                exploit_scenario="Remote code execution inside the container runs as UID 0, simplifying container escape and host filesystem tampering.",
                evidence_tier="T4",
                confidence=94,
                snippet=ctx.slice_hunk_snippet(last_h, last_ln),
                draft_comment="The final container stage runs as `USER root` — can we switch to a non-root user?",
            )
    elif status == "added" and has_from:
        # Newly created Dockerfile without any USER directive (excluding distroless/scratch nonroot images)
        all_txt = "\n".join(t for _, t, _ in added_lines).lower()
        if "nonroot" not in all_txt and "from scratch" not in all_txt:
            ctx.add_finding(
                severity="HIGH",
                pass_name="Infra Security",
                rule_id="INFRA-DOCKER-ROOT",
                category="SECURITY",
                cwe="CWE-250",
                owasp="A05:2021",
                scanner="builtin",
                repo=repo,
                filename=fname,
                line=first_ln,
                pr_id=pr_id,
                title="New Dockerfile defines no non-root `USER` directive",
                why="Without an explicit non-root `USER`, containers default to UID 0 (root) at runtime.",
                action="Create and switch to a non-root user (e.g. `USER 10001`) before `ENTRYPOINT`/`CMD`.",
                exploit_scenario="Because no `USER` is declared, the workload executes as root (UID 0), increasing post-exploitation impact.",
                evidence_tier="T3",
                confidence=86,
                snippet=ctx.slice_hunk_snippet(first_h, first_ln),
                draft_comment="Should this new Dockerfile declare a non-root `USER` so the container doesn't run as UID 0?",
            )


def _check_k8s_yaml(ctx: ProbeContext, fentry: Dict, hunks: List[Dict]) -> None:
    repo = str(fentry.get("repo") or "")
    fname = str(fentry.get("filename") or "")
    pr_id = str(fentry.get("pr_id") or "")
    for h in hunks:
        for a in h.get("added", []):
            txt = str(a["text"])
            if txt.strip().startswith("#"):
                continue
            m = K8S_DANGEROUS_RE.search(txt)
            if m:
                ln = int(a["line"])
                ctx.add_finding(
                    severity="BLOCKER",
                    pass_name="Infra Security",
                    rule_id="INFRA-K8S-PRIVILEGED",
                    category="SECURITY",
                    cwe="CWE-250",
                    owasp="A05:2021",
                    scanner="builtin",
                    repo=repo,
                    filename=fname,
                    line=ln,
                    pr_id=pr_id,
                    title=f"Dangerous Kubernetes security context (`{m.group(0).strip()}`)",
                    why="Enabling `privileged: true`, `hostNetwork`, `hostPID`, or `runAsUser: 0` exposes the host node to container escape.",
                    action="Remove privileged/host-namespace flags and enforce `runAsNonRoot: true` with least-privilege capabilities.",
                    exploit_scenario="A compromised container breaks out to the host node namespace and accesses cluster credentials or sibling workloads.",
                    evidence_tier="T4",
                    confidence=96,
                    snippet=ctx.slice_hunk_snippet(h, ln),
                    draft_comment=f"Is `{m.group(0).strip()}` strictly required here? This breaks pod isolation and violates least-privilege K8s security.",
                )
                return


def _check_terraform(ctx: ProbeContext, fentry: Dict, hunks: List[Dict]) -> None:
    repo = str(fentry.get("repo") or "")
    fname = str(fentry.get("filename") or "")
    pr_id = str(fentry.get("pr_id") or "")
    for h in hunks:
        code_added = [
            (int(a["line"]), str(a["text"]))
            for a in h.get("added", [])
            if not str(a["text"]).strip().startswith(("#", "//"))
        ]
        hunk_text = "\n".join(t for _, t in code_added)
        if TF_PUBLIC_CIDR_RE.search(hunk_text) and TF_SENSITIVE_PORT_RE.search(hunk_text):
            # Ignore egress blocks if hunk explicitly looks egress-only
            if re.search(r"\begress\b", hunk_text, re.IGNORECASE) and not re.search(r"\bingress|firewall|allow\b", hunk_text, re.IGNORECASE):
                continue
            pm = TF_SENSITIVE_PORT_RE.search(hunk_text)
            port = (pm.group(1) or pm.group(2)) if pm else "sensitive"
            ln = next((l for l, t in code_added if TF_PUBLIC_CIDR_RE.search(t)), code_added[0][0])
            ctx.add_finding(
                severity="CRITICAL",
                pass_name="Infra Security",
                rule_id="INFRA-TF-PUBLIC-CIDR",
                category="SECURITY",
                cwe="CWE-284",
                owasp="A05:2021",
                scanner="builtin",
                repo=repo,
                filename=fname,
                line=ln,
                pr_id=pr_id,
                title=f"Terraform exposes sensitive port `{port}` to public internet (`0.0.0.0/0`)",
                why="Opening SSH/RDP/database ports to `0.0.0.0/0` or `::/0` exposes internal infrastructure directly to internet scanning and brute-force attacks.",
                action="Restrict CIDR ranges to internal VPC/bastion/VPN subnets instead of `0.0.0.0/0`.",
                exploit_scenario="External attackers scan and directly target the exposed admin/database port from the public internet.",
                evidence_tier="T4",
                confidence=94,
                snippet=ctx.slice_hunk_snippet(h, ln),
                draft_comment=f"This rule exposes port `{port}` to `0.0.0.0/0` — can we restrict it to internal VPC or bastion CIDRs?",
            )
            return


def _check_github_actions(ctx: ProbeContext, fentry: Dict, hunks: List[Dict]) -> None:
    repo = str(fentry.get("repo") or "")
    fname = str(fentry.get("filename") or "")
    pr_id = str(fentry.get("pr_id") or "")
    for h in hunks:
        in_run_block = False
        run_indent = 0
        for a in h.get("added", []):
            txt = str(a["text"])
            stripped = txt.strip()
            if not stripped or stripped.startswith("#"):
                continue
            indent = len(txt) - len(txt.lstrip(" "))
            if re.match(r"^\s*(?:-\s+)?run\s*:", txt):
                in_run_block = True
                run_indent = indent
                m_expr = GHA_UNTRUSTED_EXPR_RE.search(txt)
                if m_expr:
                    ln = int(a["line"])
                    ctx.add_finding(
                        severity="BLOCKER",
                        pass_name="CI/CD Security",
                        rule_id="INFRA-GHA-INJECTION",
                        category="SECURITY",
                        cwe="CWE-78",
                        owasp="A03:2021",
                        scanner="builtin",
                        repo=repo,
                        filename=fname,
                        line=ln,
                        pr_id=pr_id,
                        title=f"GitHub Actions shell injection via `{m_expr.group(0).strip()}` in `run:`",
                        why="Interpolating PR/issue/branch/event expressions directly into `run:` allows arbitrary shell command execution via crafted payloads.",
                        action="Pass the expression through an intermediate `env:` variable and quote it as `\"$VAR\"` inside the shell script.",
                        exploit_scenario="A crafted branch name, PR title, or event input containing shell metacharacters (`$(...)`, `\"`, `;`) executes arbitrary commands on the CI runner.",
                        evidence_tier="T4",
                        confidence=97,
                        snippet=ctx.slice_hunk_snippet(h, ln),
                        draft_comment=f"Interpolating `{m_expr.group(0).strip()}` directly inside `run:` is vulnerable to shell injection. Pass it via `env:` and reference `\"$VAR\"` instead.",
                    )
                    return
                continue
            if in_run_block:
                if indent <= run_indent and re.match(r"^\s*(?:-\s+)?[a-zA-Z0-9_-]+\s*:", txt):
                    in_run_block = False
                    continue
                m_expr = GHA_UNTRUSTED_EXPR_RE.search(txt)
                if m_expr:
                    ln = int(a["line"])
                    ctx.add_finding(
                        severity="BLOCKER",
                        pass_name="CI/CD Security",
                        rule_id="INFRA-GHA-INJECTION",
                        category="SECURITY",
                        cwe="CWE-78",
                        owasp="A03:2021",
                        scanner="builtin",
                        repo=repo,
                        filename=fname,
                        line=ln,
                        pr_id=pr_id,
                        title=f"GitHub Actions shell injection via `{m_expr.group(0).strip()}` in `run:`",
                        why="Interpolating PR/issue/branch/event expressions directly into `run:` allows arbitrary shell command execution via crafted payloads.",
                        action="Pass the expression through an intermediate `env:` variable and quote it as `\"$VAR\"` inside the shell script.",
                        exploit_scenario="A crafted branch name, PR title, or event input containing shell metacharacters (`$(...)`, `\"`, `;`) executes arbitrary commands on the CI runner.",
                        evidence_tier="T4",
                        confidence=97,
                        snippet=ctx.slice_hunk_snippet(h, ln),
                        draft_comment=f"Interpolating `{m_expr.group(0).strip()}` directly inside `run:` is vulnerable to shell injection. Pass it via `env:` and reference `\"$VAR\"` instead.",
                    )
                    return


def run_impact_probes(ctx: ProbeContext) -> None:
    for fentry in ctx.logic_files:
        lid = str(fentry.get("layer_id") or "")
        if lid in ("L7", "L8"):
            continue
        fname = str(fentry.get("filename") or "")
        hunks = ctx.get_file_hunks(fentry)
        if not hunks:
            continue
        low = fname.lower()
        if _is_dockerfile(fname):
            _check_dockerfile(ctx, fentry, hunks)
        elif low.endswith((".tf", ".tfvars")):
            _check_terraform(ctx, fentry, hunks)
        elif (".github/workflows/" in low or ".github/actions/" in low) and low.endswith((".yml", ".yaml")):
            _check_github_actions(ctx, fentry, hunks)
        elif _is_k8s_or_helm_yaml(fname):
            _check_k8s_yaml(ctx, fentry, hunks)


def run_quality_probes(ctx: ProbeContext) -> None:
    # Infra rules are security/reliability-critical and run in the impact track.
    return
