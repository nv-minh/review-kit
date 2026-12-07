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
