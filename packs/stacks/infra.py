#!/usr/bin/env python3
"""Infrastructure-as-Code, Container & CI/CD deterministic stack pack (`infra`).

Auto-activates on L2 files, Dockerfiles, Terraform (`*.tf`/`*.tfvars`),
Kubernetes/Helm YAML manifests, and GitHub Actions workflows:
  - INFRA-DOCKER-ROOT (HIGH, SECURITY): final stage `USER root`/`USER 0` or newly added Dockerfile with no `USER`
  - INFRA-DOCKER-LATEST (MEDIUM, QUALITY): unpinned `FROM <image>:latest` base image
  - INFRA-K8S-PRIVILEGED (BLOCKER, SECURITY): `privileged: true`, `hostNetwork: true`, `hostPID: true`, or `runAsUser: 0`
  - INFRA-TF-PUBLIC-CIDR (HIGH, CRITICAL when every port is open; SECURITY): Terraform `ingress` rules (block-aware, egress ignored)
    exposing sensitive admin/DB ports, or all ports, to `0.0.0.0/0` or `::/0`
  - INFRA-GHA-INJECTION (HIGH, LIKELY; SECURITY): untrusted GitHub event fields interpolated directly inside `run:` shell scripts

Python 3.9+ standard library only.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from core import rk_common as rk
from packs.stacks import ProbeContext
from packs.stacks.statements import expression_with, new_side, workflow_script_lines

DOCKER_FROM_LATEST_RE = re.compile(r"^\s*FROM\s+(?:--platform=\S+\s+)?([A-Za-z0-9._/-]+:latest)\b", re.IGNORECASE)
DOCKER_USER_RE = re.compile(r"^\s*USER\s+(\S+)", re.IGNORECASE)
K8S_DANGEROUS_RE = re.compile(
    r"^\s*(?:privileged\s*:\s*true|hostNetwork\s*:\s*true|hostPID\s*:\s*true|runAsUser\s*:\s*0)\b",
    re.IGNORECASE,
)
TF_PUBLIC_CIDR_RE = re.compile(r"""["'](?:0\.0\.0\.0/0|::/0)["']""")
TF_SENSITIVE_PORTS = frozenset({22, 3389, 5432, 3306, 6379, 27017, 9200, 1433, 11211})
TF_BLOCK_OPEN_RE = re.compile(r"""^\s*([A-Za-z_][\w-]*)\b(?:\s+"[^"]*")*\s*=?\s*\{\s*$""")
TF_ATTR_INT_RE = re.compile(r"^\s*(from_port|to_port|port)\s*=\s*(\d+)\s*$")
TF_PORTS_LIST_RE = re.compile(r"^\s*ports\s*=\s*\[([^\]]*)\]")
TF_PROTOCOL_ALL_RE = re.compile(r"""^\s*(?:ip_)?protocol\s*=\s*["'](?:-1|all)["']""", re.IGNORECASE)
TF_DIRECTION_RE = re.compile(r"""^\s*(?:type|direction)\s*=\s*["']([A-Za-z]+)["']""")
# Resources that carry one rule per resource instead of nested `ingress {}` blocks.
TF_RULE_RESOURCES = {
    "aws_security_group_rule": None,  # direction comes from `type = ...`
    "aws_vpc_security_group_ingress_rule": "ingress",
    "aws_vpc_security_group_egress_rule": "egress",
    "google_compute_firewall": None,  # `direction = "EGRESS"` opts out, default is INGRESS
}
GHA_UNTRUSTED_FIELD_RE = re.compile(
    r"\bgithub\.(?:head_ref|base_ref)\b"
    r"|\bgithub\.event\.(?:"
    r"pull_request\.(?:title|body|head\.ref|head\.label|head\.repo\.default_branch)"
    r"|issue\.(?:title|body)"
    r"|comment\.body"
    r"|review\.body"
    r"|review_comment\.body"
    r"|discussion\.(?:title|body)"
    r"|(?:head_commit|commits(?:\[\d+\]|\.\*))\.(?:message|author\.name|author\.email)"
    r"|workflow_run\.(?:head_branch|display_title|head_commit\.message)"
    r"|inputs\.[A-Za-z0-9_.-]+"
    r")\b"
)


def _is_dockerfile(fname: str) -> bool:
    base = Path(fname).name.lower()
    return (
        base in ("dockerfile", "containerfile")
        or base.startswith(("dockerfile.", "containerfile."))
        or base.endswith((".dockerfile", ".containerfile"))
    )


def _is_k8s_or_helm_yaml(fname: str, hunks: List[Dict]) -> bool:
    low = fname.lower()
    if not low.endswith((".yml", ".yaml")):
        return False
    if ".github/workflows/" in low:
        return False
    if rk.is_kubernetes_yaml(fname, "\n".join(text for h in hunks for _, text, _ in new_side(h))):
        return True
    return any(
        tok in low
        for tok in ("/k8s/", "/kubernetes/", "/manifests/", "/helm/", "/charts/", "deploy/charts/", "deployment", "statefulset", "daemonset", "pod", "values")
    ) or low.startswith(("k8s/", "kubernetes/", "manifests/", "helm/", "charts/", "deploy/"))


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


class _TfFrame:
    """One HCL block while scanning a hunk: its header, direct attribute lines, and every nested line."""

    __slots__ = ("name", "header", "attrs", "subtree")

    def __init__(self, name: str, header: str) -> None:
        self.name = name
        self.header = header
        self.attrs: List[Tuple[int, str, bool]] = []
        self.subtree: List[Tuple[int, str, bool]] = []


def _tf_code(text: str) -> str:
    stripped = text.strip()
    if stripped.startswith(("#", "//")):
        return ""
    return text.split(" #", 1)[0].split(" //", 1)[0]


def _tf_frames(lines: List[Tuple[int, str, bool]]) -> List[_TfFrame]:
    """Collect HCL block frames (closed or left open at the end of the hunk) with brace tracking."""
    done: List[_TfFrame] = []
    root = _TfFrame("", "")
    stack: List[_TfFrame] = [root]
    for ln, text, added in lines:
        code = _tf_code(text)
        if not code.strip():
            continue
        entry = (ln, code, added)
        om = TF_BLOCK_OPEN_RE.match(code)
        if om:
            frame = _TfFrame(om.group(1), code.strip())
            for fr in stack:
                fr.subtree.append(entry)
            stack.append(frame)
            continue
        closes = code.count("}") - code.count("{")
        if code.strip().startswith("}") and len(stack) > 1:
            for _ in range(max(1, closes)):
                if len(stack) > 1:
                    done.append(stack.pop())
            continue
        stack[-1].attrs.append(entry)
        for fr in stack:
            fr.subtree.append(entry)
    done.extend(fr for fr in stack if fr is not root)
    done.append(root)
    return done


def _tf_port_ranges(entries: List[Tuple[int, str, bool]]) -> Tuple[bool, List[Tuple[int, int]]]:
    """Return (all_ports, [(from, to)]) declared by the rule lines."""
    all_ports = False
    ranges: List[Tuple[int, int]] = []
    from_p = to_p = None
    for _, text, _added in entries:
        if TF_PROTOCOL_ALL_RE.match(text):
            all_ports = True
        m = TF_ATTR_INT_RE.match(text)
        if m:
            v = int(m.group(2))
            if m.group(1) == "from_port":
                from_p = v
            elif m.group(1) == "to_port":
                to_p = v
            else:
                ranges.append((v, v))
        lm = TF_PORTS_LIST_RE.match(text)
        if lm:
            for tok in re.findall(r"\d+(?:\s*-\s*\d+)?", lm.group(1)):
                lo, _, hi = tok.partition("-")
                ranges.append((int(lo), int(hi) if hi.strip() else int(lo)))
    if from_p is not None or to_p is not None:
        lo = from_p if from_p is not None else to_p
        hi = to_p if to_p is not None else from_p
        ranges.append((int(lo), int(hi)))
    if any(lo <= 0 and hi >= 65535 for lo, hi in ranges):
        all_ports = True
    return all_ports, ranges


def _tf_exposure(entries: List[Tuple[int, str, bool]]) -> Tuple[str, int]:
    """Return (label, line) when the rule lines expose a sensitive port to the public internet, else ('', 0)."""
    cidr_lines = [(ln, added) for ln, t, added in entries if TF_PUBLIC_CIDR_RE.search(t)]
    if not cidr_lines or not any(added for _, _, added in entries):
        return "", 0
    all_ports, ranges = _tf_port_ranges(entries)
    if all_ports:
        label = "all ports"
    else:
        hit = sorted({p for lo, hi in ranges for p in TF_SENSITIVE_PORTS if lo <= p <= hi})
        if not hit:
            return "", 0
        label = ", ".join(str(p) for p in hit)
    line = next((ln for ln, added in cidr_lines if added), cidr_lines[0][0])
    return label, line


def _tf_rule_entries(frame: _TfFrame) -> Optional[List[Tuple[int, str, bool]]]:
    """Lines to evaluate for an ingress-capable frame, or None when the frame is not an ingress rule."""
    if frame.name == "ingress":
        return frame.attrs
    if frame.name == "resource":
        m = re.match(r'resource\s+"([^"]+)"', frame.header)
        rtype = m.group(1) if m else ""
        if rtype in TF_RULE_RESOURCES:
            fixed = TF_RULE_RESOURCES[rtype]
            direction = fixed
            if direction is None:
                for _, t, _a in frame.attrs:
                    dm = TF_DIRECTION_RE.match(t)
                    if dm:
                        direction = dm.group(1).lower()
                if direction is None and rtype == "google_compute_firewall":
                    direction = "ingress"
            return frame.subtree if direction == "ingress" else None
        return None
    if frame.name == "":
        return frame.attrs  # The hunk starts inside a block whose head is not visible.
    return None


def _check_terraform(ctx: ProbeContext, fentry: Dict, hunks: List[Dict]) -> None:
    repo = str(fentry.get("repo") or "")
    fname = str(fentry.get("filename") or "")
    pr_id = str(fentry.get("pr_id") or "")
    for h in hunks:
        for frame in _tf_frames(new_side(h)):
            entries = _tf_rule_entries(frame)
            if not entries:
                continue
            label, ln = _tf_exposure(entries)
            if not label:
                continue
            all_ports = label == "all ports"
            if all_ports and frame.name == "":
                # Every port to anywhere is the usual egress rule, and the lines that say which it is are not in the diff.
                ctx.add_finding(
                    severity="MEDIUM",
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
                    title="Terraform rule opens all ports to `0.0.0.0/0`; the diff does not show whether it is ingress",
                    why="For egress this is common. For ingress it exposes every service of the resource to the internet.",
                    action="Check the head of the block. If it is an ingress rule, restrict the CIDR range and the ports.",
                    evidence_tier="T2",
                    confidence=60,
                    verification_status="NEEDS_HUMAN_CHECK",
                    snippet=ctx.slice_hunk_snippet(h, ln),
                    draft_comment="Is this an ingress rule? If so, it opens all ports to `0.0.0.0/0`.",
                )
                return
            ctx.add_finding(
                severity="CRITICAL" if all_ports else "HIGH",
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
                title=f"Terraform ingress exposes {'all ports' if all_ports else 'sensitive port `' + label + '`'} to the public internet (`0.0.0.0/0`)",
                why="Opening SSH/RDP/database ports (or every port) to `0.0.0.0/0` or `::/0` exposes internal infrastructure directly to internet scanning and brute-force attacks.",
                action="Restrict CIDR ranges to internal VPC/bastion/VPN subnets instead of `0.0.0.0/0`.",
                exploit_scenario="External attackers scan and directly target the exposed admin/database port from the public internet.",
                evidence_tier="T4" if all_ports else "T3",
                confidence=88 if all_ports else 78,
                verification_status="PROVEN" if all_ports else "LIKELY",
                snippet=ctx.slice_hunk_snippet(h, ln),
                draft_comment=f"This ingress rule exposes {label} to `0.0.0.0/0` - can we restrict it to internal VPC or bastion CIDRs?",
            )
            return


def _emit_gha_injection(ctx: ProbeContext, *, repo: str, fname: str, pr_id: str, h: Dict, ln: int, expr: str) -> None:
    # `inputs.*` is only attacker-controlled when a workflow_dispatch/workflow_call caller is untrusted,
    # so it gets a lower confidence than event fields that any outside contributor can set.
    maintainer_input = expr.replace(" ", "").startswith("${{github.event.inputs.") or expr.replace(" ", "").startswith("${{inputs.")
    ctx.add_finding(
        severity="HIGH",
        pass_name="CI/CD Security",
        rule_id="INFRA-GHA-INJECTION",
        category="SECURITY",
        cwe="CWE-78",
        owasp="A03:2021",
        scanner="builtin",
        confidence=65 if maintainer_input else 80,
        verification_status="LIKELY",
        repo=repo,
        filename=fname,
        line=ln,
        pr_id=pr_id,
        title=f"GitHub Actions shell injection via `{expr}` in `run:`",
        why="Interpolating PR/issue/branch/event expressions directly into `run:` allows arbitrary shell command execution via crafted payloads.",
        action="Pass the expression through an intermediate `env:` variable and quote it as `\"$VAR\"` inside the shell script.",
        exploit_scenario="A crafted branch name, PR title, or event input containing shell metacharacters (`$(...)`, `\"`, `;`) executes arbitrary commands on the CI runner.",
        evidence_tier="T3",
        snippet=ctx.slice_hunk_snippet(h, ln),
        draft_comment=f"Interpolating `{expr}` directly inside `run:` is vulnerable to shell injection. Pass it via `env:` and reference `\"$VAR\"` instead.",
    )


def _check_github_actions(ctx: ProbeContext, fentry: Dict, hunks: List[Dict]) -> None:
    repo = str(fentry.get("repo") or "")
    fname = str(fentry.get("filename") or "")
    pr_id = str(fentry.get("pr_id") or "")
    for h in hunks:
        for ln, txt, added in workflow_script_lines(h):
            expr = expression_with(txt, GHA_UNTRUSTED_FIELD_RE) if added else ""
            if expr:
                _emit_gha_injection(ctx, repo=repo, fname=fname, pr_id=pr_id, h=h, ln=ln, expr=expr)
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
        elif _is_k8s_or_helm_yaml(fname, hunks):
            _check_k8s_yaml(ctx, fentry, hunks)


def run_quality_probes(ctx: ProbeContext) -> None:
    # Infra rules are security/reliability-critical and run in the impact track.
    return
