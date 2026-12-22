"""Shared fixtures for the security engine tests (no network, no real HOME writes)."""

from __future__ import annotations

import contextlib
import os
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, Iterator, List, Sequence, Tuple
from unittest import mock

KIT_ROOT = Path(__file__).resolve().parent.parent
if str(KIT_ROOT) not in sys.path:
    sys.path.insert(0, str(KIT_ROOT))

from core import diff_slicer, rk_common as rk  # noqa: E402
from packs.stacks import ProbeContext  # noqa: E402
from packs.stacks import security as sec_pack  # noqa: E402

RULES = rk.load_rules(profile="default")

# Fake-but-shaped credentials (assembled at runtime so scanners do not flag this file).
AWS_KEY = "AKIA" + "Q3EGNYZ7WKL2PRT5"
STRIPE_KEY = "sk_" + "live_" + "4eC39HqLyjWDarjtT1zdp7dc9A"
GH_TOKEN = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
NPM_TOKEN = "npm_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
ENTROPY_VALUE = "q7Zr9Lx2Vb8Nw4Kt6Hp3Js5Gd1Fm0Ya+Ec/Xu="


@contextlib.contextmanager
def throwaway_state() -> Iterator[None]:
    """Point the state dir (OSV cache, ledger, feedback) at a temp dir, for code that takes no cache path."""
    with tempfile.TemporaryDirectory() as td, mock.patch.dict(os.environ, {"REVIEW_KIT_STATE_DIR": td}):
        yield


def mkdiff(files: Dict[str, Sequence[str]]) -> str:
    out: List[str] = []
    for fn, lines in files.items():
        out.append(
            f"diff --git a/{fn} b/{fn}\nnew file mode 100644\n--- /dev/null\n+++ b/{fn}\n"
            f"@@ -0,0 +1,{len(lines)} @@\n" + "".join("+" + ln + "\n" for ln in lines)
        )
    return "".join(out)


def make_slice(files: Dict[str, Sequence[str]], repo: str = "api") -> Dict[str, Any]:
    meta = {"repo": repo, "number": 1, "id": f"{repo}#1", "title": "t"}
    return diff_slicer.slice_diff_texts([(meta, mkdiff(files))], RULES)


def run_pack(files: Dict[str, Sequence[str]], repo: str = "api") -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    sliced = make_slice(files, repo)
    ctx = ProbeContext(slice_data=sliced, profile=RULES, enable_local_repo_grep=False)
    sec_pack.run_impact_probes(ctx)
    return ctx.findings, sliced


def rule_ids(findings: Sequence[Dict[str, Any]]) -> List[str]:
    return [str(f.get("rule_id")) for f in findings]
