#!/usr/bin/env python3
"""One-Shot Concurrent Stage 0 Pipeline Runner (`rk prepare`).

Replaces 6 sequential CLI subprocess invocations (`slice -> investigate -> spec ->
probe -> quality -> pack`) with a single in-process Python execution:
  1. Slice GitHub PR(s), `--local-diff`, `--git-range`, or `--staged` (+ optional Delta Re-Review)
  2. Run `investigate`, `probe`, and `quality` CONCURRENTLY in a ThreadPoolExecutor
  3. Compile `spec-contract.json` from discovered docs / `--doc` files and report any pending
     MCP handoff actions (Figma MCP / Atlassian MCP)
  4. Compile token-budgeted `llm-pack.json` (Delta-prioritized + filtered `project_conventions[]`)
  5. Optional `--ci` mode: run deterministic `verify` + export Markdown/SARIF + enforce `--fail-on`

Python 3.9+ standard library only. Strictly read-only on target repositories.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

if str(Path(__file__).resolve().parent.parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core import audit_logger as al
from core import context_investigator as ci
from core import context_pack as cp
from core import delta_tracker as dt_mod
from core import diff_slicer as ds
from core import exporters
from core import findings_verifier as fv
from core import probe_runner as pr_mod
from core import profile_loader as pl
from core import rk_common as rk
from core import security_scanner as sec_mod
from core import spec_ingest as si
