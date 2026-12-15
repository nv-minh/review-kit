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
