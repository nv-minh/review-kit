#!/usr/bin/env python3
"""Backward-compatible CLI entrypoint for Review Kit's multi-harness installer (`core.installer`)."""

from __future__ import annotations

import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from core.installer import (  # noqa: E402,F401
    BIN_RK,
    KIT_ROOT,
    SKILLS,
    SKILLS_ROOT,
    expand_targets,
    inspect_target,
    link_targets,
    main,
    parse_args,
    unlink_targets,
)

if __name__ == "__main__":
    raise SystemExit(main())
