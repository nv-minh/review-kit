#!/usr/bin/env python3
"""Canonical CWE, OWASP Top 10, and GitHub SARIF `security-severity` Catalog.

Maps built-in security rules and external scanner/SARIF CWE identifiers to
standardized security metadata so Cockpit cards, SARIF 2.1.0 exports, and
monthly `rk audit` reports share a single source of truth.

Python 3.9+ standard library only.
"""

from __future__ import annotations

import re
from typing import Any, Dict

SEVERITY_TO_SECURITY_SCORE: Dict[str, str] = {
    "BLOCKER": "9.8",
    "CRITICAL": "9.0",
    "HIGH": "7.5",
    "MEDIUM": "5.0",
    "LOW": "2.5",
}

CWE_NUM_RE = re.compile(r"\bCWE[-_:\s]?(\d{1,5})\b", re.IGNORECASE)

# Rule ID -> canonical security taxonomy metadata
RULE_SECURITY_CATALOG: Dict[str, Dict[str, str]] = {
    # Secrets & credentials
    "SEC-HARDCODED-SECRET": {
        "cwe": "CWE-798",
        "owasp": "A07:2021",
        "domain": "secrets",
        "security_severity": "9.8",
    },
    "SEC-CONN-STRING": {
        "cwe": "CWE-798",
        "owasp": "A07:2021",
        "domain": "secrets",
        "security_severity": "9.8",
    },
    "SEC-HIGH-ENTROPY-SECRET": {
        "cwe": "CWE-798",
        "owasp": "A07:2021",
        "domain": "secrets",
        "security_severity": "9.0",
    },
    # Injection & code execution
    "REV-SQL-INJECTION": {
        "cwe": "CWE-89",
        "owasp": "A03:2021",
        "domain": "injection",
        "security_severity": "9.8",
    },
    "REV-LIKE-ESCAPE": {
        "cwe": "CWE-89",
        "owasp": "A03:2021",
        "domain": "injection",
        "security_severity": "7.5",
    },
    "SEC-CMD-INJECTION": {
        "cwe": "CWE-78",
        "owasp": "A03:2021",
        "domain": "injection",
        "security_severity": "9.8",
    },
    "FE-UNSAFE-HTML": {
        "cwe": "CWE-79",
        "owasp": "A03:2021",
        "domain": "injection",
        "security_severity": "9.1",
    },
    "FE-TARGET-BLANK": {
        "cwe": "CWE-1022",
        "owasp": "A05:2021",
        "domain": "web",
        "security_severity": "6.1",
    },
    "PY-UNSAFE-EXEC": {
        "cwe": "CWE-94",
        "owasp": "A03:2021",
        "domain": "injection",
        "security_severity": "9.8",
    },
    "SEC-XXE-UNSAFE": {
        "cwe": "CWE-611",
        "owasp": "A05:2021",
        "domain": "injection",
        "security_severity": "7.5",
    },
    "SEC-LLM-PROMPT-INJECTION": {
        "cwe": "CWE-77",
        "owasp": "LLM01:2025",
        "domain": "llm",
        "security_severity": "7.8",
    },
    # Access control, SSRF, Path Traversal, CORS
    "SEC-PATH-TRAVERSAL": {
        "cwe": "CWE-22",
        "owasp": "A01:2021",
        "domain": "access_control",
        "security_severity": "7.5",
    },
    "SEC-SSRF-RISK": {
        "cwe": "CWE-918",
        "owasp": "A10:2021",
        "domain": "ssrf",
        "security_severity": "8.6",
    },
    "SEC-CORS-WILDCARD-CREDS": {
        "cwe": "CWE-942",
        "owasp": "A05:2021",
        "domain": "access_control",
        "security_severity": "8.8",
    },
    # Crypto & transport security
    "SEC-TLS-VERIFY-DISABLED": {
        "cwe": "CWE-295",
        "owasp": "A02:2021",
        "domain": "crypto",
        "security_severity": "9.1",
    },
    "SEC-WEAK-CRYPTO": {
        "cwe": "CWE-327",
        "owasp": "A02:2021",
        "domain": "crypto",
        "security_severity": "7.5",
    },
    # Sensitive data exposure
    "SEC-PII-IN-LOGS": {
        "cwe": "CWE-532",
        "owasp": "A09:2021",
        "domain": "data_exposure",
        "security_severity": "7.2",
    },
    # Supply chain, Trojan Source & CI/CD
    "SEC-TROJAN-SOURCE": {
        "cwe": "CWE-1007",
        "owasp": "A08:2021",
        "domain": "supply_chain",
        "security_severity": "9.8",
    },
    "SEC-GHA-PWN-REQUEST": {
        "cwe": "CWE-94",
        "owasp": "A08:2021",
        "domain": "supply_chain",
        "security_severity": "9.8",
    },
    "SEC-GHA-WRITE-ALL": {
        "cwe": "CWE-250",
        "owasp": "A05:2021",
        "domain": "supply_chain",
        "security_severity": "7.5",
    },
    "SEC-GHA-INPUT-INJECTION": {
        "cwe": "CWE-78",
        "owasp": "A03:2021",
        "domain": "supply_chain",
        "security_severity": "7.8",
    },
    "SEC-GHA-SECRETS-INHERIT": {
        "cwe": "CWE-250",
        "owasp": "A05:2021",
        "domain": "supply_chain",
        "security_severity": "5.5",
    },
    "SEC-GHA-UNPINNED-ACTION": {
        "cwe": "CWE-829",
        "owasp": "A08:2021",
        "domain": "supply_chain",
        "security_severity": "5.8",
    },
    "SEC-UNVERIFIED-BINARY-DL": {
        "cwe": "CWE-494",
        "owasp": "A08:2021",
        "domain": "supply_chain",
        "security_severity": "8.1",
    },
    "SEC-SUPPLY-CHAIN-HOOK": {
        "cwe": "CWE-506",
        "owasp": "A08:2021",
        "domain": "supply_chain",
        "security_severity": "9.3",
    },
    "SEC-REVIEW-CONFIG": {
        "cwe": "CWE-693",
        "owasp": "A05:2021",
        "domain": "supply_chain",
        "security_severity": "7.5",
    },
    "SEC-LOCKFILE-TAMPER": {
        "cwe": "CWE-494",
        "owasp": "A08:2021",
        "domain": "supply_chain",
        "security_severity": "9.0",
    },
    "SEC-DEP-VULN": {
        "cwe": "CWE-1395",
        "owasp": "A06:2021",
        "domain": "sca",
        "security_severity": "8.0",
    },
    # Infrastructure-as-Code & Containers
    "INFRA-DOCKER-ROOT": {
        "cwe": "CWE-250",
        "owasp": "A05:2021",
        "domain": "iac",
        "security_severity": "7.5",
    },
    "INFRA-K8S-PRIVILEGED": {
        "cwe": "CWE-250",
        "owasp": "A05:2021",
        "domain": "iac",
        "security_severity": "9.8",
    },
    "INFRA-TF-PUBLIC-CIDR": {
        "cwe": "CWE-284",
        "owasp": "A05:2021",
        "domain": "iac",
        "security_severity": "9.0",
    },
    "INFRA-GHA-INJECTION": {
        "cwe": "CWE-78",
        "owasp": "A03:2021",
        "domain": "supply_chain",
        "security_severity": "9.8",
    },
}

# Fallback CWE -> OWASP Top 10:2021 mapping for external scanners / SARIF / rk-sec
CWE_TO_OWASP: Dict[str, str] = {
    "CWE-22": "A01:2021",
    "CWE-23": "A01:2021",
    "CWE-200": "A01:2021",
    "CWE-250": "A05:2021",
    "CWE-269": "A01:2021",
    "CWE-284": "A01:2021",
    "CWE-285": "A01:2021",
    "CWE-287": "A07:2021",
    "CWE-295": "A02:2021",
    "CWE-306": "A07:2021",
    "CWE-311": "A02:2021",
    "CWE-319": "A02:2021",
    "CWE-326": "A02:2021",
    "CWE-327": "A02:2021",
    "CWE-328": "A02:2021",
    "CWE-330": "A02:2021",
    "CWE-338": "A02:2021",
    "CWE-347": "A08:2021",
    "CWE-352": "A01:2021",
    "CWE-362": "A04:2021",
    "CWE-367": "A04:2021",
    "CWE-434": "A04:2021",
    "CWE-494": "A08:2021",
    "CWE-502": "A08:2021",
    "CWE-506": "A08:2021",
    "CWE-693": "A05:2021",
    "CWE-532": "A09:2021",
    "CWE-601": "A01:2021",
    "CWE-611": "A05:2021",
    "CWE-639": "A01:2021",
    "CWE-77": "A03:2021",
    "CWE-78": "A03:2021",
    "CWE-79": "A03:2021",
    "CWE-89": "A03:2021",
    "CWE-90": "A03:2021",
    "CWE-94": "A03:2021",
    "CWE-798": "A07:2021",
    "CWE-829": "A08:2021",
    "CWE-862": "A01:2021",
    "CWE-863": "A01:2021",
    "CWE-915": "A08:2021",
    "CWE-918": "A10:2021",
    "CWE-942": "A05:2021",
    "CWE-1007": "A08:2021",
    "CWE-1022": "A05:2021",
    "CWE-1321": "A08:2021",
    "CWE-1395": "A06:2021",
}


def normalize_cwe(raw: Any) -> str:
    """Normalize arbitrary CWE references (`cwe-89`, `external/cwe/cwe-089`, `CWE-89: SQLi`) -> `CWE-89`."""
    if not raw:
        return ""
    m = CWE_NUM_RE.search(str(raw))
    if not m:
        return ""
    num = int(m.group(1))
    return f"CWE-{num}" if num > 0 else ""


def cwe_to_sarif_tag(cwe: str) -> str:
    """Convert `CWE-89` to GitHub Code Scanning SARIF tag `external/cwe/cwe-089`."""
    norm = normalize_cwe(cwe)
    if not norm:
        return ""
    num = int(norm.split("-", 1)[1])
    return f"external/cwe/cwe-{num:03d}" if num < 1000 else f"external/cwe/cwe-{num}"


def owasp_for_cwe(cwe: str) -> str:
    """Return canonical OWASP Top 10 mapping for a normalized CWE if known."""
    norm = normalize_cwe(cwe)
    return CWE_TO_OWASP.get(norm, "") if norm else ""


def security_severity_score(finding: Dict[str, Any]) -> str:
    """Return GitHub Code Scanning numeric `security-severity` string (`0.0`..`10.0`)."""
    explicit = finding.get("security_severity")
    if explicit is not None and str(explicit).strip():
        try:
            val = max(0.1, min(10.0, float(explicit)))
            return f"{val:.1f}"
        except (TypeError, ValueError):
            pass
    rid = str(finding.get("rule_id") or "").strip().upper()
    meta = RULE_SECURITY_CATALOG.get(rid)
    if meta and meta.get("security_severity"):
        return meta["security_severity"]
    sev = str(finding.get("severity") or "MEDIUM").strip().upper()
    return SEVERITY_TO_SECURITY_SCORE.get(sev, "5.0")


def enrich_security_finding(finding: Dict[str, Any]) -> Dict[str, Any]:
    """Backfill canonical `cwe`, `owasp`, and `scanner` metadata on a finding in place."""
    rid = str(finding.get("rule_id") or "").strip().upper()
    meta = RULE_SECURITY_CATALOG.get(rid) or {}

    raw_cwe = finding.get("cwe") or meta.get("cwe") or ""
    norm_cwe = normalize_cwe(raw_cwe)
    if norm_cwe:
        finding["cwe"] = norm_cwe

    owasp = str(finding.get("owasp") or meta.get("owasp") or owasp_for_cwe(norm_cwe) or "").strip()
    if owasp:
        finding["owasp"] = owasp

    if not finding.get("scanner"):
        src = str(finding.get("source") or "").strip().lower()
        if src == "deterministic-probe":
            finding["scanner"] = "builtin"
        elif src:
            finding["scanner"] = src

    return finding
