#!/usr/bin/env python3
"""Canonical CWE, OWASP Top 10, and GitHub SARIF `security-severity` Catalog.

Maps built-in security rules and external scanner/SARIF CWE identifiers to
standardized security metadata so Cockpit cards, SARIF 2.1.0 exports, and
monthly `rk audit` reports share a single source of truth.

Python 3.9+ standard library only.
"""

from __future__ import annotations

import re
from typing import Any, Dict, Optional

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
