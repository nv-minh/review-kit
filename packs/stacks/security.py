#!/usr/bin/env python3
"""Built-in Zero-Dependency Diff Security Stack Pack (`security`).

Always-active deterministic Layer 1 security probes (Python 3.9+ stdlib only,
100% offline, strict FP=0 placeholder & context guards):
  - Secrets & Credentials:
      * SEC-HARDCODED-SECRET (BLOCKER, CWE-798): 15+ live provider token & PEM key patterns
      * SEC-CONN-STRING (BLOCKER, CWE-798): DB/broker URIs with embedded non-local passwords
      * SEC-HIGH-ENTROPY-SECRET (CRITICAL, CWE-798): high-entropy strings assigned to secret vars
  - Supply-Chain & CI/CD Anti-Tampering:
      * SEC-TROJAN-SOURCE (BLOCKER, CWE-1007): Unicode Bidi override / invisible control chars
      * SEC-GHA-PWN-REQUEST (BLOCKER, CWE-94): `pull_request_target` with untrusted PR head checkout
      * SEC-GHA-WRITE-ALL (HIGH, CWE-250): GitHub Actions `permissions: write-all`
      * SEC-SUPPLY-CHAIN-HOOK (CRITICAL, CWE-506): suspicious `package.json` install lifecycle hooks
      * SEC-LOCKFILE-TAMPER (CRITICAL, CWE-494): L8 lockfile `http://`, raw-IP, or rogue registry URLs
  - Crypto, TLS & Access Control:
      * SEC-TLS-VERIFY-DISABLED (BLOCKER, CWE-295): TLS certificate verification disabled
      * SEC-WEAK-CRYPTO (HIGH, CWE-327): MD5/SHA1 on auth/passwords, JWT `alg:none`/no-verify, `math/rand` tokens
      * SEC-CORS-WILDCARD-CREDS (CRITICAL, CWE-942): wildcard `*` CORS origin + credentials enabled
  - Injection, SSRF, Path Traversal, XXE, Data Exposure & AI Security:
      * SEC-CMD-INJECTION (BLOCKER, CWE-78): dynamic shell command execution (Go/JS/TS/Python)
      * SEC-SSRF-RISK (CRITICAL/HIGH, CWE-918): cloud metadata host or request-controlled outbound URL
      * SEC-PATH-TRAVERSAL (HIGH, CWE-22): request-derived file path without containment guard
      * SEC-XXE-UNSAFE (HIGH, CWE-611): XML parser explicitly enabling external entities
      * SEC-PII-IN-LOGS (HIGH, CWE-532): logging credential/PII variables directly
      * SEC-LLM-PROMPT-INJECTION (HIGH, CWE-77 / LLM01): untrusted input interpolated into system prompt
"""

from __future__ import annotations

import math
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple
from urllib.parse import urlparse

from packs.stacks import ProbeContext

# ---------------------------------------------------------------------------
# 1. Secrets & Credentials
# ---------------------------------------------------------------------------
SECRET_PATTERNS: Tuple[Tuple[str, re.Pattern], ...] = (
    ("AWS Access Key ID", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GitHub Token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,})\b")),
    ("Slack Token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{12,}\b")),
    ("Stripe Live Secret Key", re.compile(r"\b(?:sk|rk)_live_[0-9A-Za-z]{20,}\b")),
    ("Google API Key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("OpenAI Project Key", re.compile(r"\bsk-proj-[A-Za-z0-9_-]{24,}\b")),
    ("Anthropic API Key", re.compile(r"\bsk-ant-(?:api\d+-)?[A-Za-z0-9_-]{24,}\b")),
    ("SendGrid API Key", re.compile(r"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b")),
    ("npm Access Token", re.compile(r"\bnpm_[A-Za-z0-9]{30,}\b")),
    ("PyPI API Token", re.compile(r"\bpypi-[A-Za-z0-9_-]{36,}\b")),
    ("Private Key PEM Block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----")),
)

SECRET_PLACEHOLDER_RE = re.compile(
    r"(?:EXAMPLE|YOUR_|DUMMY|FAKE|PLACEHOLDER|REDACTED|TEST_KEY|SAMPLE|CHANGEME|REPLACE_ME|XXXX|\*\*\*\*)",
    re.IGNORECASE,
)

CONN_STRING_RE = re.compile(
    r"""\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?)://"""
    r"""([A-Za-z0-9._-]+):([^@\s'"`]{4,})@([A-Za-z0-9._:-]+)"""
)
CONN_LOCAL_HOSTS = {
    "localhost", "127.0.0.1", "::1", "0.0.0.0", "host.docker.internal",
    "postgres", "postgresql", "mysql", "mariadb", "redis", "mongo", "mongodb", "db", "rabbitmq",
}
CONN_DUMMY_PASSWORDS = {
    "pass", "password", "passwd", "secret", "postgres", "root", "admin",
    "test", "testing", "dev", "local", "example", "changeme", "dummy", "fake", "1234", "123456",
}

HIGH_ENTROPY_ASSIGN_RE = re.compile(
    r"""\b(?:api[_-]?key|api[_-]?secret|client[_-]?secret|jwt[_-]?secret|signing[_-]?key|"""
    r"""private[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|webhook[_-]?secret|"""
    r"""encryption[_-]?key|master[_-]?key)\b\s*(?::=|=|:)\s*["']([A-Za-z0-9+/=_-]{24,128})["']""",
    re.IGNORECASE,
)
PURE_HEX_RE = re.compile(r"^[0-9a-fA-F]{32,128}$")
UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")

# ---------------------------------------------------------------------------
# 2. Supply Chain & Trojan Source
# ---------------------------------------------------------------------------
BIDI_CONTROL_CHARS = {
    "\u202a": "U+202A (LRE)",
    "\u202b": "U+202B (RLE)",
    "\u202c": "U+202C (PDF)",
    "\u202d": "U+202D (LRO)",
    "\u202e": "U+202E (RLO)",
    "\u2066": "U+2066 (LRI)",
    "\u2067": "U+2067 (RLI)",
    "\u2068": "U+2068 (FSI)",
    "\u2069": "U+2069 (PDI)",
    "\u200e": "U+200E (LRM)",
    "\u200f": "U+200F (RLM)",
    "\u061c": "U+061C (ALM)",
}

GHA_PRT_RE = re.compile(r"\bpull_request_target\b")
GHA_UNSAFE_REF_RE = re.compile(
    r"\$\{\{\s*(?:github\.event\.pull_request\.head\.(?:sha|ref)|github\.head_ref)\s*\}\}"
)
GHA_WRITE_ALL_RE = re.compile(r"^\s*permissions\s*:\s*write-all\b", re.IGNORECASE)
GHA_INPUT_EXPR_RE = re.compile(r"\$\{\{\s*inputs\.[A-Za-z0-9_.-]+\s*\}\}")
GHA_SECRETS_INHERIT_RE = re.compile(r"^\s*secrets\s*:\s*inherit\b", re.IGNORECASE)
GHA_USES_RE = re.compile(
    r"""^\s*(?:-\s+)?uses\s*:\s*["']?([A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+)@([^\s#"'`]+)"""
)
SHA40_RE = re.compile(r"^[0-9a-fA-F]{40}$")
GHA_FIRST_PARTY_OWNERS = {"actions", "github"}
GHA_MUTABLE_BRANCH_REFS = {"main", "master", "latest", "dev", "develop", "head"}

BINARY_PIPE_SH_RE = re.compile(
    r"\b(?:curl|wget)\b[^\n|]*https?://[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z|da|a)?sh\b",
    re.IGNORECASE,
)
BINARY_DL_OUT_RE = re.compile(
    r"\b(?:curl|wget)\b[^\n]*(?:\s-[A-Za-z]*[oO]\b|--output\b|--output-document\b)[^\n]*https?://"
    r"|\b(?:curl|wget)\b[^\n]*https?://[^\n]*(?:\s-[A-Za-z]*[oO]\b|--output\b|--output-document\b)",
    re.IGNORECASE,
)
CHMOD_EXEC_RE = re.compile(r"\bchmod\s+(?:[^\n]*\s)?(?:\+x|[0-7]*[1357][0-7]{0,2})\b")
INTEGRITY_CHECK_RE = re.compile(
    r"\b(?:sha256sum|sha512sum|shasum|cosign|gpg|gpgv|slsa-verifier|openssl\s+dgst)\b|--checksum\b",
    re.IGNORECASE,
)

PKG_LIFECYCLE_HOOK_RE = re.compile(
    r"""["'](?:preinstall|postinstall|install|prepare)["']\s*:\s*["']([^"']+)["']"""
)
PKG_SUSPICIOUS_CMD_RE = re.compile(
    r"(?:\b(?:curl|wget|powershell|pwsh|nc|ncat)\b|\b(?:bash|sh)\s+-c\b|"
    r"\bbase64\s+(?:-d|--decode)\b|\bnode\s+-e\b|\bpython3?\s+-c\b|\beval\s*\(|https?://)",
    re.IGNORECASE,
)

DEFAULT_ALLOWED_REGISTRIES: Set[str] = {
    "registry.npmjs.org",
    "registry.yarnpkg.com",
    "npm.pkg.github.com",
    "pypi.org",
    "files.pythonhosted.org",
    "proxy.golang.org",
    "sum.golang.org",
    "crates.io",
    "static.crates.io",
    "github.com",
    "codeload.github.com",
    "gitlab.com",
    "bitbucket.org",
    "registry.npmmirror.com",
}
LOCKFILE_URL_RE = re.compile(
    r"""(?:resolved["']?\s*[:=]\s*["']?|tarball["']?\s*[:=]\s*["']?|url["']?\s*[:=]\s*["']?)"""
    r"""((?:git\+)?https?://[^\s"'`>,}]+)"""
)
RAW_IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")

# ---------------------------------------------------------------------------
# 3. Crypto, TLS & CORS
# ---------------------------------------------------------------------------
TLS_BYPASS_RE = re.compile(
    r"\bInsecureSkipVerify\s*:\s*true\b"
    r"|\brejectUnauthorized\s*:\s*false\b"
    r"|\bNODE_TLS_REJECT_UNAUTHORIZED\s*=\s*[\"']?0[\"']?"
    r"|\bssl\._create_unverified_context\s*\("
    r"|\bverify\s*=\s*False\b"
)
HTTP_CALL_CTX_RE = re.compile(r"\b(?:requests|httpx|urllib|aiohttp|session|client)\b", re.IGNORECASE)

WEAK_HASH_RE = re.compile(
    r"\b(?:md5\.(?:New|Sum)|sha1\.(?:New|Sum)|hashlib\.(?:md5|sha1)|createHash\s*\(\s*[\"'](?:md5|sha1)[\"']\s*\))"
)
AUTH_CRYPTO_CTX_RE = re.compile(
    r"\b(?:password|passwd|pwd|secret|token|auth|hmac|sign|signature|credential|otp|session|apikey|api_key)\b",
    re.IGNORECASE,
)
JWT_UNSAFE_RE = re.compile(
    r"""\balgorithms\s*[:=]\s*\[[^\]]*["']none["']"""
    r"""|["']?verify_signature["']?\s*[:=]\s*(?:False|false)\b"""
    r"""|\bignoreExpiration\s*:\s*true\b""",
    re.IGNORECASE,
)
GO_MATH_RAND_RE = re.compile(r"""["']math/rand(?:/v2)?["']|\brand\.(?:Intn|Int63|Read|Uint64)\s*\(""")

CORS_WILDCARD_RE = re.compile(
    r"""(?:AllowOrigins?|allowedOrigins?|Access-Control-Allow-Origin|origin)\s*[:=]\s*(?:\[\s*)?["']\*["']""",
    re.IGNORECASE,
)
CORS_CREDS_RE = re.compile(
    r"""(?:AllowCredentials|allow_credentials|credentials|Access-Control-Allow-Credentials)\s*[:=]\s*(?:true|True|["']true["'])""",
    re.IGNORECASE,
)

# ---------------------------------------------------------------------------
# 4. Injection, SSRF, Path Traversal, XXE, PII Logging & LLM Prompt Injection
# ---------------------------------------------------------------------------
GO_CMD_INJ_RE = re.compile(
    r"""\bexec\.Command(?:Context)?\s*\([^)]*["'](?:sh|bash|zsh|/bin/sh|/bin/bash)["']\s*,\s*["']-c["']\s*,\s*(?!["'`][^"`']*["'`]\s*\))"""
)
JS_CMD_INJ_RE = re.compile(
    r"""\b(?:child_process\.exec|execSync|cp\.exec)\s*\(\s*(?:`[^`]*\$\{[^}]+\}|[^)]*\+)"""
    r"""|\bexec\s*\(\s*`[^`]*\$\{[^}]+\}"""
)
PY_CMD_INJ_RE = re.compile(
    r"""\b(?:os\.system|os\.popen)\s*\(\s*(?:f["']|[^)]*(?:\+|%|\.format\s*\())"""
)

CLOUD_METADATA_RE = re.compile(r"\b(?:169\.254\.169\.254|metadata\.google\.internal)\b", re.IGNORECASE)
OUTBOUND_HTTP_RE = re.compile(
    r"\b(?:http\.(?:Get|Post|Head|NewRequest(?:WithContext)?)|fetch|axios\.(?:get|post|put|delete|request)|"
    r"requests\.(?:get|post|put|delete|request)|httpx\.(?:get|post|request)|urllib\.request\.urlopen)\s*\("
)
UNTRUSTED_REQ_INPUT_RE = re.compile(
    r"\b(?:req\.(?:query|body|params)|r\.URL\.Query\s*\(|request\.(?:args|form|json|values|GET|POST)|"
    r"c\.(?:Query|Param|PostForm)\s*\(|ctx\.Query\s*\()"
)
SSRF_GUARD_RE = re.compile(
    r"\b(?:allowlist|whitelist|allowedHosts|allowedDomains|isSafeUrl|validateUrl|safeHost|parseAllowed)\b",
    re.IGNORECASE,
)

FILE_SINK_RE = re.compile(
    r"\b(?:os\.ReadFile|os\.Open|ioutil\.ReadFile|fs\.readFile(?:Sync)?|fs\.createReadStream|"
    r"res\.sendFile|send_file|open)\s*\("
)
PATH_GUARD_RE = re.compile(
    r"\b(?:filepath\.Rel|strings\.HasPrefix|startsWith|os\.path\.realpath|os\.path\.commonpath|"
    r"secure_filename|is_relative_to|resolveSafePath|safeJoin)\b"
)

XXE_UNSAFE_RE = re.compile(
    r"\bresolve_entities\s*=\s*True\b"
    r"|\bnoent\s*:\s*true\b"
    r"|\bsetExpandEntityReferences\s*\(\s*true\s*\)"
    r"|\bFEATURE_SECURE_PROCESSING\b[^;\n]*\bfalse\b"
)

LOG_CALL_RE = re.compile(
    r"\b(?:log|slog|zap|logger|console|logging)\.(?:Info|Infof|Infow|Debug|Debugf|Debugw|Warn|Warnf|"
    r"Error|Errorf|Print|Printf|Println|log|info|debug|warn|error)\s*\("
)
SENSITIVE_VAR_ARG_RE = re.compile(
    r"(?:,\s*|\{\s*|\(\s*|[\w.]+\.)\b("
    r"password|passwd|userPassword|rawPassword|secretKey|apiKey|api_key|"
    r"accessToken|access_token|refreshToken|refresh_token|privateKey|private_key|"
    r"creditCard|credit_card|cardNumber|cvv|ssn|authToken|auth_token"
    r")\b(?=\s*[,)\}\n.]|$)"
)
SENSITIVE_INTERP_RE = re.compile(
    r"""(?:\$\{|%s|%v|\{)\s*[A-Za-z0-9_.]*\b(?:password|passwd|secret_?key|api_?key|access_?token|refresh_?token|private_?key|credit_?card|cvv|ssn)\b""",
    re.IGNORECASE,
)
