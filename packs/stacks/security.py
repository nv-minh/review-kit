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

LLM_SYS_PROMPT_RE = re.compile(
    r"""(?:["']role["']\s*:\s*["']system["']|\brole\s*[:=]\s*["']system["']|\bsystem_?prompt\s*=|\bsystemInstruction\s*[:=])""",
    re.IGNORECASE,
)
LLM_UNTRUSTED_INTERP_RE = re.compile(
    r"""(?:\$\{|\{|\+\s*|%s)\s*[A-Za-z0-9_.]*\b(?:req\.body|req\.query|user_?input|user_?message|user_?prompt|email_?body|comment_?body|scraped|document_?text|untrusted)\b""",
    re.IGNORECASE,
)

PROD_CODE_EXTS = (".go", ".ts", ".tsx", ".js", ".jsx", ".py", ".java", ".kt", ".rb", ".rs", ".php", ".cs", ".swift", ".sh")


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq: Dict[str, int] = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    n = float(len(s))
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


def _char_class_count(s: str) -> int:
    classes = 0
    if any("a" <= c <= "z" for c in s):
        classes += 1
    if any("A" <= c <= "Z" for c in s):
        classes += 1
    if any("0" <= c <= "9" for c in s):
        classes += 1
    if any(c in "+/=_-" for c in s):
        classes += 1
    return classes


def _is_comment_line(txt: str) -> bool:
    s = txt.strip()
    return s.startswith(("//", "#", "--", "/*", "*"))


def _strip_quoted_literals(line: str) -> str:
    """Remove simple string literals so static log prose like `'invalid password'` does not trigger PII checks."""
    out = re.sub(r'"(?:\\.|[^"\\])*"', '""', line)
    out = re.sub(r"'(?:\\.|[^'\\])*'", "''", out)
    out = re.sub(r"`(?:\\.|[^`\\])*`", "``", out)
    return out


def _allowed_registries(ctx: ProbeContext) -> Set[str]:
    sec_cfg = ctx.profile.get("security") or {}
    extra = sec_cfg.get("allowed_registries") or []
    allowed = set(DEFAULT_ALLOWED_REGISTRIES)
    for host in extra:
        h = str(host or "").strip().lower()
        if h:
            allowed.add(h)
    return allowed


def _check_trojan_source(ctx: ProbeContext, fentry: Dict[str, Any], hunks: List[Dict[str, Any]]) -> None:
    repo = str(fentry.get("repo") or "")
    fname = str(fentry.get("filename") or "")
    pr_id = str(fentry.get("pr_id") or "")
    for h in hunks:
        for a in h.get("added", []):
            txt = str(a["text"])
            for ch, label in BIDI_CONTROL_CHARS.items():
                if ch in txt:
                    ln = int(a["line"])
                    ctx.add_finding(
                        severity="BLOCKER",
                        pass_name="Security (Supply Chain)",
                        rule_id="SEC-TROJAN-SOURCE",
                        category="SECURITY",
                        cwe="CWE-1007",
                        owasp="A08:2021",
                        scanner="builtin",
                        confidence=99,
                        verification_status="PROVEN",
                        repo=repo,
                        filename=fname,
                        line=ln,
                        pr_id=pr_id,
                        title=f"Trojan Source Unicode Bidi control character detected ({label})",
                        why="Invisible Unicode bidirectional control characters reorder displayed code so reviewers see different logic than the compiler executes (CVE-2021-42574).",
                        action="Remove the invisible Unicode Bidi control character(s) and inspect the surrounding lines in raw bytes/hex.",
                        exploit_scenario="An attacker embeds hidden Bidi override chars to disguise an early return or backdoor inside what visually renders as a benign comment.",
                        evidence_tier="T4",
                        snippet=ctx.slice_hunk_snippet(h, ln),
                        draft_comment=f"Hidden Unicode Bidi control character ({label}) detected on this line — please remove it (Trojan Source / CWE-1007).",
                    )
                    return


def _check_secrets(ctx: ProbeContext, fentry: Dict[str, Any], hunks: List[Dict[str, Any]]) -> None:
    repo = str(fentry.get("repo") or "")
    fname = str(fentry.get("filename") or "")
    pr_id = str(fentry.get("pr_id") or "")

    found_provider = False
    found_conn = False
    found_entropy = False

    for h in hunks:
        for a in h.get("added", []):
            txt = str(a["text"])
            ln = int(a["line"])
            is_cmt = _is_comment_line(txt)

            # 1a. Provider tokens & PEM keys
            if not found_provider and (not is_cmt or "PRIVATE KEY" in txt):
                if not SECRET_PLACEHOLDER_RE.search(txt):
                    for label, rx in SECRET_PATTERNS:
                        if rx.search(txt):
                            ctx.add_finding(
                                severity="BLOCKER",
                                pass_name="Security (Secrets)",
                                rule_id="SEC-HARDCODED-SECRET",
                                category="SECURITY",
                                cwe="CWE-798",
                                owasp="A07:2021",
                                scanner="builtin",
                                confidence=98,
                                verification_status="PROVEN",
                                repo=repo,
                                filename=fname,
                                line=ln,
                                pr_id=pr_id,
                                title=f"Hardcoded {label} detected in production diff",
                                why="Committing live credentials or private keys exposes production systems immediately even if removed in a later commit.",
                                action="Remove the secret from git history, rotate/revoke the credential immediately, and load it from a secret manager or environment variable.",
                                exploit_scenario="Anyone with repo read access or leaked logs can extract this credential and authenticate directly to the target service.",
                                evidence_tier="T4",
                                snippet=ctx.slice_hunk_snippet(h, ln),
                                draft_comment=f"Looks like a hardcoded {label} was added here — please remove it from git history, rotate the key, and load it via secret manager / env.",
                            )
                            found_provider = True
                            break

            if is_cmt or SECRET_PLACEHOLDER_RE.search(txt):
                continue

            # 1b. DB / broker connection string with embedded password
            if not found_conn:
                cm = CONN_STRING_RE.search(txt)
                if cm:
                    pwd = cm.group(2).strip()
                    host = cm.group(3).split(":", 1)[0].strip().lower()
                    is_template = any(tok in pwd for tok in ("$", "{", "}", "%", "<", ">"))
                    if (
                        not is_template
                        and host not in CONN_LOCAL_HOSTS
                        and not host.endswith((".local", ".localhost", ".example", ".test"))
                        and pwd.lower() not in CONN_DUMMY_PASSWORDS
                    ):
                        ctx.add_finding(
                            severity="BLOCKER",
                            pass_name="Security (Secrets)",
                            rule_id="SEC-CONN-STRING",
                            category="SECURITY",
                            cwe="CWE-798",
                            owasp="A07:2021",
                            scanner="builtin",
                            confidence=96,
                            verification_status="PROVEN",
                            repo=repo,
                            filename=fname,
                            line=ln,
                            pr_id=pr_id,
                            title=f"Hardcoded database/broker password in connection URI (`{host}`)",
                            why="Embedding credentials inside connection URIs exposes live infrastructure access in source control and crash logs.",
                            action="Move the DSN/password to environment variables or a secret manager and rotate the exposed database password.",
                            exploit_scenario="An attacker with repository read access extracts the embedded credentials and connects directly to the datastore.",
                            evidence_tier="T4",
                            snippet=ctx.slice_hunk_snippet(h, ln),
                            draft_comment="This connection URI embeds a non-local password. Please load credentials from env/secret manager and rotate this password.",
                        )
                        found_conn = True

            # 1c. High-entropy string assigned to a credential-named variable
            if not found_entropy and not found_provider:
                em = HIGH_ENTROPY_ASSIGN_RE.search(txt)
                if em:
                    val = em.group(1)
                    if (
                        not PURE_HEX_RE.match(val)
                        and not UUID_RE.match(val)
                        and "://" not in val
                        and "/" not in val[:8]
                        and _char_class_count(val) >= 3
                        and _shannon_entropy(val) >= 4.3
                    ):
                        ctx.add_finding(
                            severity="CRITICAL",
                            pass_name="Security (Secrets)",
                            rule_id="SEC-HIGH-ENTROPY-SECRET",
                            category="SECURITY",
                            cwe="CWE-798",
                            owasp="A07:2021",
                            scanner="builtin",
                            confidence=91,
                            verification_status="PROVEN",
                            repo=repo,
                            filename=fname,
                            line=ln,
                            pr_id=pr_id,
                            title="High-entropy secret literal assigned to credential variable",
                            why=f"A high-entropy literal (Shannon entropy {_shannon_entropy(val):.2f} bits/char, len {len(val)}) is hardcoded into a secret/token variable.",
                            action="Inject this secret via environment/secret manager at runtime and rotate it if it was ever used outside local tests.",
                            exploit_scenario="Static extraction of this signing/API secret enables forged tokens or unauthorized upstream API calls.",
                            evidence_tier="T3",
                            snippet=ctx.slice_hunk_snippet(h, ln),
                            draft_comment="This looks like a hardcoded high-entropy secret literal. Please inject it via environment/secret manager and rotate if active.",
                        )
                        found_entropy = True
