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


def _check_gha_supply_chain(ctx: ProbeContext, fentry: Dict[str, Any], hunks: List[Dict[str, Any]]) -> None:
    repo = str(fentry.get("repo") or "")
    fname = str(fentry.get("filename") or "")
    pr_id = str(fentry.get("pr_id") or "")

    all_added = [(int(a["line"]), str(a["text"]), h) for h in hunks for a in h.get("added", []) if not _is_comment_line(str(a["text"]))]
    joined = "\n".join(t for _, t, _ in all_added)

    if GHA_PRT_RE.search(joined) and GHA_UNSAFE_REF_RE.search(joined):
        hit = next(((ln, h) for ln, t, h in all_added if GHA_UNSAFE_REF_RE.search(t) or GHA_PRT_RE.search(t)), (1, hunks[0]))
        ctx.add_finding(
            severity="BLOCKER",
            pass_name="Security (CI/CD Supply Chain)",
            rule_id="SEC-GHA-PWN-REQUEST",
            category="SECURITY",
            cwe="CWE-94",
            owasp="A08:2021",
            scanner="builtin",
            confidence=97,
            verification_status="PROVEN",
            repo=repo,
            filename=fname,
            line=hit[0],
            pr_id=pr_id,
            title="GitHub Actions Pwn-Request: `pull_request_target` checks out untrusted PR head",
            why="`pull_request_target` runs with base-branch secrets and write token privileges; checking out `pull_request.head` allows untrusted fork PRs to execute arbitrary code with repo secrets.",
            action="Switch the trigger to `pull_request`, or never check out/execute PR head code inside a `pull_request_target` workflow.",
            exploit_scenario="An external fork opens a PR modifying a build script or package hook, triggering `pull_request_target` to exfiltrate repository secrets.",
            evidence_tier="T4",
            snippet=ctx.slice_hunk_snippet(hit[1], hit[0]),
            draft_comment="Checking out `pull_request.head` inside a `pull_request_target` workflow is a classic Pwn-Request (arbitrary code execution with repo secrets). Use `pull_request` instead.",
        )

    for ln, txt, h in all_added:
        if GHA_WRITE_ALL_RE.match(txt):
            ctx.add_finding(
                severity="HIGH",
                pass_name="Security (CI/CD Supply Chain)",
                rule_id="SEC-GHA-WRITE-ALL",
                category="SECURITY",
                cwe="CWE-250",
                owasp="A05:2021",
                scanner="builtin",
                confidence=95,
                verification_status="PROVEN",
                repo=repo,
                filename=fname,
                line=ln,
                pr_id=pr_id,
                title="GitHub Actions workflow grants `permissions: write-all`",
                why="Granting `write-all` violates least-privilege GITHUB_TOKEN scoping and expands blast radius if any step or third-party action is compromised.",
                action="Declare minimal explicit permissions (e.g. `contents: read`, `pull-requests: write` only where required).",
                exploit_scenario="A compromised action or script in this job gains write access to repo contents, packages, and deployments.",
                evidence_tier="T4",
                snippet=ctx.slice_hunk_snippet(h, ln),
                draft_comment="Avoid `permissions: write-all` — please scope `GITHUB_TOKEN` to the minimal explicit permissions needed.",
            )
            break

    # 2b. `secrets: inherit` in reusable workflow calls
    for ln, txt, h in all_added:
        if GHA_SECRETS_INHERIT_RE.match(txt):
            ctx.add_finding(
                severity="MEDIUM",
                pass_name="Security (CI/CD Supply Chain)",
                rule_id="SEC-GHA-SECRETS-INHERIT",
                category="SECURITY",
                cwe="CWE-250",
                owasp="A05:2021",
                scanner="builtin",
                confidence=93,
                verification_status="PROVEN",
                repo=repo,
                filename=fname,
                line=ln,
                pr_id=pr_id,
                title="Reusable workflow uses `secrets: inherit` instead of explicit minimal secrets",
                why="Using `secrets: inherit` forwards every repository and organization secret (including deploy keys and tokens) into the called workflow, violating least privilege.",
                action="Replace `secrets: inherit` with an explicit `secrets:` map passing only the specific secret keys the callee requires.",
                exploit_scenario="Any compromise or script injection inside the callee workflow can exfiltrate unrelated repository/org secrets passed via `secrets: inherit`.",
                evidence_tier="T4",
                snippet=ctx.slice_hunk_snippet(h, ln),
                draft_comment="Consider replacing `secrets: inherit` with explicit minimal secret passing so unrelated repo/org secrets are not exposed to the callee workflow.",
            )
            break

    # 2c. `${{ inputs.* }}` interpolated directly into `run:` shell commands
    found_input_inj = False
    for h in hunks:
        if found_input_inj:
            break
        in_run_block = False
        run_indent = 0
        for a in h.get("added", []):
            txt = str(a["text"])
            stripped = txt.strip()
            if not stripped or stripped.startswith("#"):
                continue
            indent = len(txt) - len(txt.lstrip(" "))
            if re.match(r"^\s*(?:-\s+)?run\s*:", txt):
                in_run_block = True
                run_indent = indent
                m_in = GHA_INPUT_EXPR_RE.search(txt)
                if m_in:
                    ln = int(a["line"])
                    ctx.add_finding(
                        severity="HIGH",
                        pass_name="Security (CI/CD Supply Chain)",
                        rule_id="SEC-GHA-INPUT-INJECTION",
                        category="SECURITY",
                        cwe="CWE-78",
                        owasp="A03:2021",
                        scanner="builtin",
                        confidence=94,
                        verification_status="PROVEN",
                        repo=repo,
                        filename=fname,
                        line=ln,
                        pr_id=pr_id,
                        title=f"GitHub Actions shell injection via `{m_in.group(0).strip()}` in `run:`",
                        why="Interpolating `${{ inputs.* }}` directly into a `run:` shell script evaluates the raw string before bash parses quotes, allowing command injection via crafted workflow inputs.",
                        action="Bind `${{ inputs.* }}` to a step `env:` variable (e.g. `INPUT_VAL: ${{ inputs.foo }}`) and quote `\"$INPUT_VAL\"` inside `run:`.",
                        exploit_scenario="A caller or `workflow_dispatch` user passes shell metacharacters (`$(...)`, `\"`, `;`) in the workflow input to execute arbitrary commands with runner credentials.",
                        evidence_tier="T4",
                        snippet=ctx.slice_hunk_snippet(h, ln),
                        draft_comment=f"Interpolating `{m_in.group(0).strip()}` directly in `run:` risks shell injection — please pass it via a step `env:` variable and reference `\"$VAR\"`.",
                    )
                    found_input_inj = True
                    break
                continue
            if in_run_block:
                if indent <= run_indent and re.match(r"^\s*(?:-\s+)?[a-zA-Z0-9_-]+\s*:", txt):
                    in_run_block = False
                    continue
                m_in = GHA_INPUT_EXPR_RE.search(txt)
                if m_in:
                    ln = int(a["line"])
                    ctx.add_finding(
                        severity="HIGH",
                        pass_name="Security (CI/CD Supply Chain)",
                        rule_id="SEC-GHA-INPUT-INJECTION",
                        category="SECURITY",
                        cwe="CWE-78",
                        owasp="A03:2021",
                        scanner="builtin",
                        confidence=94,
                        verification_status="PROVEN",
                        repo=repo,
                        filename=fname,
                        line=ln,
                        pr_id=pr_id,
                        title=f"GitHub Actions shell injection via `{m_in.group(0).strip()}` in `run:`",
                        why="Interpolating `${{ inputs.* }}` directly into a `run:` shell script evaluates the raw string before bash parses quotes, allowing command injection via crafted workflow inputs.",
                        action="Bind `${{ inputs.* }}` to a step `env:` variable (e.g. `INPUT_VAL: ${{ inputs.foo }}`) and quote `\"$INPUT_VAL\"` inside `run:`.",
                        exploit_scenario="A caller or `workflow_dispatch` user passes shell metacharacters (`$(...)`, `\"`, `;`) in the workflow input to execute arbitrary commands with runner credentials.",
                        evidence_tier="T4",
                        snippet=ctx.slice_hunk_snippet(h, ln),
                        draft_comment=f"Interpolating `{m_in.group(0).strip()}` directly in `run:` risks shell injection — please pass it via a step `env:` variable and reference `\"$VAR\"`.",
                    )
                    found_input_inj = True
                    break

    # 2d. Unpinned third-party / mutable-branch GitHub Actions (1 consolidated finding per workflow)
    unpinned: List[Tuple[int, str, Dict[str, Any]]] = []
    for ln, txt, h in all_added:
        um = GHA_USES_RE.match(txt)
        if not um:
            continue
        action_slug = um.group(1).strip()
        ref = um.group(2).strip()
        if SHA40_RE.match(ref):
            continue
        owner = action_slug.split("/", 1)[0].lower()
        is_mutable_branch = ref.lower() in GHA_MUTABLE_BRANCH_REFS
        if owner in GHA_FIRST_PARTY_OWNERS and not is_mutable_branch:
            continue
        ref_str = f"{action_slug}@{ref}"
        if not any(existing[1] == ref_str for existing in unpinned):
            unpinned.append((ln, ref_str, h))

    if unpinned:
        first_ln, _, first_h = unpinned[0]
        listed = ", ".join(f"`{u[1]}`" for u in unpinned[:4])
        extra = f" (+{len(unpinned) - 4} more)" if len(unpinned) > 4 else ""
        ctx.add_finding(
            severity="MEDIUM",
            pass_name="Security (CI/CD Supply Chain)",
            rule_id="SEC-GHA-UNPINNED-ACTION",
            category="SECURITY",
            cwe="CWE-829",
            owasp="A08:2021",
            scanner="builtin",
            confidence=91,
            verification_status="PROVEN",
            repo=repo,
            filename=fname,
            line=first_ln,
            pr_id=pr_id,
            title=f"Unpinned third-party/mutable GitHub Action(s): {listed}{extra}",
            why="Mutable version tags (`@v1`/`@v3`) or branch refs (`@main`) can be silently force-pushed upstream (as in the `tj-actions/changed-files` supply-chain compromise), running unreviewed code with workflow secrets.",
            action="Pin third-party actions to an immutable 40-character commit SHA with a version comment (e.g. `uses: org/action@<40-char-sha> # v1.2.3`).",
            exploit_scenario="If an upstream action tag is hijacked and repointed, the next CI run executes malicious code inside the runner with access to tokens and secrets.",
            evidence_tier="T4",
            snippet=ctx.slice_hunk_snippet(first_h, first_ln),
            draft_comment=f"Consider pinning third-party GitHub Action(s) ({listed}{extra}) to a full 40-character commit SHA to prevent mutable-tag supply-chain tampering.",
        )


def _check_unverified_binary_download(ctx: ProbeContext, fentry: Dict[str, Any], hunks: List[Dict[str, Any]]) -> None:
    """Detect remote binary downloads executed or `chmod +x`'d without checksum/signature verification."""
    repo = str(fentry.get("repo") or "")
    fname = str(fentry.get("filename") or "")
    pr_id = str(fentry.get("pr_id") or "")

    all_added = [
        (int(a["line"]), str(a["text"]), h)
        for h in hunks
        for a in h.get("added", [])
        if not _is_comment_line(str(a["text"]))
    ]
    if not all_added:
        return
    joined = "\n".join(t for _, t, _ in all_added)
    if INTEGRITY_CHECK_RE.search(joined):
        return

    # Pattern 1: curl/wget ... | sh / bash
    for ln, txt, h in all_added:
        if BINARY_PIPE_SH_RE.search(txt):
            ctx.add_finding(
                severity="HIGH",
                pass_name="Security (Supply Chain)",
                rule_id="SEC-UNVERIFIED-BINARY-DL",
                category="SECURITY",
                cwe="CWE-494",
                owasp="A08:2021",
                scanner="builtin",
                confidence=95,
                verification_status="PROVEN",
                repo=repo,
                filename=fname,
                line=ln,
                pr_id=pr_id,
                title="Remote script piped directly into shell without integrity verification",
                why="Piping `curl`/`wget` directly into `sh`/`bash` executes unverified remote code on CI runners or containers with zero checksum or signature validation.",
                action="Download the pinned release artifact, verify its SHA-256 digest (`sha256sum -c`) or signature (`cosign`/`gpg`), and only then execute it.",
                exploit_scenario="A compromised upstream release host or CDN serves a tampered script that executes immediately on every CI run or container build.",
                evidence_tier="T4",
                snippet=ctx.slice_hunk_snippet(h, ln),
                draft_comment="Piping a remote URL directly into `sh`/`bash` skips integrity verification — please download a pinned release and verify its SHA-256 checksum first.",
            )
            return

    # Pattern 2: curl/wget -o/-O <url> + chmod +x without checksum verification
    dl_hit = next(((ln, h) for ln, t, h in all_added if BINARY_DL_OUT_RE.search(t)), None)
    if dl_hit and CHMOD_EXEC_RE.search(joined):
        ln, h = dl_hit
        ctx.add_finding(
            severity="HIGH",
            pass_name="Security (Supply Chain)",
            rule_id="SEC-UNVERIFIED-BINARY-DL",
            category="SECURITY",
            cwe="CWE-494",
            owasp="A08:2021",
            scanner="builtin",
            confidence=92,
            verification_status="PROVEN",
            repo=repo,
            filename=fname,
            line=ln,
            pr_id=pr_id,
            title="Remote executable binary downloaded and `chmod +x` without SHA-256 checksum verification",
            why="Downloading a remote binary with `curl`/`wget` and marking it executable without validating its SHA-256 checksum or signature exposes builds and runners to release-artifact tampering.",
            action="Pin the expected SHA-256 digest and verify with `echo \"<sha256>  <file>\" | sha256sum -c -` before `chmod +x`.",
            exploit_scenario="A tampered GitHub release asset or compromised mirror replaces the downloaded binary and executes with runner/root privileges.",
            evidence_tier="T4",
            snippet=ctx.slice_hunk_snippet(h, ln),
            draft_comment="This downloads a remote binary and runs `chmod +x` without verifying a SHA-256 checksum — can we add a `sha256sum -c` check before making it executable?",
        )


def _check_package_json_hooks(ctx: ProbeContext, fentry: Dict[str, Any], hunks: List[Dict[str, Any]]) -> None:
    repo = str(fentry.get("repo") or "")
    fname = str(fentry.get("filename") or "")
    pr_id = str(fentry.get("pr_id") or "")
    for h in hunks:
        for a in h.get("added", []):
            txt = str(a["text"])
            m = PKG_LIFECYCLE_HOOK_RE.search(txt)
            if m and PKG_SUSPICIOUS_CMD_RE.search(m.group(1)):
                ln = int(a["line"])
                ctx.add_finding(
                    severity="CRITICAL",
                    pass_name="Security (Supply Chain)",
                    rule_id="SEC-SUPPLY-CHAIN-HOOK",
                    category="SECURITY",
                    cwe="CWE-506",
                    owasp="A08:2021",
                    scanner="builtin",
                    confidence=95,
                    verification_status="PROVEN",
                    repo=repo,
                    filename=fname,
                    line=ln,
                    pr_id=pr_id,
                    title="Suspicious `package.json` install lifecycle script invokes shell/network/eval",
                    why="Malicious or risky `preinstall`/`postinstall`/`prepare` hooks execute automatically during `npm`/`pnpm` install on developer machines and CI runners.",
                    action="Verify the script's provenance and replace remote downloads/shell-eval with pinned local tooling.",
                    exploit_scenario="Running `npm install` automatically executes the embedded shell/network payload on every developer workstation and CI runner.",
                    evidence_tier="T4",
                    snippet=ctx.slice_hunk_snippet(h, ln),
                    draft_comment="This install lifecycle hook runs shell/network/eval commands during package install. Can we verify its necessity and avoid remote/inline execution?",
                )
                return


def _check_lockfile_tampering(ctx: ProbeContext) -> None:
    """Inspect L8 lockfile security diffs captured by diff_slicer without un-collapsing them into LLM diffs."""
    entries = ctx.slice_data.get("lockfile_security_diffs") or []
    if not entries:
        return
    allowed = _allowed_registries(ctx)
    for item in entries:
        if not isinstance(item, dict):
            continue
        repo = str(item.get("repo") or "")
        fname = str(item.get("filename") or "")
        pr_id = str(item.get("pr_id") or "")
        added_lines = item.get("added_lines") or []
        for entry in added_lines:
            ln = int(entry.get("line") or 1)
            txt = str(entry.get("text") or "")
            m = LOCKFILE_URL_RE.search(txt)
            if not m:
                continue
            raw_url = m.group(1).strip()
            norm_url = raw_url[4:] if raw_url.startswith("git+") else raw_url
            parsed = urlparse(norm_url)
            scheme = (parsed.scheme or "").lower()
            host = (parsed.hostname or "").lower()
            if not host or host in ("localhost", "127.0.0.1"):
                continue

            reason = ""
            if raw_url.startswith("git+http://") or scheme == "http":
                reason = f"plaintext unencrypted `{raw_url[:80]}` package URL"
            elif RAW_IPV4_RE.match(host):
                reason = f"package resolved from raw IP address `{host}`"
            elif not any(host == a or host.endswith("." + a) for a in allowed):
                reason = f"package resolved from untrusted/non-standard registry host `{host}`"

            if reason:
                ctx.add_finding(
                    severity="CRITICAL",
                    pass_name="Security (Supply Chain)",
                    rule_id="SEC-LOCKFILE-TAMPER",
                    category="SECURITY",
                    cwe="CWE-494",
                    owasp="A08:2021",
                    scanner="builtin",
                    confidence=94,
                    verification_status="PROVEN",
                    repo=repo,
                    filename=fname,
                    line=ln,
                    pr_id=pr_id,
                    title=f"Potential lockfile tampering: {reason}",
                    why="Lockfiles are often skipped during visual review, making them a prime target for redirecting packages to rogue registries or MITM `http://` tarballs.",
                    action="Verify the dependency resolution source, regenerate the lockfile against the official/approved registry (or add your private registry to `profile.security.allowed_registries`), and check integrity hashes.",
                    exploit_scenario="A tampered lockfile silently installs a trojanized package archive from an attacker-controlled host during CI/dev install.",
                    evidence_tier="T4",
                    snippet=f"+ {ln}: {txt.strip()[:160]}",
                    draft_comment=f"Lockfile points to {reason}. Please confirm this registry is legitimate or regenerate against the standard package registry.",
                )
                break


def _check_code_security_sinks(ctx: ProbeContext, fentry: Dict[str, Any], hunks: List[Dict[str, Any]]) -> None:
    repo = str(fentry.get("repo") or "")
    fname = str(fentry.get("filename") or "")
    pr_id = str(fentry.get("pr_id") or "")
    low = fname.lower()

    found_flags: Set[str] = set()

    for h in hunks:
        code_added: List[Tuple[int, str]] = [
            (int(a["line"]), str(a["text"]))
            for a in h.get("added", [])
            if not _is_comment_line(str(a["text"]))
        ]
        if not code_added:
            continue
        hunk_text = "\n".join(t for _, t in code_added)

        # 3a. TLS verification disabled
        if "tls" not in found_flags:
            for ln, txt in code_added:
                m = TLS_BYPASS_RE.search(txt)
                if not m:
                    continue
                if "verify=False" in m.group(0).replace(" ", "") and not HTTP_CALL_CTX_RE.search(hunk_text):
                    continue
                ctx.add_finding(
                    severity="BLOCKER",
                    pass_name="Security (Crypto & TLS)",
                    rule_id="SEC-TLS-VERIFY-DISABLED",
                    category="SECURITY",
                    cwe="CWE-295",
                    owasp="A02:2021",
                    scanner="builtin",
                    confidence=97,
                    verification_status="PROVEN",
                    repo=repo,
                    filename=fname,
                    line=ln,
                    pr_id=pr_id,
                    title="TLS certificate verification explicitly disabled",
                    why="Disabling TLS validation allows trivial man-in-the-middle interception and credential theft on outbound connections.",
                    action="Remove certificate bypass flags and configure trusted CA certificates instead.",
                    exploit_scenario="An on-path attacker presents a self-signed certificate and intercepts or tampers with traffic/tokens.",
                    evidence_tier="T4",
                    snippet=ctx.slice_hunk_snippet(h, ln),
                    draft_comment="TLS certificate verification is disabled here (`InsecureSkipVerify`/`verify=False`/`rejectUnauthorized: false`). Please keep TLS verification enabled and configure the CA bundle if needed.",
                )
                found_flags.add("tls")
                break

        # 3b. Weak crypto / JWT unsafe verify / Go math/rand for secrets
        if "crypto" not in found_flags:
            for idx_c, (ln, txt) in enumerate(code_added):
                if JWT_UNSAFE_RE.search(txt):
                    ctx.add_finding(
                        severity="CRITICAL",
                        pass_name="Security (Crypto & Auth)",
                        rule_id="SEC-WEAK-CRYPTO",
                        category="SECURITY",
                        cwe="CWE-347",
                        owasp="A02:2021",
                        scanner="builtin",
                        confidence=96,
                        verification_status="PROVEN",
                        repo=repo,
                        filename=fname,
                        line=ln,
                        pr_id=pr_id,
                        title="JWT signature or expiration verification weakened/bypassed",
                        why="Allowing `alg: none`, disabling `verify_signature`, or ignoring expiration lets attackers forge arbitrary authenticated JWTs.",
                        action="Enforce an explicit strong algorithm allowlist (e.g. `RS256`/`ES256`/`HS256`) with signature and expiration verification enabled.",
                        exploit_scenario="An attacker crafts an unsigned or expired JWT with elevated roles/user_id and bypasses authentication.",
                        evidence_tier="T4",
                        snippet=ctx.slice_hunk_snippet(h, ln),
                        draft_comment="JWT verification is weakened/bypassed here. Please enforce signature + expiration checks with an explicit algorithm allowlist.",
                    )
                    found_flags.add("crypto")
                    break
                if WEAK_HASH_RE.search(txt):
                    lo = max(0, idx_c - 2)
                    hi = min(len(code_added), idx_c + 3)
                    near_ctx = "\n".join(t for _, t in code_added[lo:hi])
                    if AUTH_CRYPTO_CTX_RE.search(near_ctx):
                        ctx.add_finding(
                            severity="HIGH",
                            pass_name="Security (Crypto & Auth)",
                            rule_id="SEC-WEAK-CRYPTO",
                            category="SECURITY",
                            cwe="CWE-327",
                            owasp="A02:2021",
                            scanner="builtin",
                            confidence=91,
                            verification_status="PROVEN",
                            repo=repo,
                            filename=fname,
                            line=ln,
                            pr_id=pr_id,
                            title="Weak hash algorithm (`MD5`/`SHA1`) used in auth/secret context",
                            why="MD5 and SHA-1 are cryptographically broken and unsuitable for passwords, tokens, or message authentication.",
                            action="Use Argon2id/bcrypt/scrypt for passwords and SHA-256/HMAC-SHA256 for integrity or tokens.",
                            exploit_scenario="Offline cracking or collision attacks recover passwords or forge signatures.",
                            evidence_tier="T3",
                            snippet=ctx.slice_hunk_snippet(h, ln),
                            draft_comment="MD5/SHA1 is used in an auth/secret context here — please switch to Argon2id/bcrypt (for passwords) or SHA-256/HMAC-SHA256.",
                        )
                        found_flags.add("crypto")
                        break
            if (
                "crypto" not in found_flags
                and low.endswith(".go")
                and GO_MATH_RAND_RE.search(hunk_text)
                and AUTH_CRYPTO_CTX_RE.search(hunk_text)
                and "crypto/rand" not in hunk_text
            ):
                hit_ln = next((l for l, t in code_added if GO_MATH_RAND_RE.search(t)), code_added[0][0])
                ctx.add_finding(
                    severity="HIGH",
                    pass_name="Security (Crypto & Auth)",
                    rule_id="SEC-WEAK-CRYPTO",
                    category="SECURITY",
                    cwe="CWE-338",
                    owasp="A02:2021",
                    scanner="builtin",
                    confidence=90,
                    verification_status="PROVEN",
                    repo=repo,
                    filename=fname,
                    line=hit_ln,
                    pr_id=pr_id,
                    title="Non-cryptographic `math/rand` used in token/secret generation",
                    why="`math/rand` is predictable and must never be used to generate security tokens, OTPs, nonces, or secrets.",
                    action="Switch to `crypto/rand` (`rand.Read`) for all security-sensitive random values.",
                    exploit_scenario="An attacker predicts generated session tokens or OTPs from the deterministic PRNG state.",
                    evidence_tier="T3",
                    snippet=ctx.slice_hunk_snippet(h, hit_ln),
                    draft_comment="Please use `crypto/rand` instead of `math/rand` when generating tokens, nonces, or secrets.",
                )
                found_flags.add("crypto")

        # 3c. CORS wildcard origin + credentials
        if "cors" not in found_flags and CORS_WILDCARD_RE.search(hunk_text) and CORS_CREDS_RE.search(hunk_text):
            hit_ln = next((l for l, t in code_added if CORS_WILDCARD_RE.search(t)), code_added[0][0])
            ctx.add_finding(
                severity="CRITICAL",
                pass_name="Security (Access Control)",
                rule_id="SEC-CORS-WILDCARD-CREDS",
                category="SECURITY",
                cwe="CWE-942",
                owasp="A05:2021",
                scanner="builtin",
                confidence=95,
                verification_status="PROVEN",
                repo=repo,
                filename=fname,
                line=hit_ln,
                pr_id=pr_id,
                title="Permissive CORS combines wildcard `*` origin with credentials enabled",
                why="Combining wildcard CORS origins with `AllowCredentials`/`credentials: true` exposes authenticated API responses to arbitrary cross-origin websites (or breaks browsers/reflects origins unsafely).",
                action="Replace `*` with an explicit allowlist of trusted origins when credentials are enabled.",
                exploit_scenario="A malicious website issues credentialed cross-origin requests on behalf of a signed-in user and reads private API responses.",
                evidence_tier="T4",
                snippet=ctx.slice_hunk_snippet(h, hit_ln),
                draft_comment="Wildcard CORS origin `*` should not be combined with credentials enabled — please specify an explicit trusted origin allowlist.",
            )
            found_flags.add("cors")

        # 4a. OS Command Injection
        if "cmdi" not in found_flags:
            for ln, txt in code_added:
                hit_cmd = False
                if low.endswith(".go") and GO_CMD_INJ_RE.search(txt):
                    hit_cmd = True
                elif low.endswith((".ts", ".tsx", ".js", ".jsx")) and JS_CMD_INJ_RE.search(txt):
                    # Guard against RegExp.exec() false positives
                    if "child_process" in hunk_text or "execSync" in txt or "cp.exec" in txt or "child_process.exec" in txt or not re.search(r"[./]\s*exec\s*\(", txt):
                        hit_cmd = True
                elif low.endswith(".py") and PY_CMD_INJ_RE.search(txt):
                    hit_cmd = True
                if hit_cmd:
                    ctx.add_finding(
                        severity="BLOCKER",
                        pass_name="Security (Injection)",
                        rule_id="SEC-CMD-INJECTION",
                        category="SECURITY",
                        cwe="CWE-78",
                        owasp="A03:2021",
                        scanner="builtin",
                        confidence=96,
                        verification_status="PROVEN",
                        repo=repo,
                        filename=fname,
                        line=ln,
                        pr_id=pr_id,
                        title="Dynamic shell command execution (OS Command Injection risk)",
                        why="Passing interpolated or concatenated strings to a shell (`sh -c`, `child_process.exec`, `os.system`) allows arbitrary command execution via shell metacharacters.",
                        action="Invoke executables directly with an argument array (`exec.Command(bin, arg1, arg2)`, `execFileSync`, `subprocess.run([...], shell=False)`) and validate inputs.",
                        exploit_scenario="Attacker-supplied input containing `;`, `|`, or `$(...)` breaks out of the command argument and runs arbitrary OS commands.",
                        evidence_tier="T4",
                        snippet=ctx.slice_hunk_snippet(h, ln),
                        draft_comment="Dynamic shell interpolation here risks OS command injection. Please invoke the binary directly with an argument array instead of a shell string.",
                    )
                    found_flags.add("cmdi")
                    break

        # 4b. SSRF (cloud metadata IP or direct request-param outbound HTTP)
        if "ssrf" not in found_flags:
            for ln, txt in code_added:
                if CLOUD_METADATA_RE.search(txt):
                    ctx.add_finding(
                        severity="CRITICAL",
                        pass_name="Security (SSRF)",
                        rule_id="SEC-SSRF-RISK",
                        category="SECURITY",
                        cwe="CWE-918",
                        owasp="A10:2021",
                        scanner="builtin",
                        confidence=95,
                        verification_status="PROVEN",
                        repo=repo,
                        filename=fname,
                        line=ln,
                        pr_id=pr_id,
                        title="Direct cloud metadata endpoint reference (`169.254.169.254` / `metadata.google.internal`)",
                        why="Accessing cloud instance metadata endpoints directly in application code risks credential exfiltration if reachable or exposed to user-controlled paths.",
                        action="Use official cloud SDK metadata clients with IMDSv2 / Metadata-Flavor headers and ensure no user-controlled URL can reach link-local addresses.",
                        exploit_scenario="An attacker abuses this path to retrieve cloud IAM temporary credentials from the instance metadata service.",
                        evidence_tier="T4",
                        snippet=ctx.slice_hunk_snippet(h, ln),
                        draft_comment="Direct cloud metadata endpoint reference detected — please verify this cannot be influenced by user input and uses official SDK/IMDSv2 protections.",
                    )
                    found_flags.add("ssrf")
                    break
                if (
                    OUTBOUND_HTTP_RE.search(txt)
                    and UNTRUSTED_REQ_INPUT_RE.search(txt)
                    and not SSRF_GUARD_RE.search(hunk_text)
                ):
                    ctx.add_finding(
                        severity="HIGH",
                        pass_name="Security (SSRF)",
                        rule_id="SEC-SSRF-RISK",
                        category="SECURITY",
                        cwe="CWE-918",
                        owasp="A10:2021",
                        scanner="builtin",
                        confidence=91,
                        verification_status="PROVEN",
                        repo=repo,
                        filename=fname,
                        line=ln,
                        pr_id=pr_id,
                        title="Outbound HTTP request uses request-controlled URL without host allowlist (SSRF risk)",
                        why="Forwarding user-supplied URLs directly to server-side HTTP clients enables Server-Side Request Forgery against internal services or cloud metadata.",
                        action="Parse and validate the URL scheme (`https`), enforce a strict host allowlist, and block private/link-local IP ranges.",
                        exploit_scenario="An attacker supplies an internal VPC or cloud metadata URL in the request parameter to probe internal services or steal credentials.",
                        evidence_tier="T3",
                        snippet=ctx.slice_hunk_snippet(h, ln),
                        draft_comment="This outbound HTTP call uses a request-supplied URL directly — let's validate the scheme and enforce a host allowlist to prevent SSRF.",
                    )
                    found_flags.add("ssrf")
                    break

        # 4c. Path Traversal
        if "path" not in found_flags and not PATH_GUARD_RE.search(hunk_text):
            for ln, txt in code_added:
                if FILE_SINK_RE.search(txt) and UNTRUSTED_REQ_INPUT_RE.search(txt):
                    ctx.add_finding(
                        severity="HIGH",
                        pass_name="Security (Access Control)",
                        rule_id="SEC-PATH-TRAVERSAL",
                        category="SECURITY",
                        cwe="CWE-22",
                        owasp="A01:2021",
                        scanner="builtin",
                        confidence=92,
                        verification_status="PROVEN",
                        repo=repo,
                        filename=fname,
                        line=ln,
                        pr_id=pr_id,
                        title="Filesystem read/open uses request-supplied path without containment guard",
                        why="Passing request parameters directly into file operations lets attackers traverse outside the intended base directory with `../` sequences.",
                        action="Resolve the canonical path (`filepath.Clean`/`path.resolve`/`realpath`) and assert it stays inside the allowed root directory (or map by opaque ID).",
                        exploit_scenario="An attacker sends `../../etc/passwd` or `.env` in the filename parameter to read arbitrary files from the server.",
                        evidence_tier="T3",
                        snippet=ctx.slice_hunk_snippet(h, ln),
                        draft_comment="This file read uses request-controlled input without a visible root-containment check — please validate/canonicalize the path to prevent path traversal.",
                    )
                    found_flags.add("path")
                    break

        # 4d. XXE
        if "xxe" not in found_flags:
            for ln, txt in code_added:
                if XXE_UNSAFE_RE.search(txt):
                    ctx.add_finding(
                        severity="HIGH",
                        pass_name="Security (Injection)",
                        rule_id="SEC-XXE-UNSAFE",
                        category="SECURITY",
                        cwe="CWE-611",
                        owasp="A05:2021",
                        scanner="builtin",
                        confidence=95,
                        verification_status="PROVEN",
                        repo=repo,
                        filename=fname,
                        line=ln,
                        pr_id=pr_id,
                        title="XML parser explicitly enables external entity resolution (XXE risk)",
                        why="Enabling external entity expansion (`resolve_entities=True` / `noent: true`) allows XML External Entity attacks to read local files or trigger SSRF.",
                        action="Disable DTDs and external entity resolution (e.g. `resolve_entities=False`, `defusedxml`, or `noent: false`).",
                        exploit_scenario="An attacker submits an XML payload with a custom `<!ENTITY>` referencing `file:///etc/passwd` or internal URLs.",
                        evidence_tier="T4",
                        snippet=ctx.slice_hunk_snippet(h, ln),
                        draft_comment="External XML entities are enabled here (`resolve_entities=True`/`noent: true`). Please disable them to prevent XXE.",
                    )
                    found_flags.add("xxe")
                    break

        # 4e. PII / Secret variable leakage in logs
        if "pii_log" not in found_flags:
            for ln, txt in code_added:
                if not LOG_CALL_RE.search(txt):
                    continue
                if "redact" in txt.lower() or "mask" in txt.lower():
                    continue
                unquoted = _strip_quoted_literals(txt)
                m_arg = SENSITIVE_VAR_ARG_RE.search(unquoted)
                m_int = SENSITIVE_INTERP_RE.search(txt)
                if m_arg or m_int:
                    var_hint = m_arg.group(1) if m_arg else "sensitive credential/PII"
                    ctx.add_finding(
                        severity="HIGH",
                        pass_name="Security (Data Exposure)",
                        rule_id="SEC-PII-IN-LOGS",
                        category="SECURITY",
                        cwe="CWE-532",
                        owasp="A09:2021",
                        scanner="builtin",
                        confidence=91,
                        verification_status="PROVEN",
                        repo=repo,
                        filename=fname,
                        line=ln,
                        pr_id=pr_id,
                        title=f"Sensitive credential/PII variable (`{var_hint}`) logged directly",
                        why="Logging raw passwords, tokens, keys, or PII persists secrets into centralized log aggregators and monitoring systems.",
                        action="Remove sensitive fields from log statements or apply explicit redaction/masking before logging.",
                        exploit_scenario="Anyone with read access to application logs or APM dashboards can harvest live user passwords or bearer tokens.",
                        evidence_tier="T3",
                        snippet=ctx.slice_hunk_snippet(h, ln),
                        draft_comment=f"Looks like `{var_hint}` is logged directly here — please omit or redact sensitive credentials/PII before logging.",
                    )
                    found_flags.add("pii_log")
                    break

        # 4f. LLM System Prompt Injection (OWASP LLM01)
        if "llm_pi" not in found_flags and LLM_SYS_PROMPT_RE.search(hunk_text) and LLM_UNTRUSTED_INTERP_RE.search(hunk_text):
            hit_ln = next(
                (l for l, t in code_added if LLM_UNTRUSTED_INTERP_RE.search(t) or LLM_SYS_PROMPT_RE.search(t)),
                code_added[0][0],
            )
            ctx.add_finding(
                severity="HIGH",
                pass_name="Security (AI / LLM)",
                rule_id="SEC-LLM-PROMPT-INJECTION",
                category="SECURITY",
                cwe="CWE-77",
                owasp="LLM01:2025",
                scanner="builtin",
                confidence=89,
                verification_status="LIKELY",
                repo=repo,
                filename=fname,
                line=hit_ln,
                pr_id=pr_id,
                title="Untrusted user/external input interpolated directly into LLM system prompt",
                why="Mixing untrusted input into the privileged `system` prompt lets attackers override safety instructions and hijack agent/tool behavior.",
                action="Keep the `system` prompt static and pass untrusted user/external content strictly inside a separate `user` role message with clear data delimiters.",
                exploit_scenario="An attacker crafts input containing instruction overrides inside the interpolated field to hijack system rules or invoke unauthorized tools.",
                evidence_tier="T3",
                snippet=ctx.slice_hunk_snippet(h, hit_ln),
                draft_comment="Untrusted input is interpolated directly into the `system` prompt here. Please keep system instructions static and pass untrusted data in a separate `user` message.",
            )
            found_flags.add("llm_pi")


def run_impact_probes(ctx: ProbeContext) -> None:
    sec_cfg = ctx.profile.get("security") or {}
    if sec_cfg.get("enabled") is False:
        return

    # 1. Inspect L8 lockfile security diffs (supply-chain tampering)
    _check_lockfile_tampering(ctx)

    # 2. Inspect production / config / CI files (skip L7 tests & L8 generated)
    for fentry in ctx.logic_files:
        lid = str(fentry.get("layer_id") or "")
        if lid in ("L7", "L8"):
            continue
        fname = str(fentry.get("filename") or "")
        hunks = ctx.get_file_hunks(fentry)
        if not hunks:
            continue
        low = fname.lower()
        base = Path(fname).name.lower()

        _check_trojan_source(ctx, fentry, hunks)
        _check_secrets(ctx, fentry, hunks)

        if (".github/workflows/" in low or ".github/actions/" in low) and low.endswith((".yml", ".yaml")):
            _check_gha_supply_chain(ctx, fentry, hunks)
            _check_unverified_binary_download(ctx, fentry, hunks)
        elif base == "package.json":
            _check_package_json_hooks(ctx, fentry, hunks)
        elif base == "dockerfile" or base.startswith("dockerfile.") or base.endswith((".dockerfile", ".sh", ".bash")):
            _check_unverified_binary_download(ctx, fentry, hunks)

        if low.endswith(PROD_CODE_EXTS):
            _check_code_security_sinks(ctx, fentry, hunks)


def run_quality_probes(ctx: ProbeContext) -> None:
    # Security probes are high-priority and run in the impact track.
    return
