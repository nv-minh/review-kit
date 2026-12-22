#!/usr/bin/env python3
"""Built-in Zero-Dependency Diff Security Stack Pack (`security`).

Always-active deterministic Layer 1 security probes (Python 3.9+ stdlib only,
100% offline, strict FP=0 placeholder & context guards):
Scope: the review layer (L0..L8) does not decide what is scanned.
L7 is also the fallback for unrecognised extensions, so path rules do: production/config files get every probe,
tests/fixtures/mocks get credential probes at reduced severity, docs get known-format tokens only (see `classify_security_scope`).
Generated code gets the probes for known-format tokens, hidden characters and dangerous calls.
Detected credentials are never echoed back: finding snippets show the first four characters plus `***`.
Heuristic regexes see at most `core.regex_guard.MAX_LINE_LEN` characters of a line.

  - Secrets & Credentials:
      * SEC-HARDCODED-SECRET (BLOCKER, CWE-798): 15+ live provider token & PEM key patterns
      * SEC-CONN-STRING (BLOCKER, CWE-798): DB/broker URIs with embedded non-local passwords; HIGH for web addresses
      * SEC-HIGH-ENTROPY-SECRET (CRITICAL, CWE-798): high-entropy strings assigned to secret vars
  - Supply-Chain & CI/CD Anti-Tampering:
      * SEC-TROJAN-SOURCE (BLOCKER, CWE-1007): Unicode Bidi override / invisible control chars; HIGH for code far to the right
      * SEC-GHA-PWN-REQUEST (BLOCKER, CWE-94): `pull_request_target` with untrusted PR head checkout
      * SEC-GHA-WRITE-ALL (HIGH, CWE-250): GitHub Actions `permissions: write-all`
      * SEC-SUPPLY-CHAIN-HOOK (CRITICAL, CWE-506): suspicious `package.json` install lifecycle hooks
      * SEC-LOCKFILE-TAMPER (CRITICAL, CWE-494): L8 lockfile `http://`, raw-IP, or rogue registry URLs
      * SEC-REVIEW-CONFIG (HIGH/MEDIUM, CWE-693): the change edits its own review profile or the settings of a scanner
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

import itertools
import re
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple
from urllib.parse import urlparse

from core import profile_loader as pl, regex_guard, rk_common as rk
from core.secret_patterns import (
    CONN_STRING_RE,
    DUMMY_PASSWORDS,
    PEM_LABEL,
    PLACEHOLDER_RE,
    SECRET_PATTERNS,
    URL_LOGIN_RE,
    assigned_credential,
    has_plain_values,
    mask_token,
    redact,
    shannon_entropy,
)
from packs.stacks import ProbeContext, is_comment_line
from packs.stacks.statements import (
    Statement,
    argument_at,
    expression_with,
    is_harmless,
    language_of,
    new_side,
    statements,
    strings,
    workflow_script_lines,
)

# ---------------------------------------------------------------------------
# 1. Secrets & Credentials
# ---------------------------------------------------------------------------
CONN_LOCAL_HOSTS = {
    "localhost", "127.0.0.1", "::1", "0.0.0.0", "host.docker.internal",
    "postgres", "postgresql", "mysql", "mariadb", "redis", "mongo", "mongodb", "db", "rabbitmq",
}
# `$VAR`, `{{ x }}`, `%s` and `<password>` are filled in elsewhere; `%40` is an encoded character of a real password.
CONN_TEMPLATE_RE = re.compile(r"[${}<>]|%(?![0-9A-Fa-f]{2})")
EXAMPLE_HOST_RE = re.compile(r"(?:^|\.)(?:example\.(?:com|org|net)|host(?:name)?|domain(?:\.com)?)(?::\d+)?$", re.IGNORECASE)
# A Firebase web config is sent to every browser; these names appear next to its key.
FIREBASE_CONFIG_RE = re.compile(r"\b(?:authDomain|messagingSenderId)\b|\.firebaseapp\.com\b")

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
}
# Python, JavaScript, Java and C# end a line here, but a diff or an editor shows one line.
# (The CR of a CRLF line ending is already gone: `rk_common.split_diff_lines` drops it.)
CARRIAGE_RETURN_LABEL = "U+000D (carriage return)"
# LRM/RLM/ALM (U+200E, U+200F, U+061C) are ordinary marks in right-to-left text and are not reported.

# A letter in JavaScript, Java and Python that is shown as white space, so a variable can have a name that nobody sees.
BLANK_LETTER_RE = re.compile("[\u3164\uffa0]")

# Invisible characters that have no business inside source code.
ZERO_WIDTH_ALWAYS = {
    "\u200b": "U+200B (ZWSP)",
    "\u2060": "U+2060 (WORD JOINER)",
    "\ufeff": "U+FEFF (ZWNBSP)",
}
# ZWNJ / ZWJ are legitimate in emoji and in several scripts, so they only count inside an ASCII identifier-like run.
ZERO_WIDTH_IN_IDENT_RE = re.compile(r"[A-Za-z0-9_][\u200c\u200d][A-Za-z0-9_]")

# The trigger itself (`on: pull_request_target`, a list item or a key), not a condition that names the event.
GHA_PRT_RE = re.compile(r"""^\s*(?:-\s+|["']?on["']?\s*:[^#\n]*)?["']?\bpull_request_target\b""")
_GHA_PR_HEAD = r"(?:github\.event\.pull_request\.(?:head\.|merge_commit_sha)|github\.head_ref\b|refs/pull/)"
# Only code that is checked out can run. A head ref in a concurrency group or a status call is harmless.
GHA_PR_CHECKOUT_RE = re.compile(
    rf"^\s*(?:-\s+)?(?:ref|repository)\s*:[^#\n]*{_GHA_PR_HEAD}"
    r"|\bgh\s+pr\s+checkout\b"
    rf"|\bgit\s+(?:fetch|checkout|switch|pull|merge|clone|reset)\b[^#\n]*(?:{_GHA_PR_HEAD}|\bpull/)"
)
GHA_WRITE_ALL_RE = re.compile(r"^\s*permissions\s*:\s*write-all\b", re.IGNORECASE)
GHA_INPUT_FIELD_RE = re.compile(r"(?<![\w.])inputs\.[A-Za-z0-9_-]+")
GHA_SECRETS_INHERIT_RE = re.compile(r"^\s*secrets\s*:\s*inherit\b", re.IGNORECASE)
GHA_USES_RE = re.compile(
    r"""^\s*(?:-\s+)?uses\s*:\s*["']?([A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+)@([^\s#"'`]+)"""
)
SHA40_RE = re.compile(r"^[0-9a-fA-F]{40}$")
GHA_FIRST_PARTY_OWNERS = {"actions", "github"}
GHA_MUTABLE_BRANCH_REFS = {"main", "master", "latest", "dev", "develop", "head"}

# Download-and-execute detection is written as small linear steps instead of one long regex.
# Chained `[^\n|]*` / `[^\n]*` groups around several optional anchors are cubic on crafted lines.
_FETCH_CMD_RE = re.compile(r"\b(?:curl|wget)\b", re.IGNORECASE)
_HTTP_URL_RE = re.compile(r"https?://", re.IGNORECASE)
_PIPE_TARGET_RE = re.compile(r"\s*(?:sudo\s+(?:-\S+\s+){0,4})?(?:env\s+)?(?:[A-Z_][A-Z0-9_]*=\S*\s+){0,4}(?:/(?:usr/)?(?:local/)?bin/)?(?:ba|z|da|a|k)?sh\b")
_PRINT_CMD_RE = re.compile(r"\s*(?:-\s+)?(?:run:\s*|RUN\s+)?(?:echo|printf)\b")
_SHELL_FETCH_SUBST_RE = re.compile(
    r"\b(?:ba|z|da|a)?sh\s+(?:<\(|-[A-Za-z]*c\s+[\"']?\$\()\s*(?:curl|wget)\b[^)\n]{0,400}?https?://",
    re.IGNORECASE,
)
_NO_FILE_RE = re.compile(r"\s(?:-[A-Za-z]*[oO]\s*|--output(?:-document)?[\s=])(?:-|/dev/null)(?=[\s|;&)\"']|$)|\s--spider\b")
_OUTPUT_FLAG_RE = re.compile(r"(?:^|\s)(?:-[A-Za-z]*[oO]|--output|--output-document)(?=[\s=]|$)")


def _without_printed_text(text: str) -> str:
    """`echo "Install with: curl … | sh"` prints a command, it does not run it."""
    return _blank_quoted_literals(text) if _PRINT_CMD_RE.match(text) else text


def pipes_remote_script_to_shell(text: str) -> bool:
    """`curl|wget <url> | [sudo -E] [/bin/]bash`, `sh <(curl <url>)` or `sh -c "$(curl <url>)"`."""
    text = regex_guard.clip_line(text)
    if _SHELL_FETCH_SUBST_RE.search(text):
        return True
    if "|" not in text:
        return False
    segments = text.split("|")
    for i in range(1, len(segments)):
        if not _PIPE_TARGET_RE.match(segments[i]):
            continue
        prev = segments[i - 1]
        fetch = _FETCH_CMD_RE.search(prev)
        if fetch and _HTTP_URL_RE.search(prev, fetch.end()):
            return True
    return False


def downloads_remote_file(text: str) -> bool:
    """`wget`, or `curl` with an output flag (`-o`, `-O`, `--output`), that writes an http(s) URL to a file."""
    text = regex_guard.clip_line(text)
    fetch = _FETCH_CMD_RE.search(text)
    if not fetch:
        return False
    rest = text[fetch.start():]
    if not _HTTP_URL_RE.search(rest) or _NO_FILE_RE.search(rest):
        return False
    return fetch.group(0).lower() == "wget" or bool(_OUTPUT_FLAG_RE.search(rest))


CHMOD_EXEC_RE = re.compile(r"\bchmod\s+(?:[^\n]{0,100}\s)?(?:\+x|[0-7]*[1357][0-7]{0,2})\b")
# Only commands that actually verify a digest or signature count; a bare `gpg --version` does not.
INTEGRITY_CHECK_RE = re.compile(
    r"\b(?:sha(?:1|224|256|384|512)sum|shasum)\b[^\n]{0,200}?(?:\s-c\b|\s--check\b)"
    r"|\bcosign\s+verify"
    r"|\bgpg\s+[^\n]{0,100}?--verify\b|\bgpgv\b"
    r"|\bslsa-verifier\s+verify"
    r"|\bopenssl\s+dgst\b"
    r"|--checksum\b",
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
# `resolved "<url>"` (yarn v1, no separator), `"resolved": "<url>"` (npm), `tarball: <url>` (pnpm).
LOCKFILE_URL_RE = re.compile(
    r"""\b(resolved|tarball|url)["']?(?:\s*[:=]\s*|\s+)["']?"""
    r"""((?:git\+)?https?://[^\s"'`>,}]+)""",
    re.IGNORECASE,
)
# In these files `url` is only a funding link; packages come from `resolved`.
NPM_LOCKFILES = {"package-lock.json", "npm-shrinkwrap.json"}
MAX_LOCKFILE_FINDINGS = 5  # different hosts or problems per file
RAW_IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
# Decimal / hex / octal / dotted-int spellings of an IPv4 address.
NUMERIC_HOST_RE = re.compile(r"^(?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+))*$", re.IGNORECASE)
CODE_HOST_ARCHIVE_HOSTS = {"github.com", "codeload.github.com", "gitlab.com", "bitbucket.org"}
CODE_HOST_ARCHIVE_PATH_RE = re.compile(r"/(?:archive|tarball|zipball|tar\.gz|zip)(?:/|$|\.)")

# ---------------------------------------------------------------------------
# 3. Crypto, TLS & CORS
# ---------------------------------------------------------------------------
TLS_BYPASS_RE = re.compile(
    r"\bInsecureSkipVerify\s*(?::|:?=)\s*true\b"
    r"|\brejectUnauthorized\s*:\s*false\b"
    r"|\bNODE_TLS_REJECT_UNAUTHORIZED[\"'\]]*\s*=\s*[\"']?0\b"
    r"|\bssl\._create_unverified_context\b"
    r"|\bcheck_hostname\s*=\s*False\b"
    r"|\b(?:verify_mode|cert_reqs)[\"']?\s*[=:]\s*[\"']?(?:ssl\.)?CERT_NONE\b"
    r"|\b(?:\w{0,40}(?:session|client|sess|http)|s)\.verify\s*=\s*False\b"
    r"|\bverify\s*=\s*False\b"
)
VERIFY_ARGUMENT_RE = re.compile(r"verify\s*=")
# The same switch in YAML, `.env` files and Dockerfiles; Kubernetes writes the value on the next line.
TLS_BYPASS_CONFIG_RE = re.compile(
    r"\bNODE_TLS_REJECT_UNAUTHORIZED[\"']?(?:\s*[:=]|\s*\n\s*value\s*:)\s*[\"']?0\b"
)
# `verify=False` only means "skip TLS verification" on an HTTP client call (and never on `jwt.decode`).
HTTP_CALL_LINE_RE = re.compile(
    r"\b(?:requests|httpx|urllib3?|aiohttp)\.[A-Za-z_]+\s*\("
    r"|\b(?:session|client|sess|s|http)\.(?:get|post|put|patch|delete|head|options|request|send)\s*\("
    r"|\b(?:Session|Client|AsyncClient|ClientSession|PoolManager)\s*\(",
    re.IGNORECASE,
)

WEAK_HASH_RE = re.compile(
    r"\b(?:md5\.(?:New|Sum)|sha1\.(?:New|Sum)|hashlib\.(?:md5|sha1)|createHash\s*\(\s*[\"'](?:md5|sha1)[\"']\s*\))"
)
# Words that make a hash or a random number security-relevant, also inside `hash_password` and `newSessionToken`.
AUTH_WORD_RE = re.compile(
    r"(?i:passw(?:or)?d|passphrase|credential|signature|hmac|api_?key|session_?(?:id|key|token))"
    r"|(?<![A-Za-z])(?i:pwd|secrets?|tokens?|auth|sign|otp|nonce)(?![a-z])"
    r"|[a-z](?:Pwd|Secret|Token|Auth|Sign|Otp|Nonce)s?(?![a-z])"
)
FUNCTION_HEAD_RE = re.compile(
    r"^\s*(?:(?:export|default|async|public|private|protected|static|final|override)\s+)*(?:def|func|function|fun|fn)\b"
    r"|^\s*(?:export\s+)?(?:const|let|var)\s+\w+\s*=\s*(?:async\s*)?(?:\([^)]*\)|\w+)\s*(?::[^=]+)?=>"
)
JWT_UNSAFE_RE = re.compile(
    r"""\balgorithms\s*[:=]\s*\[[^\]]*["']none["']"""
    r"""|["']?verify_signature["']?\s*[:=]\s*(?:False|false)\b"""
    r"""|\bjwt\.decode\s*\([^)\n]{0,300}?\bverify\s*=\s*False\b"""
    r"""|\bignoreExpiration\s*:\s*true\b""",
    re.IGNORECASE,
)
# `rand.Read` exists in both math/rand and crypto/rand, so it only counts when `math/rand` is visibly imported.
# The other helpers do not exist in crypto/rand.
GO_MATH_RAND_IMPORT_RE = re.compile(r"""["']math/rand(?:/v2)?["']""")
GO_CRYPTO_RAND_IMPORT_RE = re.compile(r"""["']crypto/rand["']""")
GO_MATH_ONLY_CALL_RE = re.compile(r"\brand\.(?:Intn|Int63n?|Int31n?|Uint32|Uint64|Float32|Float64|Perm|Shuffle|Seed)\s*\(")
GO_RAND_READ_CALL_RE = re.compile(r"\brand\.Read\s*\(")

CORS_WILDCARD_RE = re.compile(
    r"""(?:Allow(?:ed)?_?Origins?|Access-Control-Allow-Origin|\borigins?)["']?\s*[:=,]\s*(?:\[\]string\{\s*|\[\s*)?["']\*["']""",
    re.IGNORECASE,
)
CORS_CREDS_RE = re.compile(r"""credentials["']?\s*[:=,]\s*["']?true\b""", re.IGNORECASE)
CORS_MAX_DISTANCE = 15  # lines; further apart they belong to different handlers

# ---------------------------------------------------------------------------
# 4. Injection, SSRF, Path Traversal, XXE, PII Logging & LLM Prompt Injection
# ---------------------------------------------------------------------------
# Calls whose next argument is run by a shell.
_SH = r"""["'`](?:/(?:usr/)?bin/)?(?:ba|z|da)?sh["'`]"""
_SH_C = r"""["'`]-\w{0,6}c["'`]\s*,\s*"""
SHELL_CALL_RE = {
    "go": re.compile(rf"\bexec\.Command(?:Context)?\s*\((?:\s*[\w.()]{{1,80}}\s*,)?\s*{_SH}\s*,\s*{_SH_C}"),
    "ts": re.compile(
        r"(?:\b(?:child_process|cp)\.exec(?:Sync)?|(?<![.\w])exec(?:Sync|Async|Promise|P|Cmd|Command|Shell)?)\s*\(\s*"
        rf"|\bspawn(?:Sync)?\s*\(\s*(?=[^;]*\bshell\s*:\s*(?:true|[\"']))|{_SH}\s*,\s*\[\s*{_SH_C}"
    ),
    "py": re.compile(rf"\bos\.(?:system|popen)\s*\(\s*|\bsubprocess\.get(?:status)?output\s*\(\s*|\[\s*{_SH}\s*,\s*{_SH_C}"),
}
# A plain `exec("…" + x)` may be any function; it is a shell only where one of these is visible.
JS_SHELL_MODULE_RE = re.compile(r"child_process|shelljs|\bpromisify\b|child_process\.exec|\bcp\.exec|\bexecSync\b|\bspawn")

CLOUD_METADATA_RE = re.compile(r"\b(?:169\.254\.169\.254|metadata\.google\.internal)\b", re.IGNORECASE)
# A guard has to name the address that it blocks.
BLOCK_LIST_RE = re.compile(r"block|den(?:y|ied)|forbid|disallow|blacklist|reserved|unsafe|link_?local", re.IGNORECASE)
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
    r"\b(?:log|slog|zap|logger|console|logging)\."
    r"(?:info|debug|warn(?:ing)?|error|fatal|critical|exception|trace|panic|print|log)[A-Za-z]{0,12}\s*\(",
    re.IGNORECASE,
)
_SENSITIVE_NAME = (
    r"(?:[pP]assword|[pP]asswd|[a-z]{1,20}Password|[sS]ecretKey|secret_key|[aA]piKey|APIKey|api_key|"
    r"[aA]ccessToken|access_token|[rR]efreshToken|refresh_token|[pP]rivateKey|private_key|"
    r"[cC]reditCard|credit_card|[cC]ardNumber|[cC]vv|CVV|[sS]sn|SSN|[aA]uthToken|auth_token)"
)
# The `<obj>.` prefix is a fixed-width lookbehind: an unbounded `[\w.]+\.` prefix is quadratic on `a.a.a.a...`.
SENSITIVE_VAR_ARG_RE = re.compile(rf"(?:,\s*|\{{\s*|\(\s*|(?<=[\w.]\.)|(?<==)|(?<=:\s))\b({_SENSITIVE_NAME})\b(?=\s*[,)\}}\n.]|$)")
SENSITIVE_INTERP_RE = re.compile(rf"(?:\$\{{|\{{)\s*(?:[A-Za-z0-9_]{{1,40}}\.){{0,6}}({_SENSITIVE_NAME})\b")
# `password.length`, `password != ""`, `len(password)` and `mask(password)` do not write the value.
_VALUE_NOT_WRITTEN_AFTER_RE = re.compile(r"\s*(?:\??\.(?:length|size|empty|present|is[A-Z]\w*|strip\(\)\s*[!=]=)\b|[!=]==?|\?(?!\.)|is\s+(?:not\s+)?None)")
_VALUE_NOT_WRITTEN_BEFORE_RE = re.compile(
    r"(?:\b(?:len|bool|Boolean|typeof|isset|empty|hash\w*|sha\w*|mask\w*|redact\w*|obfuscate\w*|sanitize\w*)\s*\(?\s*|!)(?:\w+\.){0,6}$",
    re.IGNORECASE,
)

LLM_SYS_PROMPT_RE = re.compile(
    r"""(?:["']role["']\s*:\s*["']system["']|\brole\s*[:=]\s*["']system["']|\bsystem_?prompt\s*=|\bsystemInstruction\s*[:=])""",
    re.IGNORECASE,
)
LLM_OTHER_ROLE_RE = re.compile(r"""["']?role["']?\s*[:=]\s*["'](?:user|assistant|tool|function)["']""", re.IGNORECASE)
LLM_UNTRUSTED_INTERP_RE = re.compile(
    r"""(?:\$\{|\{|\+\s*|%s)\s*[A-Za-z0-9_.]*\b(?:req\.body|req\.query|user_?input|user_?message|user_?prompt|email_?body|comment_?body|scraped|document_?text|untrusted)\b""",
    re.IGNORECASE,
)

PROD_CODE_EXTS = (
    ".go", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts", ".cts",
    ".py", ".java", ".kt", ".rb", ".rs", ".php", ".cs", ".swift", ".sh",
)

# ---------------------------------------------------------------------------
# 5. Scan scope (independent of the review layer L0..L8)
# ---------------------------------------------------------------------------
SCOPE_FULL = "full"   # production code, config, CI: every probe
SCOPE_TEST = "test"   # tests, fixtures, mocks: credentials still count, but at reduced severity; no code-sink probes
SCOPE_DOC = "doc"     # documentation: only known-format provider tokens and private keys
TEST_PATH_RE = re.compile(
    r"(?:^|/)(?:tests?|__tests__|__mocks__|specs?|fixtures?|testdata|mocks?|e2e|cypress|testing)/"
    r"|(?:^|/)(?:test_[^/]+\.py|conftest\.py|mock_[^/]+)$"
    r"|_test\.(?:go|py|rb|exs?)$"
    r"|\.(?:test|spec)\.[cm]?[jt]sx?$"
    r"|\.(?:example|sample|dist|snap)$|(?:^|/)\.env\.(?:template|defaults?)$"
    r"|Tests?\.(?:java|kt|swift|cs)$",
    re.IGNORECASE,
)
DOC_PATH_RE = re.compile(r"\.(?:md|mdx|rst|txt|adoc)$", re.IGNORECASE)


def classify_security_scope(filename: str, layer_id: str = "") -> str:
    """Decide how deeply a changed file is scanned.

    The review layer is only a hint: L7 is also the fallback bucket for every unrecognised extension
    (`.env.production`, `appsettings.json`, `.php`), so it must not switch security probes off.
    """
    name = str(filename or "").replace("\\", "/")
    if DOC_PATH_RE.search(name):
        return SCOPE_DOC
    if TEST_PATH_RE.search(name) or layer_id == "L8":
        return SCOPE_TEST
    return SCOPE_FULL


_QUOTED_RE = re.compile(r"""\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`""")


def _blank_quoted_literals(text: str) -> str:
    """Blank string contents, keeping every offset, so prose like `'invalid password'` does not look like code."""
    return _QUOTED_RE.sub(lambda m: m.group(0)[0] + " " * (len(m.group(0)) - 2) + m.group(0)[-1], text)


def _allowed_registries(ctx: ProbeContext) -> Set[str]:
    sec_cfg = ctx.profile.get("security") or {}
    extra = sec_cfg.get("allowed_registries") or []
    allowed = set(DEFAULT_ALLOWED_REGISTRIES)
    for host in extra:
        h = str(host or "").strip().lower()
        if h:
            allowed.add(h)
    return allowed


# kind -> (title, why, exploit scenario)
_HIDDEN_CHAR_TEXT = {
    "bidi": (
        "Trojan Source Unicode Bidi control character detected",
        "Invisible Unicode bidirectional control characters reorder displayed code so reviewers see different logic than the compiler executes (CVE-2021-42574).",
        "An attacker embeds hidden Bidi override chars to disguise an early return or backdoor inside what visually renders as a benign comment.",
    ),
    "tags": (
        "Hidden text in Unicode tag characters",
        "People do not see these characters, but a language model that reviews the file or works in the repository reads them.",
        "An attacker hides instructions for an AI assistant in a comment or a document, and nobody notices them in the review.",
    ),
    "zero-width": (
        "Invisible zero-width character detected in source",
        "Zero-width characters are invisible in review but change identifiers and string values, letting a lookalike name or value hide a backdoor.",
        "An attacker adds a lookalike identifier containing a zero-width character so a check appears to guard a value it never touches.",
    ),
    "cr": (
        "Hidden line break inside a source line",
        "Python, JavaScript, Java and C# start a new line at a carriage return, but review tools show one line, so code after it can look like part of a comment.",
        "An attacker writes a harmless comment, a carriage return and then a statement: reviewers read a comment, the interpreter runs the statement.",
    ),
    "gap": (
        "Code behind a long run of white space",
        "The code after the white space is far outside the window, in a diff view as in most editors, so a reviewer sees only the start of the line.",
        "An attacker appends a statement far to the right of a harmless line: reviewers approve the line, the interpreter runs the statement.",
    ),
}
_GAP_RE = re.compile(r"(?<=\S)\s{150,}(?=\S)")


def _first_invisible_char(text: str, line_no: int) -> Optional[Tuple[str, str, str]]:
    """Return `(kind, char, label)` for the first suspicious invisible character in `text`, if any."""
    for ch, label in BIDI_CONTROL_CHARS.items():
        if ch in text:
            return ("bidi", ch, label)
    if rk.hidden_tag_text(text):
        return ("tags", "", "U+E0000 to U+E007F")
    for ch, label in ZERO_WIDTH_ALWAYS.items():
        pos = text.find(ch)
        if pos < 0:
            continue
        if ch == "\ufeff" and line_no == 1 and pos == 0:
            continue  # a leading byte-order mark is ordinary
        return ("zero-width", ch, label)
    if "\r" in text:
        return ("cr", "\r", CARRIAGE_RETURN_LABEL)
    m = ZERO_WIDTH_IN_IDENT_RE.search(text)
    if m:
        ch = m.group(0)[1]
        return ("zero-width", ch, "U+200C (ZWNJ)" if ch == "\u200c" else "U+200D (ZWJ)")
    m = BLANK_LETTER_RE.search(text) and BLANK_LETTER_RE.search(_QUOTED_RE.sub("", text))
    if m:
        return ("zero-width", m.group(), f"U+{ord(m.group()):04X} (HANGUL FILLER)")
    return None


def _gap_before_code(text: str) -> int:
    """How many columns of white space, 150 or more, stand between two pieces of code. 0 when there is no such gap."""
    line = text.expandtabs(4)
    for m in itertools.islice(_GAP_RE.finditer(line), 50):
        before = _QUOTED_RE.sub("", line[max(0, m.start() - regex_guard.MAX_LINE_LEN) : m.start()])
        if not re.search(r"[\"'`]", before):  # otherwise the white space is in a string
            return m.end() - m.start()
    return 0


def _check_trojan_source(ctx: ProbeContext, fentry: Dict[str, Any], hunks: List[Dict[str, Any]], scope: str = SCOPE_FULL) -> None:
    repo = str(fentry.get("repo") or "")
    fname = str(fentry.get("filename") or "")
    pr_id = str(fentry.get("pr_id") or "")
    is_source = rk.is_source_file(fname)
    for h in hunks:
        for a in h.get("added", []):
            txt = str(a["text"])
            ln = int(a["line"])
            hit = _first_invisible_char(txt, ln)
            gap = _gap_before_code(txt) if hit is None and is_source else 0
            if gap and not is_comment_line(regex_guard.clip_line(txt).strip(), fname):
                hit = ("gap", "", f"{gap} columns")
            if hit is None:
                continue
            kind, _ch, label = hit
            if kind not in ("bidi", "tags") and scope == SCOPE_DOC:
                continue  # zero-width spaces and old line endings are harmless in prose
            bidi = kind == "bidi"
            action = "Remove the invisible Unicode character(s) and inspect the surrounding lines in raw bytes/hex."
            snippet = ctx.slice_hunk_snippet(h, ln)
            comment = f"Hidden Unicode character ({label}) detected on this line - please remove it (Trojan Source / CWE-1007)."
            if kind == "gap":
                action = "Read the line to its end, and ask for the code after the white space on a line of its own."
                snippet = _redact_snippet(f"+{_GAP_RE.sub(' [...] ', txt.expandtabs(4))}")
                comment = "There is code far to the right on this line, after a long run of white space. Could you put it on a line of its own?"
            title, why, exploit = _HIDDEN_CHAR_TEXT[kind]
            if kind == "tags":
                why = f"{why} It says: {regex_guard.clip_line(rk.hidden_tag_text(txt), 200)!r}."
            ctx.add_finding(
                severity="BLOCKER" if bidi else "HIGH",
                pass_name="Security (Supply Chain)",
                rule_id="SEC-TROJAN-SOURCE",
                category="SECURITY",
                cwe="CWE-1007",
                owasp="A08:2021",
                scanner="builtin",
                confidence=99 if bidi else 92,
                verification_status="LIKELY" if kind == "gap" else "PROVEN",
                repo=repo,
                filename=fname,
                line=ln,
                pr_id=pr_id,
                title=f"{title} ({label})",
                why=why,
                action=action,
                exploit_scenario=exploit,
                evidence_tier="T4",
                snippet=snippet,
                draft_comment=comment,
            )
            return


# Between a private key header and the key: `\\n`, quotes, `+`.
_KEY_GLUE_RE = re.compile(r"""^(?:\\[nrt]|[\s"'`+,;\\])*""")
_KEY_BODY_RE = re.compile(r"""[A-Za-z0-9+/=]{16,}(?=[\s"'`\\]|$)|[A-Z][A-Za-z-]+: """)
_BASE64_BODY_LINE_RE = re.compile(r"[A-Za-z0-9+/=]{40,}")


def _redact_snippet(snippet: str, values: Sequence[str] = ()) -> str:
    """Mask credential values so a finding never re-publishes the secret it reports (first 4 chars + `***`)."""
    out = redact(snippet)
    for v in values:
        if v and len(v) > 4:
            out = out.replace(v, mask_token(v))
    out = _BASE64_BODY_LINE_RE.sub("***", out) if "PRIVATE KEY" in out else out
    return "\n".join(regex_guard.clip_line(ln, 300) for ln in out.split("\n"))


def _starts_a_key(rest_of_line: str, next_line: Optional[str]) -> bool:
    """False when a private key header is only compared or searched: `pem.startsWith("-----BEGIN PRIVATE KEY-----")`."""
    rest = _KEY_GLUE_RE.sub("", rest_of_line, count=1)
    if not rest and next_line is not None:
        rest = _KEY_GLUE_RE.sub("", next_line, count=1)
    return not rest or bool(_KEY_BODY_RE.match(rest))


def _check_secrets(
    ctx: ProbeContext,
    fentry: Dict[str, Any],
    hunks: List[Dict[str, Any]],
    scope: str = SCOPE_FULL,
    guess: bool = True,
) -> None:
    """Credential probes.

    `scope == test`: still reported (secrets in tests are real secrets) but one severity lower and `LIKELY`.
    `scope == doc`, or without `guess`: only known-format provider tokens and private keys.
    """
    repo = str(fentry.get("repo") or "")
    fname = str(fentry.get("filename") or "")
    pr_id = str(fentry.get("pr_id") or "")
    reduced = scope == SCOPE_TEST
    tail = " (test/fixture path)" if reduced else ""

    def sev(level: str) -> str:
        return {"BLOCKER": "HIGH", "CRITICAL": "MEDIUM"}.get(level, level) if reduced else level

    def conf(value: int) -> int:
        return max(60, value - 20) if reduced else value

    def status(default: str) -> str:
        return "LIKELY" if reduced else default

    plain = has_plain_values(fname)
    provider_line = 0
    firebase_line: Optional[Tuple[int, Dict[str, Any]]] = None
    found_conn = False
    found_entropy = False

    for h in hunks:
        side = {number: text for number, text, _ in new_side(h)}
        new_text = "\n".join(side.values())
        for a in h.get("added", []):
            full_txt = regex_guard.clip_line(str(a["text"]), regex_guard.MAX_SECRET_SCAN_LEN)
            txt = regex_guard.clip_line(full_txt)
            ln = int(a["line"])
            is_cmt = is_comment_line(txt.strip(), fname)

            # 1a. Provider tokens & PEM keys.
            # Comments are scanned too: a token in a comment is still in git history.
            # The placeholder test looks at the matched token only, so a trailing `# not an example` cannot disable it.
            if not provider_line:
                for label, rx in SECRET_PATTERNS:
                    pm = rx.search(full_txt)
                    if not pm or PLACEHOLDER_RE.search(pm.group(0)):
                        continue
                    if label == "Google API Key" and FIREBASE_CONFIG_RE.search(new_text):
                        firebase_line = firebase_line or (ln, h)
                        continue
                    if label == PEM_LABEL and not _starts_a_key(full_txt[pm.end() :], side.get(ln + 1)):
                        continue
                    ctx.add_finding(
                        severity=sev("BLOCKER"),
                        pass_name="Security (Secrets)",
                        rule_id="SEC-HARDCODED-SECRET",
                        category="SECURITY",
                        cwe="CWE-798",
                        owasp="A07:2021",
                        scanner="builtin",
                        confidence=conf(98),
                        verification_status=status("PROVEN"),
                        repo=repo,
                        filename=fname,
                        line=ln,
                        pr_id=pr_id,
                        title=f"Hardcoded {label} detected{' in test/fixture file' if reduced else ' in production diff'}",
                        why="Committing live credentials or private keys exposes production systems immediately even if removed in a later commit.",
                        action="Remove the secret from git history, rotate/revoke the credential immediately, and load it from a secret manager or environment variable.",
                        exploit_scenario="Anyone with repo read access or leaked logs can extract this credential and authenticate directly to the target service.",
                        evidence_tier="T4",
                        snippet=_redact_snippet(ctx.slice_hunk_snippet(h, ln), [pm.group(0)]),
                        draft_comment=f"Looks like a hardcoded {label} was added here - please remove it from git history, rotate the key, and load it via secret manager / env.",
                    )
                    provider_line = ln
                    break

            if scope == SCOPE_DOC or is_cmt or not guess:
                continue

            # 1b. DB / broker connection string, or web address, with embedded password
            if not found_conn:
                cm = CONN_STRING_RE.search(txt)
                # Tests of URL parsers are full of the web form, and so are examples: `https://user:token@example.com`.
                web = None if cm or reduced else URL_LOGIN_RE.search(txt)
                if web and (EXAMPLE_HOST_RE.search(web.group(3)) or not re.search(r"[^a-z_-]", web.group(2))):
                    web = None
                cm = cm or web
                if cm and not PLACEHOLDER_RE.search(cm.group(0)):
                    pwd = cm.group(2).strip()
                    host = cm.group(3).split(":", 1)[0].strip().lower()
                    if (
                        not CONN_TEMPLATE_RE.search(pwd)
                        and host not in CONN_LOCAL_HOSTS
                        and not host.endswith((".local", ".localhost", ".example", ".test"))
                        and pwd.lower() not in DUMMY_PASSWORDS
                    ):
                        ctx.add_finding(
                            severity="HIGH" if web else sev("BLOCKER"),
                            pass_name="Security (Secrets)",
                            rule_id="SEC-CONN-STRING",
                            category="SECURITY",
                            cwe="CWE-798",
                            owasp="A07:2021",
                            scanner="builtin",
                            confidence=84 if web else conf(96),
                            verification_status="LIKELY" if web else status("PROVEN"),
                            repo=repo,
                            filename=fname,
                            line=ln,
                            pr_id=pr_id,
                            title=f"Hardcoded {'password in a URL' if web else 'database/broker password in connection URI'} (`{host}`){tail}",
                            why="Embedding credentials inside connection URIs exposes live infrastructure access in source control and crash logs.",
                            action="Move the DSN/password to environment variables or a secret manager and rotate the exposed database password.",
                            exploit_scenario="An attacker with repository read access extracts the embedded credentials and connects directly to the datastore.",
                            evidence_tier="T4",
                            snippet=_redact_snippet(ctx.slice_hunk_snippet(h, ln), [pwd]),
                            draft_comment="This connection URI embeds a non-local password. Please load credentials from env/secret manager and rotate this password.",
                        )
                        found_conn = True

            # 1c. Credential assigned to a credential-named variable (machine keys by entropy, passwords by structure)
            if reduced or found_entropy or provider_line == ln:
                continue
            assigned = assigned_credential(txt, plain)
            if assigned is None:
                continue
            found_entropy = True
            val = assigned.value
            if assigned.machine:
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
                    why=f"A high-entropy literal (Shannon entropy {shannon_entropy(val):.2f} bits/char, len {len(val)}) is hardcoded into a secret/token variable.",
                    action="Inject this secret via environment/secret manager at runtime and rotate it if it was ever used outside local tests.",
                    exploit_scenario="Static extraction of this signing/API secret enables forged tokens or unauthorized upstream API calls.",
                    evidence_tier="T3",
                    snippet=_redact_snippet(ctx.slice_hunk_snippet(h, ln), [val]),
                    draft_comment="This looks like a hardcoded high-entropy secret literal. Please inject it via environment/secret manager and rotate if active.",
                )
                continue
            ctx.add_finding(
                severity="HIGH",
                pass_name="Security (Secrets)",
                rule_id="SEC-HIGH-ENTROPY-SECRET",
                category="SECURITY",
                cwe="CWE-798",
                owasp="A07:2021",
                scanner="builtin",
                confidence=84,
                verification_status="LIKELY",
                repo=repo,
                filename=fname,
                line=ln,
                pr_id=pr_id,
                title="Hardcoded password/secret literal assigned to credential variable",
                why=f"A structured literal (len {len(val)}, mixed character classes) is hardcoded into a password/secret/token variable.",
                action="Load this credential from an environment variable or secret manager and rotate it if it was ever used outside local tests.",
                exploit_scenario="Anyone with repository read access can reuse this credential against the service it protects.",
                evidence_tier="T3",
                snippet=_redact_snippet(ctx.slice_hunk_snippet(h, ln), [val]),
                draft_comment="This looks like a hardcoded password/secret literal. Please inject it via environment/secret manager and rotate if active.",
            )

    if firebase_line and not provider_line:
        ln, h = firebase_line
        ctx.add_finding(
            severity="LOW",
            pass_name="Security (Secrets)",
            rule_id="SEC-HARDCODED-SECRET",
            category="SECURITY",
            cwe="CWE-798",
            owasp="A07:2021",
            scanner="builtin",
            confidence=70,
            verification_status="NEEDS_HUMAN_CHECK",
            repo=repo,
            filename=fname,
            line=ln,
            pr_id=pr_id,
            title="Google API key in a Firebase web config: check its restrictions",
            why="This key is public by design, because every browser receives it. Without restrictions it also works for other Google APIs of the project.",
            action="In the Google Cloud console, limit the key to the Firebase APIs and to your domains.",
            evidence_tier="T2",
            snippet=_redact_snippet(ctx.slice_hunk_snippet(h, ln)),
            draft_comment="This Firebase key is public by design. Is it restricted to the Firebase APIs and to our domains?",
        )


def _check_gha_supply_chain(ctx: ProbeContext, fentry: Dict[str, Any], hunks: List[Dict[str, Any]]) -> None:
    repo = str(fentry.get("repo") or "")
    fname = str(fentry.get("filename") or "")
    pr_id = str(fentry.get("pr_id") or "")

    all_added = [(int(a["line"]), str(a["text"]), h) for h in hunks for a in h.get("added", []) if not is_comment_line(str(a["text"]).strip(), fname)]

    # 2a. `pull_request_target` together with a checkout of the pull request's own code
    visible = [(line, h) for h in hunks for line in new_side(h) if not is_comment_line(line[1].strip(), fname)]
    triggers = [(line, h) for line, h in visible if GHA_PRT_RE.match(line[1])]
    checkouts = [(line, h) for line, h in visible if GHA_PR_CHECKOUT_RE.search(line[1])]
    changed = next(((line[0], h) for line, h in checkouts + triggers if line[2]), None)
    if triggers and checkouts and changed:
        hit = changed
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
                draft_comment="Avoid `permissions: write-all` - please scope `GITHUB_TOKEN` to the minimal explicit permissions needed.",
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
    input_hit = next(
        (
            (ln, h, expr)
            for h in hunks
            for ln, txt, added in workflow_script_lines(h)
            for expr in [expression_with(txt, GHA_INPUT_FIELD_RE) if added else ""]
            if expr
        ),
        None,
    )
    if input_hit:
        ln, h, expr = input_hit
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
            title=f"GitHub Actions shell injection via `{expr}` in `run:`",
            why="Interpolating `${{ inputs.* }}` directly into a `run:` shell script evaluates the raw string before bash parses quotes, allowing command injection via crafted workflow inputs.",
            action="Bind `${{ inputs.* }}` to a step `env:` variable (e.g. `INPUT_VAL: ${{ inputs.foo }}`) and quote `\"$INPUT_VAL\"` inside `run:`.",
            exploit_scenario="A caller or `workflow_dispatch` user passes shell metacharacters (`$(...)`, `\"`, `;`) in the workflow input to execute arbitrary commands with runner credentials.",
            evidence_tier="T4",
            snippet=ctx.slice_hunk_snippet(h, ln),
            draft_comment=f"Interpolating `{expr}` directly in `run:` risks shell injection - please pass it via a step `env:` variable and reference `\"$VAR\"`.",
        )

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

    # A command may go on over several lines with `\`.
    all_added = [
        (stmt.added_line(), _without_printed_text(stmt.flat.replace("\\ ", " ")), h)
        for h in hunks
        for stmt in statements(h, fname)
        if stmt.added_line() and not is_comment_line(stmt.flat.strip(), fname)
    ]
    if not all_added:
        return
    joined = "\n".join(t for _, t, _ in all_added)

    # Pattern 1: curl/wget ... | sh / bash.
    # A checksum elsewhere in the file cannot protect a stream that is executed as it arrives, so it never suppresses this.
    for ln, txt, h in all_added:
        if pipes_remote_script_to_shell(txt):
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
                draft_comment="Piping a remote URL directly into `sh`/`bash` skips integrity verification - please download a pinned release and verify its SHA-256 checksum first.",
            )
            return

    # Pattern 2: curl/wget -o/-O <url> + chmod +x without checksum verification
    if INTEGRITY_CHECK_RE.search(joined):
        return
    dl_hit = next(((ln, h) for ln, t, h in all_added if downloads_remote_file(t)), None)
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
            draft_comment="This downloads a remote binary and runs `chmod +x` without verifying a SHA-256 checksum - can we add a `sha256sum -c` check before making it executable?",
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


def _lockfile_url_problem(raw_url: str, allowed: Set[str]) -> Tuple[str, str]:
    """Return `(severity, reason)` for a lockfile URL that should not be trusted, or `("", "")`."""
    norm_url = raw_url[4:] if raw_url.lower().startswith("git+") else raw_url
    after_scheme = norm_url.split("://", 1)[1] if "://" in norm_url else norm_url
    authority = re.split(r"[/?#]", after_scheme, maxsplit=1)[0]
    if "\\" in authority:
        return "CRITICAL", f"malformed package URL host with a backslash (`{raw_url[:80]}`)"
    try:
        parsed = urlparse(norm_url)
        scheme = (parsed.scheme or "").lower()
        host = (parsed.hostname or "").lower()
    except ValueError:
        return "CRITICAL", f"unparseable package URL `{raw_url[:80]}`"
    if not host or host in ("localhost", "127.0.0.1", "::1"):
        return "", ""
    if scheme == "http":
        return "CRITICAL", f"package downloaded without encryption from `http://{host}`"
    if RAW_IPV4_RE.match(host) or NUMERIC_HOST_RE.match(host) or ":" in host:
        return "CRITICAL", f"package resolved from raw IP address `{host}`"
    if host in CODE_HOST_ARCHIVE_HOSTS and (
        host == "codeload.github.com" or CODE_HOST_ARCHIVE_PATH_RE.search(parsed.path or "")
    ):
        return "HIGH", f"package archive pulled from user-controlled code host `{host}` instead of the package registry"
    if not any(host == a or host.endswith("." + a) for a in allowed):
        return "CRITICAL", f"package resolved from untrusted/non-standard registry host `{host}`"
    return "", ""


_SCANNER_SETTINGS_RE = re.compile(
    r"(?:^|/)(?:\.gitleaks\.toml|\.gitleaksignore|\.semgrepignore|\.semgrep(?:/.+)?\.ya?ml|\.trivyignore(?:\.ya?ml)?|trivy(?:-secret)?\.ya?ml"
    r"|osv-scanner\.toml|\.bandit|bandit\.ya?ml|zizmor\.ya?ml)$"
)


def _check_review_config(ctx: ProbeContext) -> None:
    """The pull request changes what this review, or a scanner in it, looks for."""
    meta = ctx.profile.get("_meta") or {}
    in_use = "/.review-kit/" in Path(str(meta.get("source_path") or "")).as_posix()
    for pr_id in dict.fromkeys(str(p.get("id") or "") for p in ctx.slice_data.get("prs") or []):
        profile = [f for f in pl.changed_review_profile(ctx.slice_data) if f.get("pr_id") == pr_id]
        settings = [f for f in ctx.logic_files if f.get("pr_id") == pr_id and _SCANNER_SETTINGS_RE.search(str(f.get("filename") or ""))]
        for files, is_profile in ((profile, True), (settings, False)):
            if not files:
                continue
            names = ", ".join(f"`{f['filename']}`" for f in files[:5]) + (f" and {len(files) - 5} more" if len(files) > 5 else "")
            gone = [f for f in files if f.get("status") == "removed" or not pl.is_review_profile(f["filename"])]
            new = all(f.get("status") == "added" for f in files)
            if is_profile:
                severity = "MEDIUM"
                if (in_use and (meta.get("trusted") or not new)) or (gone and meta.get("resolved_via") == "default-zero-config"):
                    severity = "HIGH"  # this review ran with rules that the pull request chose
                title = f"This pull request {'removes' if gone else 'adds' if new else 'changes'} its own review profile"
                why = f"Review Kit reads `.review-kit/` from the branch under review, so the author decides which rules and conventions apply to this change. Changed: {names}."
                if in_use and not meta.get("trusted"):
                    why += " The coding conventions in it were not used for this review."
                action = "Read this change yourself, and review the pull request with the profile of the base branch: `rk prepare --profile <path>`."
                comment = f"This PR also changes how it is reviewed ({names}). Could that go into a separate PR?"
            else:
                severity = "MEDIUM"
                title = "This pull request changes the settings of a security scanner"
                why = f"A scanner reads {names} from the branch under review, so the author decides what it does not report about this change."
                action = "Check that the new settings do not hide anything that this pull request adds."
                comment = f"This PR also changes the settings of a security scanner ({names}). Could that go into a separate PR?"
            first = files[0]
            ctx.add_finding(
                severity=severity,
                pass_name="Security (Supply Chain)",
                rule_id="SEC-REVIEW-CONFIG",
                category="SECURITY",
                scanner="builtin",
                confidence=95,
                verification_status="PROVEN",
                repo=str(first.get("repo") or ""),
                filename=str(first["filename"]),
                line=next((int(a["line"]) for h in ctx.get_file_hunks(first) for a in h.get("added", [])), 1),
                pr_id=pr_id,
                title=title,
                why=why,
                action=action,
                exploit_scenario="An author adds a convention that calls the weakness of the same change approved, or an ignore entry for it, and the review stays green.",
                evidence_tier="T4",
                draft_comment=comment,
            )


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
        problems: Dict[str, Tuple[str, int, str]] = {}  # the first line of each different problem
        for entry in item.get("added_lines") or []:
            ln = int(entry.get("line") or 1)
            txt = regex_guard.clip_line(str(entry.get("text") or ""))
            m = LOCKFILE_URL_RE.search(txt)
            if not m or (m.group(1).lower() == "url" and Path(fname).name.lower() in NPM_LOCKFILES):
                continue
            raw_url = m.group(2).strip()
            severity, reason = _lockfile_url_problem(raw_url, allowed)
            if reason:
                problems.setdefault(reason, (severity, ln, txt))
        ranked = sorted(problems.items(), key=lambda p: rk.SEVERITY_RANK[p[1][0]])
        for reason, (severity, ln, txt) in ranked[:MAX_LOCKFILE_FINDINGS]:
            ctx.add_finding(
                severity=severity,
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


def _go_uses_math_rand(code: str, file_text: str) -> bool:
    """True when the Go code visibly uses math/rand (not crypto/rand)."""
    imports_math = bool(GO_MATH_RAND_IMPORT_RE.search(file_text))
    if GO_CRYPTO_RAND_IMPORT_RE.search(file_text) and not imports_math:
        return False
    return bool(GO_MATH_ONLY_CALL_RE.search(code) or (imports_math and GO_RAND_READ_CALL_RE.search(code)))


def _tls_bypass_line(stmts: Sequence[Statement]) -> int:
    """The added line that switches TLS verification off, or 0."""
    for stmt in stmts:
        call = HTTP_CALL_LINE_RE.search(stmt.flat)
        for m in TLS_BYPASS_RE.finditer(stmt.flat):
            # As an argument, `verify=False` is about TLS only in an HTTP client call; in `jwt.decode` it is not.
            if VERIFY_ARGUMENT_RE.match(m.group(0)) and not (call and call.start() < m.start()):
                continue
            ln = stmt.added_line(m.start(), m.end())
            if ln:
                return ln
    return 0


def _auth_line(stmts: Sequence[Statement], hunk_context: str, uses: Callable[[Statement], Optional["re.Match[str]"]]) -> int:
    """The added line of the first statement that `uses` something and is about credentials.

    That is told by the statement itself or by the head of its function: `def hash_password(raw):`.
    """
    head = hunk_context
    for stmt in stmts:
        if FUNCTION_HEAD_RE.match(stmt.flat):
            head = stmt.lines[0][1]  # without the options of a long signature, such as `auth=None`
        m = uses(stmt)
        ln = stmt.added_line(m.start(), m.end()) if m else 0
        if ln and (AUTH_WORD_RE.search(stmt.flat) or AUTH_WORD_RE.search(head)):
            return ln
    return 0


def _open_cors_line(stmts: Sequence[Statement]) -> int:
    """The added line of a `*` origin that has credentials enabled near it, or 0."""
    code = Statement([line for stmt in stmts for line in stmt.lines])
    allowed = [(m, code.text.count("\n", 0, m.start())) for m in CORS_CREDS_RE.finditer(code.text)]
    for m in CORS_WILDCARD_RE.finditer(code.text):
        row = code.text.count("\n", 0, m.start())
        for creds, creds_row in allowed:
            if abs(creds_row - row) <= CORS_MAX_DISTANCE:
                ln = code.added_line(m.start(), m.end()) or code.added_line(creds.start(), creds.end())
                if ln:
                    return ln
    return 0


def _command_injection_line(stmts: Sequence[Statement], language: str, file_text: str) -> int:
    """The added line of a call that runs a string with a value in it in a shell, or 0."""
    call_re = SHELL_CALL_RE.get(language)
    if call_re is None:
        return 0
    for stmt in stmts:
        end = 0
        while True:
            m = call_re.search(stmt.text, end)
            if m is None:
                break
            script = argument_at(stmt.text, m.end(), language)
            end = m.end() + len(script)
            found = strings(script, language)
            if language == "go":
                # Anything but one constant string, also a variable: the shell is named in the call.
                constant = len(found) == 1 and not found[0].values and not script[: found[0].start].strip() and not script[found[0].end :].strip()
                risky = not constant and not is_harmless(script.strip())
            else:
                values = [v for expr in found for v in expr.values]
                named = language != "ts" or JS_SHELL_MODULE_RE.search(m.group(0)) or JS_SHELL_MODULE_RE.search(file_text)
                risky = any(v.inline or named for v in values)
            ln = stmt.added_line(m.start(), end) if risky else 0
            if ln:
                return ln
    return 0


def _metadata_line(stmts: Sequence[Statement]) -> int:
    """The added line that calls a cloud metadata address, or 0."""
    for stmt in stmts:
        for m in CLOUD_METADATA_RE.finditer(stmt.flat):
            is_url = stmt.flat[: m.start()].endswith("://") or OUTBOUND_HTTP_RE.search(stmt.flat)
            ln = stmt.added_line(m.start(), m.end())
            if ln and is_url and not BLOCK_LIST_RE.search(stmt.flat):
                return ln
    return 0


def _logged_secret(stmts: Sequence[Statement]) -> Tuple[int, str]:
    """The added line that writes a credential to a log, and the name of the variable; or `(0, "")`."""
    for stmt in stmts:
        call = LOG_CALL_RE.search(stmt.flat)
        if not call:
            continue
        code = _blank_quoted_literals(stmt.flat)
        found = [m for m in SENSITIVE_VAR_ARG_RE.finditer(code, call.end() - 1)]
        found += [m for m in SENSITIVE_INTERP_RE.finditer(stmt.flat, call.end())]
        for m in found:
            before, after = stmt.flat[max(0, m.start(1) - 120) : m.start(1)], stmt.flat[m.end(1) :]
            if _VALUE_NOT_WRITTEN_AFTER_RE.match(after) or _VALUE_NOT_WRITTEN_BEFORE_RE.search(before):
                continue
            ln = stmt.added_line(m.start(1), m.end(1))
            if ln:
                return ln, m.group(1)
    return 0, ""


def _llm_system_prompt_hit(code_added: List[Tuple[int, str]]) -> Optional[int]:
    """Line of a system-prompt definition that itself interpolates untrusted input.

    The canonical safe layout puts untrusted input in a separate `user` message, so the interpolation has to sit in
    the same message as the system marker: same line, or the next lines up to the next role marker.
    """
    for i, (ln, txt) in enumerate(code_added):
        if not LLM_SYS_PROMPT_RE.search(txt):
            continue
        if LLM_UNTRUSTED_INTERP_RE.search(txt):
            return ln
        for _, nxt in code_added[i + 1: i + 4]:
            if LLM_OTHER_ROLE_RE.search(nxt):
                break
            if LLM_UNTRUSTED_INTERP_RE.search(nxt):
                return ln
    return None


def _check_code_security_sinks(ctx: ProbeContext, fentry: Dict[str, Any], hunks: List[Dict[str, Any]]) -> None:
    repo = str(fentry.get("repo") or "")
    fname = str(fentry.get("filename") or "")
    pr_id = str(fentry.get("pr_id") or "")
    language = language_of(fname)

    found_flags: Set[str] = set()
    # Imports usually sit in a different hunk than the call, and they may have been there before.
    file_text = "\n".join(text for hh in hunks for _, text, _ in new_side(hh))

    for h in hunks:
        code_added: List[Tuple[int, str]] = [
            (int(a["line"]), str(a["text"]))
            for a in h.get("added", [])
            if not is_comment_line(str(a["text"]).strip(), fname)
        ]
        if not code_added:
            continue
        hunk_text = "\n".join(t for _, t in code_added)
        stmts = statements(h, fname)
        hunk_context = str(h.get("context") or "")

        # 3a. TLS verification disabled
        if "tls" not in found_flags:
            ln = _tls_bypass_line(stmts)
            if ln:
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

        # 3b. Weak crypto / JWT unsafe verify / Go math/rand for secrets
        if "jwt" not in found_flags:
            for ln, txt in code_added:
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
                    found_flags.add("jwt")
                    break
        if "crypto" not in found_flags:
            ln = _auth_line(stmts, hunk_context, lambda stmt: WEAK_HASH_RE.search(stmt.flat))
            if ln:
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
                    draft_comment="MD5/SHA1 is used in an auth/secret context here - please switch to Argon2id/bcrypt (for passwords) or SHA-256/HMAC-SHA256.",
                )
                found_flags.add("crypto")
            hit_ln = 0
            if "crypto" not in found_flags and language == "go":
                hit_ln = _auth_line(
                    stmts,
                    hunk_context,
                    lambda stmt: (GO_MATH_ONLY_CALL_RE.search(stmt.flat) or GO_RAND_READ_CALL_RE.search(stmt.flat))
                    if _go_uses_math_rand(stmt.flat, file_text)
                    else None,
                )
            if hit_ln:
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
        hit_ln = _open_cors_line(stmts) if "cors" not in found_flags else 0
        if hit_ln:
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
                draft_comment="Wildcard CORS origin `*` should not be combined with credentials enabled - please specify an explicit trusted origin allowlist.",
            )
            found_flags.add("cors")

        # 4a. OS Command Injection
        if "cmdi" not in found_flags:
            ln = _command_injection_line(stmts, language, file_text)
            if ln:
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

        # 4b. SSRF (cloud metadata IP or direct request-param outbound HTTP)
        if "ssrf" not in found_flags:
            ln = _metadata_line(stmts)
            if ln:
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
                    draft_comment="Direct cloud metadata endpoint reference detected - please verify this cannot be influenced by user input and uses official SDK/IMDSv2 protections.",
                )
                found_flags.add("ssrf")
        if "ssrf" not in found_flags:
            for ln, txt in code_added:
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
                        draft_comment="This outbound HTTP call uses a request-supplied URL directly - let's validate the scheme and enforce a host allowlist to prevent SSRF.",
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
                        draft_comment="This file read uses request-controlled input without a visible root-containment check - please validate/canonicalize the path to prevent path traversal.",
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
            ln, var_hint = _logged_secret(stmts)
            if ln:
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
                    draft_comment=f"Looks like `{var_hint}` is logged directly here - please omit or redact sensitive credentials/PII before logging.",
                )
                found_flags.add("pii_log")

        # 4f. LLM System Prompt Injection (OWASP LLM01)
        hit_ln_llm = _llm_system_prompt_hit(code_added) if "llm_pi" not in found_flags else None
        if hit_ln_llm is not None:
            hit_ln = hit_ln_llm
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


def _check_config_tls(ctx: ProbeContext, fentry: Dict[str, Any], hunks: List[Dict[str, Any]]) -> None:
    """`NODE_TLS_REJECT_UNAUTHORIZED: "0"` in Compose, Kubernetes, `.env` files and Dockerfiles."""
    for h in hunks:
        code = Statement([line for line in new_side(h) if not is_comment_line(line[1].strip(), str(fentry.get("filename") or ""))])
        m = TLS_BYPASS_CONFIG_RE.search(code.text)
        ln = code.added_line(m.start(), m.end()) if m else 0
        if not ln:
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
            repo=str(fentry.get("repo") or ""),
            filename=str(fentry.get("filename") or ""),
            line=ln,
            pr_id=str(fentry.get("pr_id") or ""),
            title="TLS certificate verification switched off for every Node.js connection",
            why="`NODE_TLS_REJECT_UNAUTHORIZED=0` makes the whole process accept any certificate, so traffic can be read and changed on the way.",
            action="Remove the variable. For a private CA, point `NODE_EXTRA_CA_CERTS` to its certificate.",
            exploit_scenario="An on-path attacker presents a self-signed certificate and intercepts or tampers with traffic/tokens.",
            evidence_tier="T4",
            snippet=ctx.slice_hunk_snippet(h, ln),
            draft_comment="`NODE_TLS_REJECT_UNAUTHORIZED=0` turns off certificate checks for the whole process. Could we add the CA with `NODE_EXTRA_CA_CERTS` instead?",
        )
        return


def run_impact_probes(ctx: ProbeContext) -> None:
    sec_cfg = ctx.profile.get("security") or {}
    if sec_cfg.get("enabled") is False:
        return

    # 1. Inspect L8 lockfile security diffs (supply-chain tampering), and what steers this review
    _check_lockfile_tampering(ctx)
    _check_review_config(ctx)

    # 2. Inspect every changed file.
    # Scope comes from the path (production / test / doc), not from the review layer:
    # L7 is also the bucket for unrecognised extensions such as `.env.production` or `.php`.
    for fentry in ctx.logic_files:
        lid = str(fentry.get("layer_id") or "")
        fname = str(fentry.get("filename") or "")
        hunks_full = ctx.get_file_hunks(fentry)
        if not hunks_full:
            continue
        scope = classify_security_scope(fname, lid)
        # Heuristic probes only ever see a bounded prefix of each line; credential probes read further (linear patterns).
        hunks = regex_guard.clip_hunks(hunks_full)
        low = fname.lower()
        base = Path(fname).name.lower()

        _check_trojan_source(ctx, fentry, hunks_full, scope)
        _check_secrets(ctx, fentry, hunks_full, scope)
        if scope != SCOPE_FULL:
            continue

        if (".github/workflows/" in low or ".github/actions/" in low) and low.endswith((".yml", ".yaml")):
            _check_gha_supply_chain(ctx, fentry, hunks)
            _check_unverified_binary_download(ctx, fentry, hunks)
        elif base == "package.json":
            _check_package_json_hooks(ctx, fentry, hunks)
        elif (
            base in ("dockerfile", "containerfile")
            or base.startswith(("dockerfile.", "containerfile."))
            or base.endswith((".dockerfile", ".sh", ".bash"))
        ):
            _check_unverified_binary_download(ctx, fentry, hunks)

        if low.endswith(PROD_CODE_EXTS):
            _check_code_security_sinks(ctx, fentry, hunks)
        elif has_plain_values(fname):
            _check_config_tls(ctx, fentry, hunks)

    # 3. Generated code. Nobody reads it, and only its path says that a generator wrote it.
    for fentry in ctx.slice_data.get("generated_diffs") or []:
        fname = str(fentry.get("filename") or "")
        hunks_full = ctx.get_file_hunks(fentry)
        scope = classify_security_scope(fname)
        if rk.is_source_file(fname):
            _check_trojan_source(ctx, fentry, hunks_full, scope)
        _check_secrets(ctx, fentry, hunks_full, scope, guess=False)
        if scope == SCOPE_FULL and fname.lower().endswith(PROD_CODE_EXTS):
            _check_code_security_sinks(ctx, fentry, regex_guard.clip_hunks(hunks_full))


def _is_data(text: str) -> bool:
    """The end of a line of base64, of an SVG path or of numbers: nothing in it can be code."""
    body = text.rstrip(" \t\r,;:)]}/>")
    body = body[:-1] if body.endswith(('"', "'", "`")) else body
    return not re.search(r"[^\w+/%.-]", body.rstrip("=")) or not re.search(r"[^\d\s.,+\-eMLHVCSQTAZmlhvcsqtaz]", body)


def parts_not_read(slice_data: Dict[str, Any]) -> List[str]:
    """What the diff shows, but the rules of this pack did not read. One sentence for each reason."""
    out: List[str] = []

    def listed(names: Sequence[str]) -> str:
        shown = [f"`{name}`" for name in names[:5]]
        return ", ".join(shown) + (f" and {len(names) - 5} more" if len(names) > 5 else "")

    limit = regex_guard.MAX_LINE_LEN
    long_lines = [
        f"{fentry['filename']}:{a['line']}"
        for fentry in slice_data.get("logic_files") or []
        if rk.is_source_file(fentry["filename"]) and classify_security_scope(fentry["filename"]) == SCOPE_FULL
        for h in rk.get_file_hunks(fentry)
        for a in h.get("added", [])
        if regex_guard.is_overlong(a["text"]) and not _is_data(a["text"][limit:])
    ]
    if long_lines:
        out.append(f"Only the first {limit:,} characters of a line are checked; {'this one is' if len(long_lines) == 1 else 'these are'} longer: {listed(long_lines)}.")
    generated = [u["filename"] for u in slice_data.get("unread_files") or [] if u.get("reason") == "generated"]
    generated += [g["filename"] for g in slice_data.get("generated_diffs") or [] if g.get("truncated")]
    if generated:
        out.append(f"Generated code too large to be checked: {listed(generated)}.")
    return out


def run_quality_probes(ctx: ProbeContext) -> None:
    # Security probes are high-priority and run in the impact track.
    return
