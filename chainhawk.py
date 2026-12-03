#!/usr/bin/env python3
"""
ChainHawk v6.4 - Taint-aware static scanner with cross-file chain analysis.

Usage:
    python3 chainhawk.py --url https://github.com/owner/repo
    python3 chainhawk.py --path ./local_repo --workers 20
    python3 chainhawk.py --path . --json results.json --graph chains.mmd --poc poc.md
    python3 chainhawk.py --path . --fail-on high
    python3 chainhawk.py --path . --debug                 (chain engine diagnostics)
    python3 chainhawk.py --path . --loose-chains          (also match calls by function name only)
    python3 chainhawk.py --url https://github.com/owner/repo --create-issue   (needs GITHUB_TOKEN)

Only scan code you own or are authorized to test.
"""

import argparse
import ast
import html
import io
import json
import os
import posixpath
import re
import shutil
import subprocess
import sys
import tempfile
import time
import zipfile
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass, field, replace
from functools import lru_cache
from urllib.parse import urlparse

try:
    import requests
except ImportError:
    requests = None

VERSION = "6.4"

if os.name == "nt":
    os.system("")  # enables ANSI escape sequences on Windows 10+ terminals


def color_enabled(stream):
    if "NO_COLOR" in os.environ:
        return False
    return bool(os.environ.get("FORCE_COLOR")) or bool(getattr(stream, "isatty", lambda: False)())


def paint(text, code, stream=None, bold=False):
    if not color_enabled(stream or sys.stdout):
        return text
    prefix = "\033[1m" if bold else ""
    return f"{prefix}\033[38;5;{code}m{text}\033[0m"


LOGO_LETTERS = {
    "C": [r"  ____ ", r" / ___|", r"| |    ", r"| |___ ", r" \____|"],
    "H": [r" _   _ ", r"| | | |", r"| |_| |", r"|  _  |", r"|_| |_|"],
    "A": [r"    _    ", r"   / \   ", r"  / _ \  ", r" / ___ \ ", "/_/   \\_\\"],
    "I": [r" ___ ", r"|_ _|", r" | | ", r" | | ", r"|___|"],
    "N": [r" _   _ ", r"| \ | |", r"|  \| |", r"| |\  |", r"|_| \_|"],
    "W": [r"__        __", r"\ \      / /", r" \ \ /\ / / ", r"  \ V  V /  ", r"   \_/\_/   "],
    "K": [r" _  __", r"| |/ /", r"| ' / ", r"| . \ ", "|_|\\_\\"],
}
LOGO_WORD = "CHAINHAWK"
LOGO_COLORS = [51, 45, 39, 33, 99, 135, 171, 207, 201]


def banner_text():
    rows = []
    for r in range(5):
        row = ""
        for letter, col in zip(LOGO_WORD, LOGO_COLORS):
            row += paint(LOGO_LETTERS[letter][r], col, bold=True)
        rows.append(row)
    line = paint("=" * 66, 244)
    tagline = paint(f"  v{VERSION}  ", 15, bold=True) + paint("Hunt Bugs Across The Entire Chain", 213, bold=True)
    features = paint("  Import-aware chains | Python AST | Parallel scan | PoC | File graph", 117)
    warning = paint("  Only scan code you own or are authorized to test.", 220)
    return "\n" + "\n".join(rows) + "\n" + line + "\n" + tagline + "\n" + features + "\n" + warning + "\n" + line + "\n"


SEV_ANSI = {"Critical": 196, "High": 208, "Medium": 220, "Low": 46}


def stage(number, total, message):
    print(paint(f"[{number}/{total}]", 51, bold=True) + " " + paint(message, 255))


def debug_on():
    return bool(os.environ.get("CHAINHAWK_DEBUG"))


def debug(message):
    if debug_on():
        print(paint("[debug] ", 213, sys.stderr, bold=True) + message, file=sys.stderr)


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

LANG_BY_EXT = {
    ".js": "js", ".jsx": "js", ".mjs": "js", ".cjs": "js", ".ts": "js", ".tsx": "js",
    ".py": "py",
    ".yml": "cfg", ".yaml": "cfg", ".properties": "cfg", ".ini": "cfg", ".cfg": "cfg",
}

SKIP_DIRS = {
    "test", "tests", "__tests__", "spec", "e2e", "cypress", "mock", "mocks", "__mocks__",
    "example", "examples", "docs", "node_modules", ".git", "dist", "build", "coverage",
    "vendor", "venv", ".venv", "__pycache__", "bower_components", "scripts", "tools",
}
SKIP_PATH_PREFIXES = ("data/static",)
SKIP_NAME_PARTS = (".spec.", ".test.", ".min.", ".bundle.", ".d.ts")
SKIP_NAMES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml"}

MAX_FILE_BYTES = 1_500_000
MAX_ZIP_BYTES = 300 * 1024 * 1024
MAX_UNCOMPRESSED_BYTES = 750 * 1024 * 1024
MAX_ARCHIVE_ENTRIES = 100_000
MAX_FILES_SCANNED = 25_000
CONTEXT_LINES = 5
SCOPE_WINDOW = 250
MAX_CHAIN_FILES = 8
MAX_FUNC_LINES = 800
MAX_FUNC_PARAMS = 12

SEV_RANK = {"Low": 1, "Medium": 2, "High": 3, "Critical": 4}
CONF_WEIGHT = {"High": 1.0, "Medium": 0.75, "Low": 0.5}
DUMMY_WORDS = ("testing", "dummy", "example", "sample", "placeholder", "your_", "your-",
               "xxx", "test123", "changeme_example", "lorem")
IDENT = r"[A-Za-z_$][\w$]*"
VALIDATOR_RE = re.compile(r"(?i)valid|sanitiz|escape|clean|filter|check|verify")
BUILD_FILE_RE = re.compile(
    r"(?i)(?:^|/)(?:gruntfile|gulpfile|webpack[\w.-]*|rollup[\w.-]*|vite[\w.-]*|karma[\w.-]*|"
    r"jest[\w.-]*|babel[\w.-]*|eslint[\w.-]*|protractor[\w.-]*|cypress[\w.-]*|[\w-]+\.config)"
    r"\.(?:js|ts|cjs|mjs)$")


def is_frontend(rel):
    low = "/" + rel.lower()
    return "/frontend/" in low or low.endswith((".component.ts", ".service.ts", ".component.js", ".directive.ts", ".pipe.ts"))


def is_build_file(rel):
    return bool(BUILD_FILE_RE.search(rel))


def blank_block_comments(content):
    """Blank out /* ... */ comment blocks that start a line, keeping line numbers intact."""
    out, inside = [], False
    for line in content.split("\n"):
        stripped = line.strip()
        if inside:
            if "*/" in line:
                inside = False
                out.append(line.split("*/", 1)[1])
            else:
                out.append("")
            continue
        if stripped.startswith("/*"):
            if "*/" in stripped[2:]:
                out.append(stripped.split("*/", 1)[1])
            else:
                inside = True
                out.append("")
            continue
        out.append(line)
    return "\n".join(out)


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------

@dataclass
class Finding:
    file: str
    line: int
    code: str
    name: str
    family: str
    severity: str
    score: float
    cwe: str
    fix: str
    verify: str
    confidence: str
    group: bool = False
    engine: str = "regex"
    chain: list = field(default_factory=list)
    explain: str = ""


@dataclass
class TaintState:
    variables: dict = field(default_factory=dict)

    def set(self, name, line, origin):
        if origin is None:
            self.variables.pop(name, None)
            return
        self.variables[name] = (line, origin)

    def clear_name(self, name):
        self.variables.pop(name, None)

    def clear(self):
        self.variables.clear()

    def origin_for(self, name, line):
        item = self.variables.get(name)
        if not item or line - item[0] > SCOPE_WINDOW:
            return None
        return item[1]


# ---------------------------------------------------------------------------
# Rules
# ---------------------------------------------------------------------------

def validate_secret(line, match):
    if any(w in line.lower() for w in DUMMY_WORDS):
        return False
    value = match.group(1)
    if value.lower().startswith(("your", "<", "$", "{", "%", "process", "env", "http", "/", "./", "#")):
        return False
    if len(set(value)) <= 2 or value.isalpha():
        return False
    return True


def rule(**kw):
    kw.setdefault("langs", ("js", "py"))
    kw.setdefault("needs_taint", False)
    kw.setdefault("confidence", "Low")
    kw.setdefault("first_arg", False)
    kw.setdefault("flags", 0)
    kw.setdefault("ctx_lines", CONTEXT_LINES)
    kw.setdefault("ast_only", False)
    return kw


RULES = [
    rule(id="eval", name="Code Injection via eval()", langs=("js",), sink=r"(?<![\w$.])eval\s*\(",
         severity="Critical", score=9.8, cwe="CWE-95", needs_taint=True,
         untainted={"name": "eval() Usage (Input Not Tainted)", "severity": "Low", "score": 3.0},
         fix="Never pass user-influenced data to eval(). Use JSON.parse or a safe expression parser.",
         verify="Trace the evaluated value back to request, database, file, or environment input."),
    rule(id="eval", name="Code Injection via eval()/exec()", langs=("py",), sink=r"(?<![\w.])(?:eval|exec)\s*\(",
         severity="Critical", score=9.8, cwe="CWE-95", needs_taint=True, ast_only=True,
         untainted={"name": "eval()/exec() Usage (Input Not Tainted)", "severity": "Low", "score": 3.0},
         fix="Use ast.literal_eval, JSON parsing, or an explicit parser instead of eval()/exec().",
         verify="Check whether any portion of the evaluated expression is attacker-controlled."),
    rule(id="dyncode", name="Dynamic Code Execution", langs=("js",),
         sink=r"\bnew\s+Function\s*\(|\bvm\.(?:runIn\w+|compileFunction)\s*\(|\bnew\s+vm\.Script\s*\(",
         severity="Critical", score=9.5, cwe="CWE-94", needs_taint=True,
         untainted={"name": "Dynamic Code Execution (Input Not Tainted)", "severity": "Low", "score": 3.0},
         fix="Avoid dynamic code generation. The Node.js vm module is not a security boundary.",
         verify="Confirm attacker-controlled data reaches the generated code string."),
    rule(id="cmd", name="Command Injection", langs=("js",),
         sink=r"(?<![\w$.])(?:exec|execSync|spawn|spawnSync|execFile|execFileSync)\s*\(|\bchild_process\.\w+\s*\(",
         requires=r"child_process", severity="Critical", score=9.8, cwe="CWE-78", needs_taint=True,
         fix="Use execFile() with an argument array and an allowlist. Avoid shell string construction.",
         verify="Check whether user input reaches a command string or argument without strict validation."),
    rule(id="cmd", name="Command Injection", langs=("py",),
         sink=r"\bos\.(?:system|popen)\s*\(|\bsubprocess\.\w+\s*\(",
         severity="Critical", score=9.8, cwe="CWE-78", needs_taint=True, ast_only=True,
         fix="Pass an argument list, avoid shell=True, and validate commands against an allowlist.",
         verify="Check whether user input reaches the command string, executable, or arguments."),
    rule(id="sqli", name="SQL Injection", sink=r"\.(?:query|execute|executemany|raw|queryRawUnsafe)\s*\(",
         extra=r"(?is)\b(?:SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM)\b.*"
               r"(?:[\"']\s*\+|\+\s*[\"']|\$\{|\.format\(|\bf[\"']|[\"']\s*%\s*[\w(])",
         severity="Critical", score=9.1, cwe="CWE-89", needs_taint=True,
         untainted={"name": "SQL Built by String Interpolation (Unverified)", "severity": "Medium", "score": 5.5},
         fix="Use parameterized queries, bound parameters, or prepared statements.",
         verify="Confirm that interpolated values are attacker-controlled and not strictly validated."),
    rule(id="nosqli", name="NoSQL Injection ($where)", langs=("js",), sink=r"\$where\s*:",
         severity="High", score=8.6, cwe="CWE-943", needs_taint=True,
         fix="Never build $where JavaScript expressions from user input. Use structured query operators.",
         verify="Check whether user input is concatenated into the $where expression."),
    rule(id="nosqli", name="NoSQL Operator Injection", langs=("js",),
         sink=r"\.(?:find|findOne|findOneAndUpdate|updateOne|updateMany|update|deleteOne|deleteMany|remove)\s*\(",
         requires=r"(?i)mongo|collection|marsdb|nedb", severity="High", score=7.5, cwe="CWE-943",
         recv_skip=r"(?i)(?:cipher|decipher|hash|hmac|crypto|digest|sign|verify)\w*$",
         needs_taint=True, ctx_lines=6,
         fix="Cast query values to expected types and reject object inputs before querying.",
         verify="Send an object such as {\"$ne\": null} in a test environment and inspect the resulting filter."),
    rule(id="xss", name="DOM XSS Sink", langs=("js",),
         sink=r"\.(?:innerHTML|outerHTML)\s*=(?!=)|\bdocument\.write(?:ln)?\s*\(|\.insertAdjacentHTML\s*\(",
         severity="High", score=7.5, cwe="CWE-79", needs_taint=True,
         fix="Use textContent, safe templating, and output encoding.",
         verify="Check whether attacker-controlled data reaches an HTML-execution sink."),
    rule(id="xss_ng", name="Angular Sanitizer Bypass", langs=("js",),
         sink=r"\bbypassSecurityTrust(?:Html|Script|Style|Url|ResourceUrl)\s*\(",
         severity="High", score=7.5, cwe="CWE-79", needs_taint=True,
         untainted={"name": "Angular Sanitizer Bypass (Unverified)", "severity": "Low", "score": 2.5},
         fix="Avoid bypassSecurityTrust* APIs. Let Angular sanitize untrusted content.",
         verify="Check whether route parameters, query parameters, or API data reach the bypass call."),
    rule(id="ssrf", name="SSRF", langs=("js",),
         sink=r"(?<![\w$.])(?:fetch|axios|got|needle|request)\s*\(|\baxios\.(?:get|post|put|delete|head|request)\s*\(|\bhttps?\.(?:get|request)\s*\(",
         severity="High", score=8.0, cwe="CWE-918", needs_taint=True, first_arg=True,
         fix="Allowlist destinations, resolve DNS, and block private/internal IP ranges.",
         verify="Check whether the URL or host is attacker-controlled and which internal services are reachable."),
    rule(id="ssrf", name="SSRF", langs=("py",),
         sink=r"\brequests\.(?:get|post|put|delete|head|request)\s*\(|\burllib\.request\.urlopen\s*\(|\bhttpx\.(?:get|post|request)\s*\(",
         severity="High", score=8.0, cwe="CWE-918", needs_taint=True, first_arg=True, ast_only=True,
         fix="Allowlist destinations, resolve DNS, and block private/internal IP ranges.",
         verify="Check whether the URL or host is attacker-controlled and which internal services are reachable."),
    rule(id="path", name="Path Traversal", langs=("js",),
         sink=r"\bfs(?:\.promises)?\.(?:readFile|readFileSync|createReadStream|writeFile|writeFileSync|appendFile|unlink|unlinkSync|readdir|readdirSync)\s*\(|"
              r"\b(?:res|response)\.(?:sendFile|download)\s*\(|(?<![\w$.])sendFile\s*\(",
         severity="High", score=7.8, cwe="CWE-22", needs_taint=True, first_arg=True,
         fix="Resolve paths and ensure they remain inside an allowlisted base directory.",
         verify="Test traversal payloads such as ../ and absolute paths against the endpoint."),
    rule(id="path", name="Path Traversal", langs=("py",),
         sink=r"(?<![\w.])open\s*\(|\bsend_file\s*\(|\bsend_from_directory\s*\(|\bos\.(?:remove|unlink|listdir)\s*\(",
         severity="High", score=7.8, cwe="CWE-22", needs_taint=True, first_arg=True, ast_only=True,
         fix="Use werkzeug.utils.secure_filename and verify the resolved path stays in the base directory.",
         verify="Test traversal payloads such as ../ and absolute paths against the endpoint."),
    rule(id="redirect", name="Open Redirect",
         sink=r"\b(?:res|response)\.redirect\s*\(|(?<![\w.$])redirect\s*\(",
         severity="Medium", score=6.1, cwe="CWE-601", needs_taint=True, first_arg=True,
         fix="Redirect only to exact allowlisted targets; do not rely on substring checks.",
         verify="Check whether arbitrary external URLs are accepted and how allowlists compare values."),
    rule(id="ssti", name="Server-Side Template Injection",
         sink=r"\brender_template_string\s*\(|\b(?:ejs|pug|jade|handlebars|nunjucks)\.(?:render|compile|renderString)\s*\(",
         severity="High", score=8.5, cwe="CWE-1336", needs_taint=True,
         fix="Never compile templates from user input. Pass data as template variables only.",
         verify="Check whether the template source, rather than only template data, is attacker-controlled."),
    rule(id="deser", name="Unsafe Deserialization", langs=("py",),
         sink=r"\bpickle\.loads?\s*\(|\byaml\.load\s*\(|\bmarshal\.loads?\s*\(", skip_if=r"SafeLoader|safe_load",
         severity="Critical", score=9.0, cwe="CWE-502", needs_taint=True, ast_only=True,
         untainted={"name": "Unsafe Deserialization API (Unverified)", "severity": "Medium", "score": 5.0},
         fix="Use yaml.safe_load or JSON. Never deserialize untrusted data with pickle.",
         verify="Check whether the deserialized data can originate from a user or untrusted network source."),
    rule(id="xxe", name="XXE: External Entities Enabled", sink=r"\bnoent\s*:\s*true|\bresolve_entities\s*=\s*True",
         severity="High", score=7.5, cwe="CWE-611", confidence="Medium",
         fix="Disable entity expansion and external entity loading in XML parsers.",
         verify="Check whether the parser processes user-supplied or uploaded XML."),
    rule(id="xxe", name="XML Parsing: Review for XXE", langs=("js",),
         sink=r"\blibxml\w*\.parseXml\w*\s*\(|\bparseXml(?:String)?\s*\(",
         severity="Medium", score=5.5, cwe="CWE-611", confidence="Low",
         fix="Disable external entities and DTD loading in the XML parser.",
         verify="Inspect parser options and whether XML originates from user uploads."),
    rule(id="secret", name="Hardcoded Secret", langs=("js", "py", "cfg"),
         sink=r"(?i)\b[\w$.]*(?:api[_-]?key|apikey|passw(?:or)?d|secret|token|private[_-]?key)[\w$]*"
              r"\s*[:=]\s*['\"`]([^'\"`\s]{8,})['\"`]",
         validate=validate_secret, severity="High", score=7.0, cwe="CWE-798", confidence="Medium",
         fix="Move secrets to environment variables or a secrets manager and rotate exposed values.",
         verify="Confirm the value is a real credential, not a label or test fixture, and rotate it if necessary."),
    rule(id="privkey", name="Hardcoded Private Key", langs=("js", "py", "cfg"),
         sink=r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----",
         severity="High", score=8.0, cwe="CWE-798", confidence="High",
         fix="Never commit private keys. Load them from secure storage and rotate exposed keys.",
         verify="Check whether the key is used for TLS, JWT signing, or other production cryptography."),
    rule(id="jwtnone", name="JWT 'none' Algorithm Allowed", sink=r"algorithms\s*:\s*\[\s*['\"]none['\"]",
         severity="High", score=8.0, cwe="CWE-347", confidence="Medium",
         fix="Pin an explicit strong algorithm allowlist when verifying JWTs.",
         verify="Attempt verification of an unsigned token in a controlled test environment."),
    rule(id="hash", name="Weak Hash Algorithm",
         sink=r"\bcreateHash\s*\(\s*['\"](?:md5|sha1)['\"]|\bhashlib\.(?:md5|sha1)\s*\(",
         severity="Medium", score=5.3, cwe="CWE-327", confidence="Medium",
         fix="Use bcrypt or Argon2 for passwords and SHA-256 or stronger for integrity.",
         verify="Check whether the hash protects passwords, tokens, or other security-sensitive data."),
    rule(id="cors", name="Permissive CORS",
         sink=r"Access-Control-Allow-Origin['\"]?\s*[,:].*\*|\borigin\s*:\s*['\"]\*['\"]|(?<![\w$.])cors\(\s*\)|\bCORS\(\s*app\s*\)",
         severity="Medium", score=5.0, cwe="CWE-942", confidence="Medium",
         fix="Allow specific trusted origins only.",
         verify="Check whether credentials or cookies are sent and whether sensitive endpoints are exposed."),
    rule(id="tls", name="TLS Verification Disabled",
         sink=r"rejectUnauthorized\s*:\s*false|\bverify\s*=\s*False|NODE_TLS_REJECT_UNAUTHORIZED['\"]?\]?\s*=\s*['\"]?0",
         severity="Medium", score=5.9, cwe="CWE-295", confidence="Medium",
         fix="Keep certificate verification enabled; use a custom CA bundle when required.",
         verify="Check whether the code path runs in production or only in local development."),
    rule(id="debug", name="Debug Mode Enabled", langs=("py",), sink=r"\.run\([^)]*debug\s*=\s*True",
         severity="Medium", score=5.0, cwe="CWE-489", ast_only=True,
         fix="Disable debug mode in production. Development debuggers can enable code execution.",
         verify="Check whether this entry point is used in production deployments."),
    rule(id="csrf", name="Missing CSRF Protection", group=True,
         sink=r"\b(?:app|router)\.(?:post|put|delete|patch)\s*\(|@\w+\.route\(.*methods\s*=\s*\[[^\]]*['\"](?:POST|PUT|DELETE|PATCH)",
         unless_file=r"(?i)csurf|csrf|xsrf|CSRFProtect", severity="Low", score=3.0, cwe="CWE-352",
         confidence="Low", fix="Add CSRF protection or use SameSite cookies where applicable.",
         verify="CSRF matters primarily when authentication relies on cookies rather than bearer tokens."),
]

for _item in RULES:
    _item["_sink"] = re.compile(_item["sink"], _item["flags"])
    for _key in ("requires", "extra", "skip_if", "unless_file", "recv_skip"):
        _item["_" + _key] = re.compile(_item[_key]) if _item.get(_key) else None

RULES_BY_LANG = defaultdict(list)
for _item in RULES:
    for _lang in _item["langs"]:
        RULES_BY_LANG[_lang].append(_item)


# ---------------------------------------------------------------------------
# Taint helpers (regex engine)
# ---------------------------------------------------------------------------

SOURCE_RE = re.compile(
    r"\b(?:req|request)\.(?:body|query|params|headers|cookies|files?|url|originalUrl)\b"
    r"|\brequest\.(?:args|form|values|json|data)\b"
    r"|\bprocess\.argv\b|\bsys\.argv\b"
    r"|\blocation\.(?:search|hash|href)\b|\bwindow\.location\b"
    r"|\bdocument\.(?:cookie|location|referrer|URL)\b"
    r"|\bqueryParams\b|\bsnapshot\.(?:params|queryParams)\b"
    r"|(?<![\w.$])input\s*\("
)
DB_SOURCE_RE = re.compile(r"\.(?:findOne|findByPk|findAll|findById|findOrCreate)\s*\(")
SANITIZER_CALL_RE = re.compile(
    r"(?<![\w$])(?:parseInt|parseFloat|Number|Boolean|encodeURIComponent|encodeURI|escapeHtml|"
    r"escape|sanitize\w*|DOMPurify\.sanitize|path\.basename|basename|isInt|isUUID|isNumeric|"
    r"int|float|shlex\.quote|bleach\.clean|html\.escape)\s*\((?:[^()]|\([^()]*\))*\)"
)
ASSIGN_RE = re.compile(
    r"^\s*(?:(?:export\s+)?(?:const|let|var)\s+)?(" + IDENT + r")\s*"
    r"(?::\s*[\w<>\[\],.| ]+?)?\s*(\+?=)(?![=>])\s*(.*)$"
)
DESTRUCT_RE = re.compile(r"^\s*(?:export\s+)?(?:const|let|var)\s*\{([^}]*)\}\s*=\s*(.*)$")
DESTRUCT_START_RE = re.compile(r"^\s*(?:export\s+)?(?:const|let|var)\s*\{([^}]*)$")
DESTRUCT_END_RE = re.compile(r"^\s*([^}]*)\}\s*(?::[^=]+)?=\s*(.*)$")
HANDLER_PARAM_RE = re.compile(r"\(\s*\{\s*([^}]*?)\s*\}\s*:\s*Request\b")
REQUEST_PART_NAMES = {"query", "body", "params", "headers", "cookies"}
RESET_RE = {
    "js": re.compile(r"^(?:export\s+)?(?:default\s+)?(?:async\s+)?function\b|^module\.exports\b|^export\s+(?:default|class)\b"),
    "py": re.compile(r"^\s*(?:async\s+)?def\s"),
    "cfg": None,
}


@lru_cache(maxsize=4096)
def variable_regex(name):
    return re.compile(r"(?<![\w$.])" + re.escape(name) + r"\b(?!\.length)(?!\s*:(?!:))")


def taint_in_text(text, state, line, use_sources=True):
    cleaned = SANITIZER_CALL_RE.sub("", text)
    if use_sources and SOURCE_RE.search(cleaned):
        return "request"
    found = None
    for name in list(state.variables):
        if variable_regex(name).search(cleaned):
            origin = state.origin_for(name, line)
            if origin == "request":
                return "request"
            if origin == "db":
                found = "db"
    return found


def rhs_origin(rhs, state, line, use_sources=True):
    cleaned = SANITIZER_CALL_RE.sub("", rhs)
    origin = taint_in_text(cleaned, state, line, use_sources)
    if origin:
        return origin
    if use_sources and DB_SOURCE_RE.search(cleaned):
        return "db"
    return None


def seed_from_params(raw, line, state):
    match = HANDLER_PARAM_RE.search(raw)
    if not match:
        return
    for part in match.group(1).split(","):
        name = part.split(":")[-1].split("=")[0].strip()
        if name in REQUEST_PART_NAMES:
            state.set(name, line, "request")


def apply_destructuring(body, rhs, state, line, use_sources):
    origin = rhs_origin(rhs, state, line, use_sources)
    for part in body.split(","):
        name = part.split(":")[-1].split("=")[0].strip().lstrip(".")
        if re.fullmatch(IDENT, name or ""):
            if origin:
                state.set(name, line, origin)
            else:
                state.clear_name(name)


def update_regex_state(state, lines, index, use_sources=True):
    raw = lines[index]
    line = index + 1
    nxt = lines[index + 1] if index + 1 < len(lines) else ""

    destruct = DESTRUCT_RE.match(raw)
    if destruct:
        apply_destructuring(destruct.group(1), destruct.group(2) or nxt, state, line, use_sources)
        return

    start = DESTRUCT_START_RE.match(raw)
    if start:  # multi-line:  const {\n  a,\n  b\n} = req.query;
        body = start.group(1)
        for j in range(index + 1, min(index + 15, len(lines))):
            end = DESTRUCT_END_RE.match(lines[j])
            if end:
                body += " " + end.group(1)
                rhs = end.group(2) or (lines[j + 1] if j + 1 < len(lines) else "")
                apply_destructuring(body.replace("\n", " "), rhs, state, line, use_sources)
                return
            body += " " + lines[j]
        return

    assignment = ASSIGN_RE.match(raw)
    if not assignment:
        return
    name, operator, rhs = assignment.groups()
    origin = rhs_origin(rhs if rhs.strip() else nxt, state, line, use_sources)
    if origin:
        state.set(name, line, origin)
    elif operator != "+=":
        state.clear_name(name)


def split_args(text):
    """Split call arguments (text starts right after the opening parenthesis)."""
    args, cur, depth, quote, i = [], [], 0, None, 0
    while i < len(text):
        c = text[i]
        if quote:
            cur.append(c)
            if c == "\\" and i + 1 < len(text):
                i += 1
                cur.append(text[i])
            elif c == quote:
                quote = None
        elif c in "'\"`":
            quote = c
            cur.append(c)
        elif c in "([{":
            depth += 1
            cur.append(c)
        elif c in ")]}":
            if depth == 0:
                break
            depth -= 1
            cur.append(c)
        elif c == "," and depth == 0:
            args.append("".join(cur))
            cur = []
        else:
            cur.append(c)
        i += 1
    tail = "".join(cur)
    if tail.strip() or args:
        args.append(tail)
    return [a.strip() for a in args]


def first_argument(text):
    args = split_args(text)
    return args[0] if args else ""


# ---------------------------------------------------------------------------
# Python AST engine
# ---------------------------------------------------------------------------

PY_SOURCE_CALLS = {"request.args.get", "request.form.get", "request.json.get",
                   "request.values.get", "request.get_json", "input"}
PY_SANITIZER_CALLS = {"int", "float", "bool", "html.escape", "shlex.quote", "os.path.basename"}


class PythonAstEngine:
    def __init__(self, source, file_path):
        self.source = source
        self.file_path = file_path
        self.lines = source.splitlines()
        self.findings = []
        self.state = TaintState()
        self.parsed = False

    def analyze(self):
        try:
            tree = ast.parse(self.source, filename=self.file_path)
        except (SyntaxError, ValueError, RecursionError):
            return []
        self.parsed = True
        self.walk(tree)
        return self.findings

    @staticmethod
    def unparse(node):
        try:
            return ast.unparse(node)
        except Exception:
            return ""

    def line_text(self, node):
        start = max(node.lineno - 1, 0)
        end = min(getattr(node, "end_lineno", node.lineno) or node.lineno, len(self.lines))
        return " ".join(p.strip() for p in self.lines[start:end])[:220]

    def context_for(self, node):
        start = max(node.lineno - 1, 0)
        return " ".join(p.strip() for p in self.lines[start:node.lineno + CONTEXT_LINES])

    def taint(self, node):
        if node is None:
            return None
        line = getattr(node, "lineno", 0)
        if isinstance(node, ast.Name):
            return self.state.origin_for(node.id, line)
        if isinstance(node, ast.Attribute):
            if SOURCE_RE.search(self.unparse(node)):
                return "request"
            return self.taint(node.value)
        if isinstance(node, ast.Subscript):
            if SOURCE_RE.search(self.unparse(node.value)):
                return "request"
            return self.taint(node.value) or self.taint(node.slice)
        if isinstance(node, ast.Call):
            dotted = self.unparse(node.func)
            if dotted in PY_SANITIZER_CALLS:
                return None
            if dotted in PY_SOURCE_CALLS or SOURCE_RE.search(dotted + "("):
                return "request"
            if isinstance(node.func, ast.Attribute):
                origin = self.taint(node.func)
                if origin:
                    return origin
            for value in list(node.args) + [kw.value for kw in node.keywords]:
                origin = self.taint(value)
                if origin:
                    return origin
            return None
        if isinstance(node, ast.BinOp):
            return self.taint(node.left) or self.taint(node.right)
        if isinstance(node, ast.JoinedStr):
            return next((o for o in (self.taint(v) for v in node.values) if o), None)
        if isinstance(node, (ast.FormattedValue, ast.Starred)):
            return self.taint(node.value)
        if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
            return next((o for o in (self.taint(v) for v in node.elts) if o), None)
        if isinstance(node, ast.Dict):
            return next((o for o in (self.taint(v) for v in node.values if v is not None) if o), None)
        if isinstance(node, ast.IfExp):
            return self.taint(node.body) or self.taint(node.orelse)
        if isinstance(node, ast.BoolOp):
            return next((o for o in (self.taint(v) for v in node.values) if o), None)
        return None

    def scan_call(self, node):
        dotted = self.unparse(node.func)
        if not dotted:
            return
        for item in RULES_BY_LANG["py"]:
            if not item.get("ast_only"):
                continue
            text = self.unparse(node) if item["id"] == "debug" else dotted + "("
            if not item["_sink"].search(text):
                continue
            if item["_requires"] and not item["_requires"].search(self.source):
                continue
            if item["_skip_if"] and item["_skip_if"].search(self.context_for(node)):
                continue

            props, confidence = item, item["confidence"]
            if item["needs_taint"]:
                targets = node.args[:1] if item.get("first_arg") else list(node.args) + [k.value for k in node.keywords]
                origin = next((o for o in (self.taint(t) for t in targets) if o), None)
                if origin is None:
                    fallback = item.get("untainted")
                    if not fallback:
                        continue
                    props, confidence = {**item, **fallback}, "Low"
                else:
                    confidence = "High" if origin == "request" else "Medium"

            self.findings.append(Finding(
                file=self.file_path, line=node.lineno, code=self.line_text(node),
                name=props["name"], family=item["id"], severity=props["severity"],
                score=props["score"], cwe=item["cwe"], fix=item["fix"], verify=item["verify"],
                confidence=confidence, engine="python-ast"))

    def assign_target(self, target, origin, line):
        if isinstance(target, ast.Name):
            if origin:
                self.state.set(target.id, line, origin)
            else:
                self.state.clear_name(target.id)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for element in target.elts:
                self.assign_target(element, origin, line)
        elif isinstance(target, ast.Starred):
            self.assign_target(target.value, origin, line)

    def walk(self, node):
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                saved = dict(self.state.variables)
                self.state.clear()
                self.walk(child)
                self.state.variables = saved
                continue
            if isinstance(child, ast.Assign):
                origin = self.taint(child.value)
                for target in child.targets:
                    self.assign_target(target, origin, child.lineno)
            elif isinstance(child, ast.AnnAssign) and child.value is not None:
                self.assign_target(child.target, self.taint(child.value), child.lineno)
            elif isinstance(child, ast.AugAssign):
                origin = self.taint(child.value)
                if isinstance(child.target, ast.Name) and origin:
                    self.state.set(child.target.id, child.lineno, origin)
            elif isinstance(child, (ast.With, ast.AsyncWith)):
                for item in child.items:
                    if item.optional_vars is not None:
                        self.assign_target(item.optional_vars, self.taint(item.context_expr), child.lineno)
            elif isinstance(child, (ast.For, ast.AsyncFor)):
                self.assign_target(child.target, self.taint(child.iter), child.lineno)
            elif isinstance(child, ast.Call):
                self.scan_call(child)
            self.walk(child)


# ---------------------------------------------------------------------------
# Single-file scanning
# ---------------------------------------------------------------------------

def detect_language(rel):
    name = os.path.basename(rel).lower()
    if name.startswith(".env"):
        return "cfg"
    return LANG_BY_EXT.get(os.path.splitext(name)[1])


def should_skip(rel):
    low = rel.lower()
    name = os.path.basename(low)
    if name in SKIP_NAMES or any(p in name for p in SKIP_NAME_PARTS):
        return True
    if any(low.startswith(p) for p in SKIP_PATH_PREFIXES):
        return True
    return any(d in SKIP_DIRS for d in low.split("/")[:-1])


def is_comment(line):
    return line.strip().startswith(("//", "#", "*", "/*", "<!--"))


def build_context(lines, index, start_col, span=CONTEXT_LINES):
    parts = [lines[index][start_col:]]
    if not lines[index].rstrip().endswith(";"):
        for j in range(index + 1, min(index + span, len(lines))):
            parts.append(lines[j])
            if lines[j].rstrip().endswith(";"):
                break
    return " ".join(p.strip() for p in parts)


def make_finding(rel, line, code, props, item, confidence, engine="regex"):
    return Finding(file=rel, line=line, code=code, name=props["name"], family=item["id"],
                   severity=props["severity"], score=props["score"], cwe=item["cwe"],
                   fix=item["fix"], verify=item["verify"], confidence=confidence,
                   group=bool(item.get("group")), engine=engine)


def sink_matches(item, raw, lines, index, content, cache):
    """Return (match, context) when a rule's sink is present on this line."""
    match = item["_sink"].search(raw)
    if not match:
        return None, None
    if item["_recv_skip"] and item["_recv_skip"].search(raw[:match.start()].rstrip()):
        return None, None
    if item["_requires"]:
        key = ("req", item["id"], item["name"])
        if key not in cache:
            cache[key] = bool(item["_requires"].search(content))
        if not cache[key]:
            return None, None
    if item["_unless_file"]:
        key = ("unless", item["id"])
        if key not in cache:
            cache[key] = bool(item["_unless_file"].search(content))
        if cache[key]:
            return None, None
    if item.get("validate") and not item["validate"](raw, match):
        return None, None
    ctx = build_context(lines, index, match.start(), item["ctx_lines"])
    if item["_extra"] and not item["_extra"].search(ctx):
        return None, None
    if item["_skip_if"] and item["_skip_if"].search(ctx):
        return None, None
    return match, ctx


def scan_regex(rel, content, language, skip_ast_only=False):
    lines = content.splitlines()
    rules = RULES_BY_LANG.get(language, [])
    if skip_ast_only:
        rules = [r for r in rules if not r.get("ast_only")]
    if is_frontend(rel):
        rules = [r for r in rules if r["id"] != "secret"]
    if not rules:
        return []

    findings, cache, state = [], {}, TaintState()
    reset = RESET_RE.get(language)

    for index, raw in enumerate(lines):
        if not raw.strip() or is_comment(raw):
            continue
        line = index + 1
        if reset and reset.match(raw):
            state.clear()
        for name in [n for n, (seen, _) in state.variables.items() if line - seen > SCOPE_WINDOW]:
            state.clear_name(name)
        if language == "js":
            seed_from_params(raw, line, state)

        for item in rules:
            match, ctx = sink_matches(item, raw, lines, index, content, cache)
            if match is None:
                continue
            props, confidence = item, item["confidence"]
            if item["needs_taint"]:
                after = ctx[match.end() - match.start():]
                target = first_argument(after) if item["first_arg"] else ctx
                origin = taint_in_text(target, state, line)
                if origin is None:
                    fallback = item.get("untainted")
                    if not fallback:
                        continue
                    props, confidence = {**item, **fallback}, "Low"
                else:
                    confidence = "High" if origin == "request" else "Medium"
            findings.append(make_finding(rel, line, raw.strip()[:220], props, item, confidence))

        update_regex_state(state, lines, index)
    return findings


def scan_content(rel, content, language):
    if language == "py":
        engine = PythonAstEngine(content, rel)
        try:
            ast_findings = engine.analyze()
        except Exception as error:
            print(f"[!] AST analysis failed for {rel}: {error}", file=sys.stderr)
            ast_findings, engine.parsed = [], False
        return ast_findings + scan_regex(rel, content, language, skip_ast_only=engine.parsed)
    return scan_regex(rel, content, language)


# ---------------------------------------------------------------------------
# Function extraction (used by cross-file chain analysis)
# ---------------------------------------------------------------------------

JS_NOT_FUNCS = {"if", "for", "while", "switch", "catch", "function", "return", "else", "do",
                "try", "with", "super", "new", "typeof", "await", "import", "constructor"}
_DECL = r"^\s*(?:export\s+)?(?:const|let|var)\s+(" + IDENT + r")\s*(?::[^=]+)?="
_MEMBER = (r"^\s*(?:this|exports|module\.exports|" + IDENT + r"(?:\." + IDENT + r")*)\.(" + IDENT + r")\s*=\s*")
# (compiled pattern, group 2 is a single bare parameter)
JS_FUNC_PATTERNS = [
    (re.compile(r"^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s*\*?\s*(" + IDENT + r")\s*\(([^)]*)\)"), False),
    (re.compile(_DECL + r"\s*(?:async\s+)?\(([^)]*)\)[^=]*=>"), False),
    (re.compile(_DECL + r"\s*(?:async\s+)?function\s*\*?\s*\w*\s*\(([^)]*)\)"), False),
    (re.compile(_DECL + r"\s*(?:async\s+)?(" + IDENT + r")\s*=>"), True),
    (re.compile(r"^\s+(?:(?:public|private|protected|static|async)\s+)*(" + IDENT + r")\s*\(([^)]*)\)\s*(?::\s*[^{]+)?\{\s*$"), False),
    (re.compile(_MEMBER + r"(?:async\s+)?\(([^)]*)\)[^=]*=>"), False),
    (re.compile(_MEMBER + r"(?:async\s+)?function\s*\*?\s*\w*\s*\(([^)]*)\)"), False),
    (re.compile(_MEMBER + r"(?:async\s+)?(" + IDENT + r")\s*=>"), True),
    (re.compile(r"^\s*(" + IDENT + r")\s*:\s*(?:async\s+)?function\s*\*?\s*\w*\s*\(([^)]*)\)"), False),
    (re.compile(r"^\s*(" + IDENT + r")\s*:\s*(?:async\s+)?\(([^)]*)\)\s*=>"), False),
]
DEFAULT_EXPORT_NAME = "__default__"
JS_STRING_RE = re.compile(r"'(?:\\.|[^'\\])*'|\"(?:\\.|[^\"\\])*\"|`(?:\\.|[^`\\])*`")


def js_params(text):
    names = []
    for part in text.split(","):
        name = part.split(":")[0].split("=")[0].strip().lstrip(".").rstrip("?")
        if re.fullmatch(IDENT, name or ""):
            names.append(name)
    return names


def js_block_end(lines, start_index):
    depth, seen = 0, False
    last = min(start_index + MAX_FUNC_LINES, len(lines))
    for j in range(start_index, last):
        text = re.sub(r"//.*$", "", JS_STRING_RE.sub("", lines[j]))
        for ch in text:
            if ch == "{":
                depth += 1
                seen = True
            elif ch == "}":
                depth -= 1
        if seen and depth <= 0:
            return j + 1
        if not seen and "=>" in text:
            return j + 1
    return last


def extract_functions(rel, content, lang):
    funcs = []
    if lang == "py":
        try:
            tree = ast.parse(content)
        except (SyntaxError, ValueError, RecursionError):
            return []
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                args = node.args.posonlyargs + node.args.args + node.args.kwonlyargs
                params = [a.arg for a in args if a.arg not in ("self", "cls")]
                funcs.append({"file": rel, "name": node.name, "params": params, "start": node.lineno,
                              "end": getattr(node, "end_lineno", node.lineno), "lang": "py"})
    elif lang == "js":
        lines = content.splitlines()
        for i, raw in enumerate(lines):
            if is_comment(raw):
                continue
            for pattern, single in JS_FUNC_PATTERNS:
                m = pattern.match(raw)
                if not m or m.group(1) in JS_NOT_FUNCS:
                    continue
                name = m.group(1)
                if name == "exports" and re.search(r"module\s*\.\s*exports\s*=", raw):
                    name = DEFAULT_EXPORT_NAME
                params = [m.group(2)] if single else js_params(m.group(2))
                funcs.append({"file": rel, "name": name, "params": params, "start": i + 1,
                              "end": js_block_end(lines, i), "lang": "js"})
                break
    for f in funcs:
        f["key"] = f"{f['file']}:{f['name']}:{f['start']}"
    return funcs


# ---------------------------------------------------------------------------
# Live status bar
# ---------------------------------------------------------------------------

class Progress:
    """Coloured live status bar (falls back to plain 10% updates when not a terminal)."""

    def __init__(self, total, label="Scanning"):
        self.total = max(total, 1)
        self.label = label
        self.start = time.monotonic()
        self.last = -1
        self.tty = color_enabled(sys.stderr)
        utf = (getattr(sys.stderr, "encoding", "") or "").lower().startswith("utf")
        self.full, self.empty = ("█", "░") if utf else ("#", "-")

    def update(self, done, current=""):
        done = min(done, self.total)
        pct = int(done * 100 / self.total)
        elapsed = time.monotonic() - self.start
        eta = (elapsed / done) * (self.total - done) if done else 0.0
        if self.tty:
            width = 30
            filled = pct * width // 100
            code = 196 if pct < 34 else 214 if pct < 67 else 46
            bar = (paint(self.full * filled, code, sys.stderr, bold=True)
                   + paint(self.empty * (width - filled), 240, sys.stderr))
            tail = f" {current[-34:]}" if current else ""
            sys.stderr.write(
                f"\r\033[K{paint(self.label, 51, sys.stderr, bold=True)} {bar} "
                f"{paint(f'{pct:3d}%', 15, sys.stderr, bold=True)} {done}/{self.total} "
                f"{paint(f'{elapsed:4.1f}s', 244, sys.stderr)} ETA {eta:4.1f}s"
                f"{paint(tail, 244, sys.stderr)}")
            sys.stderr.flush()
        elif pct // 10 != self.last // 10 or done >= self.total:
            print(f"[*] {self.label}: {done}/{self.total} ({pct}%)", file=sys.stderr)
        self.last = pct

    def finish(self):
        if self.tty:
            sys.stderr.write("\n")
            sys.stderr.flush()


# ---------------------------------------------------------------------------
# Import resolution (maps names used in a file to the files that define them)
# ---------------------------------------------------------------------------

JS_EXTS = (".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs")
REQ_DESTRUCT_RE = re.compile(r"(?:const|let|var)\s*\{([^}]*)\}\s*=\s*require\(\s*['\"]([^'\"]+)['\"]\s*\)")
REQ_NAMED_RE = re.compile(r"(?:const|let|var)\s+(" + IDENT + r")\s*=\s*require\(\s*['\"]([^'\"]+)['\"]\s*\)"
                          r"(?:\s*\.\s*(" + IDENT + r"))?")
IMPORT_RE = re.compile(r"\bimport\s+(?:type\s+)?(?:(" + IDENT + r")\s*,?\s*)?(?:\{([^}]*)\}|\*\s*as\s+(" + IDENT + r"))?"
                       r"\s*from\s*['\"]([^'\"]+)['\"]")
NEW_RE = re.compile(r"(?<![\w$])(" + IDENT + r")\s*(?::\s*[^=;(]+?)?=\s*new\s+(" + IDENT + r")\s*\(")
CLASS_RE = re.compile(r"\bclass\s+(" + IDENT + r")")
EMPTY_IMPORTS = {"bind": {}, "inst": {}, "classes": set()}


def resolve_js_spec(rel, spec, file_set):
    if not spec.startswith("."):
        return None
    base = posixpath.normpath(posixpath.join(posixpath.dirname(rel), spec))
    if base in file_set:
        return base
    for ext in JS_EXTS:
        if base + ext in file_set:
            return base + ext
    for ext in JS_EXTS:
        cand = posixpath.join(base, "index" + ext)
        if cand in file_set:
            return cand
    return None


def split_import_list(text):
    for part in text.split(","):
        part = re.sub(r"^\s*type\s+", "", part.strip())
        if not part:
            continue
        if " as " in part:
            orig, local = [x.strip() for x in part.split(" as ", 1)]
        else:
            orig, _, local = part.partition(":")
            orig = orig.split("=")[0].strip()
            local = (local or orig).split("=")[0].strip()
        if re.fullmatch(IDENT, orig or "") and re.fullmatch(IDENT, local or ""):
            yield orig, local


def parse_js_imports(rel, content, file_set):
    bind, inst = {}, {}
    for m in REQ_DESTRUCT_RE.finditer(content):
        target = resolve_js_spec(rel, m.group(2), file_set)
        if target:
            for orig, local in split_import_list(m.group(1)):
                bind[local] = ("named", target, orig)
    for m in REQ_NAMED_RE.finditer(content):
        target = resolve_js_spec(rel, m.group(2), file_set)
        if target:
            bind[m.group(1)] = ("named", target, m.group(3)) if m.group(3) else ("module", target)
    for m in IMPORT_RE.finditer(content):
        default, braces, namespace, spec = m.groups()
        target = resolve_js_spec(rel, spec, file_set)
        if not target:
            continue
        if default:
            bind[default] = ("module", target)
        if namespace:
            bind[namespace] = ("module", target)
        if braces:
            for orig, local in split_import_list(braces):
                bind[local] = ("named", target, orig)
    for m in NEW_RE.finditer(content):
        inst[m.group(1)] = ("name", m.group(2))
    return {"bind": bind, "inst": inst, "classes": set(CLASS_RE.findall(content))}


def build_py_suffix_index(file_set):
    index = defaultdict(list)
    for path in file_set:
        if not path.endswith(".py"):
            continue
        parts = path[:-3].split("/")
        if parts[-1] == "__init__":
            parts = parts[:-1]
        for i in range(len(parts)):
            index["/".join(parts[i:])].append(path)
    return index


def resolve_py_module(rel, dotted, level, file_set, suffix_index):
    parts = [p for p in (dotted or "").split(".") if p]
    sub = "/".join(parts)
    rel_dir = posixpath.dirname(rel)
    if level > 0:
        base = rel_dir
        for _ in range(level - 1):
            base = posixpath.dirname(base)
        bases = [base]
    else:
        bases = [rel_dir] if rel_dir == "" else [rel_dir, ""]
    for base in bases:
        if sub:
            stem = posixpath.normpath(posixpath.join(base, sub))
            candidates = [stem + ".py", stem + "/__init__.py"]
        else:
            candidates = [posixpath.join(base, "__init__.py")] if level > 0 else []
        for cand in candidates:
            if cand in file_set:
                return cand
    if level == 0 and sub:
        hits = suffix_index.get(sub, [])
        if len(hits) == 1:
            return hits[0]
    return None


def parse_py_imports(rel, content, file_set, suffix_index):
    bind, inst = {}, {}
    try:
        tree = ast.parse(content)
    except (SyntaxError, ValueError, RecursionError):
        return EMPTY_IMPORTS
    classes = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef):
            classes.add(node.name)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                target = resolve_py_module(rel, alias.name, 0, file_set, suffix_index)
                if target:
                    bind[alias.asname or alias.name.split(".")[-1]] = ("module", target)
                if not alias.asname and "." in alias.name:
                    first = resolve_py_module(rel, alias.name.split(".")[0], 0, file_set, suffix_index)
                    if first:
                        bind[alias.name.split(".")[0]] = ("module", first)
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            for alias in node.names:
                local = alias.asname or alias.name
                sub = resolve_py_module(rel, (module + "." + alias.name) if module else alias.name,
                                        node.level, file_set, suffix_index)
                if sub:
                    bind[local] = ("module", sub)
                    continue
                target = resolve_py_module(rel, module, node.level, file_set, suffix_index)
                if target:
                    bind[local] = ("named", target, alias.name)
        elif isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
            func = node.value.func
            ref = None
            if isinstance(func, ast.Name) and func.id[:1].isupper():
                ref = ("name", func.id)
            elif isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name) and func.attr[:1].isupper():
                ref = ("attr", func.value.id, func.attr)
            if ref:
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        inst[target.id] = ref
                    elif isinstance(target, ast.Attribute):
                        inst[target.attr] = ref
    return {"bind": bind, "inst": inst, "classes": classes}


def build_resolver(functions, imports, strict):
    by_name, by_file_name = defaultdict(list), defaultdict(list)
    for f in functions:
        by_name[f["name"]].append(f)
        by_file_name[(f["file"], f["name"])].append(f)

    def in_file(path, name):
        return by_file_name.get((path, name), [])

    def class_target(info, rel, ref):
        if ref[0] == "name":
            bound = info["bind"].get(ref[1])
            if bound:
                return bound[1]
            if ref[1] in info["classes"] or by_file_name.get((rel, ref[1])):
                return rel
            return None
        bound = info["bind"].get(ref[1])
        return bound[1] if bound else None

    def resolve(rel, call):
        info = imports.get(rel) or EMPTY_IMPORTS
        name, recvs, out = call["name"], call.get("recv", []), []
        if not recvs:
            bound = info["bind"].get(name)
            if bound:
                if bound[0] == "named":
                    out += in_file(bound[1], bound[2])
                else:
                    out += in_file(bound[1], name) + in_file(bound[1], DEFAULT_EXPORT_NAME)
            out += in_file(rel, name)
        else:
            for recv in recvs:
                if recv in ("this", "self", "cls"):
                    out += in_file(rel, name)
                    continue
                bound = info["bind"].get(recv)
                if bound:
                    out += in_file(bound[1], name)
                ref = info["inst"].get(recv)
                if ref:
                    target = class_target(info, rel, ref)
                    if target:
                        out += in_file(target, name)
        if not out and not strict:
            cands = by_name.get(name, [])
            if 0 < len(cands) <= 3 and name not in CALL_STOP and len(name) >= 3:
                out = list(cands)
        seen, unique = set(), []
        for f in out:
            if f["key"] not in seen:
                seen.add(f["key"])
                unique.append(f)
        return unique

    return resolve, by_name


# ---------------------------------------------------------------------------
# Cross-file chain analysis
# ---------------------------------------------------------------------------

CALL_RE = re.compile(r"(?<![\w$])((?:[A-Za-z_$][\w$]*\s*\.\s*)*)([A-Za-z_$][\w$]*)\s*\(")
CALL_STOP = {"get", "set", "post", "put", "delete", "init", "main", "json", "log", "print", "len",
             "str", "int", "map", "filter", "then", "next", "use", "emit", "require", "append",
             "push", "join", "split", "format", "open", "write", "read", "close", "keys",
             "values", "items", "test", "describe", "expect", "isinstance", "super"}
DEF_PREFIXES = ("def ", "async def ", "function ", "export function", "async function",
                "export default function", "export async function")


def call_receivers(chain_text):
    segs = re.findall(IDENT, chain_text or "")
    if not segs:
        return []
    if len(segs) == 1:
        return [segs[0]]
    recvs = [segs[-1]]
    if segs[0] not in ("this", "self", "cls"):
        recvs.append(segs[0])
    return recvs


def analyze_unit(rel, lines, linenos, lang, rules, content, seed, use_sources,
                 known_names, def_starts):
    """Walk the given lines; return (tainted sinks, tainted calls to known functions)."""
    state, cache = TaintState(), {}
    sinks, calls = [], []
    if seed:
        state.set(seed, linenos[0] if linenos else 1, "request")

    for ln in linenos:
        raw = lines[ln - 1]
        if not raw.strip() or is_comment(raw):
            continue
        if seed and seed in state.variables:
            state.variables[seed] = (ln, "request")
        for name in [n for n, (seen, _) in state.variables.items() if ln - seen > SCOPE_WINDOW]:
            state.clear_name(name)
        if use_sources and lang == "js":
            seed_from_params(raw, ln, state)

        is_def = raw.lstrip().startswith(DEF_PREFIXES) or (rel, ln) in def_starts

        if not is_def:
            for item in rules:
                match, ctx = sink_matches(item, raw, lines, ln - 1, content, cache)
                if match is None:
                    continue
                after = ctx[match.end() - match.start():]
                target = first_argument(after) if item["first_arg"] else ctx
                if taint_in_text(target, state, ln, use_sources):
                    sinks.append({"rule": item, "line": ln, "code": raw.strip()[:200]})

            for m in CALL_RE.finditer(raw):
                name = m.group(2)
                if name not in known_names:
                    continue
                args = split_args(build_context(lines, ln - 1, m.end(), 8))
                pos, kw = [], {}
                for arg in args:
                    km = re.match(r"^(" + IDENT + r")\s*=(?!=)\s*(.*)$", arg, re.S) if lang == "py" else None
                    if km:
                        kw[km.group(1)] = bool(taint_in_text(km.group(2), state, ln, use_sources))
                    else:
                        pos.append(bool(taint_in_text(arg, state, ln, use_sources)))
                if any(pos) or any(kw.values()):
                    calls.append({"line": ln, "name": name, "recv": call_receivers(m.group(1)),
                                  "pos": pos, "kw": kw})

        update_regex_state(state, lines, ln - 1, use_sources)
    return sinks, calls


def tainted_param_indexes(call, callee):
    idx = [i for i, flag in enumerate(call["pos"]) if flag]
    for name, flag in call["kw"].items():
        if flag and name in callee["params"]:
            idx.append(callee["params"].index(name))
    return idx


def chain_files(steps):
    out = []
    for s in steps:
        if not out or out[-1] != s["file"]:
            out.append(s["file"])
    return out


def explain_chain(items, rule_item):
    steps = items[0][0]
    first, last, middle = steps[0], steps[-1], steps[1:-1]
    text = (f"Untrusted input (request data, argv or input()) enters in {first['file']} "
            f"({first['func']}(), line {first['line']})")
    if middle:
        text += " and is passed through " + ", then ".join(
            f"{s['func']}() in {s['file']}" for s in middle)
    text += (f" until it reaches a {rule_item['name']} sink in {last['file']} "
             f"({last['func']}(), line {last['line']}).")
    validators = [s["func"] for s in middle if VALIDATOR_RE.search(s["func"])]
    if validators:
        text += (" It passes through validator-like function(s) " + ", ".join(validators)
                 + "; confirm they really validate it.")
    if len(items) > 1:
        text += f" {len(items) - 1} other entry point(s) reach the same sink."
    return text


def analyze_chains(contents, functions, time_budget=90.0, strict=True):
    """Find source -> ... -> sink data-flow chains that span 2 to MAX_CHAIN_FILES files."""
    started = time.monotonic()
    file_set = set(contents)
    suffix_index = build_py_suffix_index(file_set)
    imports = {}
    for rel, text in contents.items():
        lang = detect_language(rel)
        if lang == "py":
            imports[rel] = parse_py_imports(rel, text, file_set, suffix_index)
        elif lang == "js":
            imports[rel] = parse_js_imports(rel, text, file_set)
    resolve, by_name = build_resolver(functions, imports, strict)
    known_names = set(by_name) | {local for info in imports.values() for local in info["bind"]}
    def_starts = {(f["file"], f["start"]) for f in functions}
    lines_cache = {rel: text.splitlines() for rel, text in contents.items()}
    summaries, param_calls = {}, {}
    stats = Counter()
    stats["functions"] = len(functions)
    stats["distinct_names"] = len(by_name)
    stats["imports_resolved"] = sum(len(v["bind"]) for v in imports.values())
    stats["instances_tracked"] = sum(len(v["inst"]) for v in imports.values())
    stats["functions_without_params"] = sum(1 for f in functions if not f["params"])

    def rules_for(lang):
        return [r for r in RULES_BY_LANG.get(lang, []) if r["needs_taint"]]

    # Pass 1: which parameters of each function reach a sink inside that function?
    bar = Progress(len(functions), "Chains  ")
    for n, f in enumerate(functions, 1):
        if n % 10 == 0 or n == len(functions):
            bar.update(n, f["file"])
        if time.monotonic() - started > time_budget:
            print("[!] Chain analysis time budget reached; results may be partial.", file=sys.stderr)
            stats["time_budget_hit"] = 1
            break
        if len(f["params"]) > MAX_FUNC_PARAMS or f["end"] - f["start"] > MAX_FUNC_LINES:
            stats["functions_too_big"] += 1
            continue
        lines = lines_cache.get(f["file"])
        if not lines:
            continue
        for idx, param in enumerate(f["params"]):
            sinks, calls = analyze_unit(f["file"], lines, list(range(f["start"], f["end"] + 1)), f["lang"],
                                        rules_for(f["lang"]), contents[f["file"]], param, False,
                                        known_names, def_starts)
            if sinks:
                best = max(sinks, key=lambda s: s["rule"]["score"])
                summaries.setdefault(f["key"], {})[idx] = {
                    "rule": best["rule"], "code": best["code"],
                    "steps": [{"file": f["file"], "func": f["name"], "line": best["line"]}]}
                stats["params_reaching_sink_directly"] += 1
            if calls:
                param_calls[(f["key"], idx)] = (f, calls)
    bar.finish()
    stats["params_forwarding_to_other_functions"] = len(param_calls)

    # Pass 2: propagate through callers (bounded depth).
    for _ in range(MAX_CHAIN_FILES):
        changed = False
        for (key, idx), (f, calls) in param_calls.items():
            if idx in summaries.get(key, {}):
                continue
            done = False
            for call in calls:
                for callee in resolve(f["file"], call):
                    if callee["key"] == key:
                        continue
                    for j in tainted_param_indexes(call, callee):
                        path = summaries.get(callee["key"], {}).get(j)
                        if not path:
                            continue
                        steps = [{"file": f["file"], "func": f["name"], "line": call["line"]}] + path["steps"]
                        if len(set(s["file"] for s in steps)) > MAX_CHAIN_FILES:
                            continue
                        summaries.setdefault(key, {})[idx] = {"rule": path["rule"], "code": path["code"], "steps": steps}
                        stats["params_reaching_sink_via_chain"] += 1
                        changed = done = True
                        break
                    if done:
                        break
                if done:
                    break
        if not changed:
            break
    stats["dangerous_params_total"] = sum(len(v) for v in summaries.values())
    stats["dangerous_functions"] = len(summaries)

    # Pass 3: real entry points (untrusted data passed into a function with a dangerous parameter).
    results, seen = [], set()
    by_file = defaultdict(list)
    for f in functions:
        by_file[f["file"]].append(f)

    for rel, text in contents.items():
        if time.monotonic() - started > time_budget:
            break
        lang = detect_language(rel)
        if lang not in ("py", "js"):
            continue
        lines = lines_cache[rel]
        covered = set()
        units = []
        for f in sorted(by_file.get(rel, []), key=lambda x: x["end"] - x["start"]):
            covered.update(range(f["start"], f["end"] + 1))
            units.append((f["name"], list(range(f["start"], f["end"] + 1))))
        units.append(("<module>", [n for n in range(1, len(lines) + 1) if n not in covered]))

        for unit_name, linenos in units:
            if not linenos:
                continue
            _, calls = analyze_unit(rel, lines, linenos, lang, [], text, None, True, known_names, def_starts)
            for call in calls:
                stats["untrusted_data_passed_to_known_name"] += 1
                callees = resolve(rel, call)
                stats["calls_resolved" if callees else "calls_unresolved"] += 1
                for callee in callees:
                    for j in tainted_param_indexes(call, callee):
                        path = summaries.get(callee["key"], {}).get(j)
                        if not path:
                            stats["callee_param_not_dangerous"] += 1
                            continue
                        steps = [{"file": rel, "func": unit_name, "line": call["line"]}] + path["steps"]
                        files = chain_files(steps)
                        if len(set(files)) < 2 or len(set(files)) > MAX_CHAIN_FILES:
                            stats["same_file_flow_ignored"] += 1
                            continue
                        sig = (steps[0]["file"], steps[0]["line"], steps[-1]["file"], steps[-1]["line"])
                        if sig in seen:
                            continue
                        seen.add(sig)
                        results.append((steps, path))
    stats["chain_paths_found"] = len(results)

    grouped = {}
    for steps, path in results:
        key = (path["rule"]["id"], steps[-1]["file"], steps[-1]["line"])
        grouped.setdefault(key, []).append((steps, path))
    stats["chains_found"] = len(grouped)

    if debug_on():
        debug("---- chain engine diagnostics ----")
        debug(f"{'resolution mode':<42} {'strict (import-aware)' if strict else 'loose (name fallback)'}")
        for key in ("functions", "distinct_names", "imports_resolved", "instances_tracked",
                    "functions_without_params", "functions_too_big", "params_reaching_sink_directly",
                    "params_forwarding_to_other_functions", "params_reaching_sink_via_chain",
                    "dangerous_functions", "dangerous_params_total",
                    "untrusted_data_passed_to_known_name", "calls_resolved", "calls_unresolved",
                    "callee_param_not_dangerous", "same_file_flow_ignored",
                    "chain_paths_found", "chains_found", "time_budget_hit"):
            debug(f"{key:<42} {stats.get(key, 0)}")
        for key, table in list(summaries.items())[:8]:
            first = next(iter(table.values()))
            debug(f"dangerous function: {key} -> {first['rule']['name']}")
        if not summaries:
            debug("No function has a parameter that reaches a sink.")
        elif stats["untrusted_data_passed_to_known_name"] == 0:
            debug("Dangerous helpers exist, but no untrusted data is passed into a function that is defined in this repo.")
        elif strict and stats["calls_unresolved"] > stats["calls_resolved"]:
            debug("Many calls could not be resolved through imports. Try --loose-chains to compare.")

    findings = []
    for items in grouped.values():
        items.sort(key=lambda it: -len(chain_files(it[0])))
        steps, path = items[0]
        rule_item = path["rule"]
        files = chain_files(steps)
        validators = [s["func"] for s in steps[1:-1] if VALIDATOR_RE.search(s["func"])]
        all_validated = all(any(VALIDATOR_RE.search(s["func"]) for s in st[1:-1]) for st, _ in items)
        confidence = "Medium" if all_validated else "High"
        note = ""
        if validators:
            note = (" | NOTE: passes through validator-like function(s) "
                    + ", ".join(validators) + " - verify they really validate.")
        route = " -> ".join(f"{s['file']}:{s['line']} {s['func']}()" for s in steps)
        extra = ""
        if len(items) > 1:
            others = [f"{st[0]['file']}:{st[0]['line']} {st[0]['func']}()" for st, _ in items[1:7]]
            extra = f" | {len(items) - 1} more entry point(s): " + "; ".join(others)
        label = f" [{len(items)} entry points]" if len(items) > 1 else ""
        findings.append(Finding(
            file=steps[-1]["file"], line=steps[-1]["line"], code=(route + note + extra)[:900],
            name=f"Cross-file Taint Chain ({len(files)} files): {rule_item['name']}{label}",
            family="chain:" + rule_item["id"], severity=rule_item["severity"],
            score=min(10.0, round(rule_item["score"] + 0.1 * (len(files) - 1), 1)),
            cwe=rule_item["cwe"], fix=rule_item["fix"], verify=rule_item["verify"],
            confidence=confidence, engine="chain", chain=steps,
            explain=explain_chain(items, rule_item)))
    return findings


# ---------------------------------------------------------------------------
# Folder scanning (parallel)
# ---------------------------------------------------------------------------

def collect_files(root):
    files = []
    for directory, subdirs, names in os.walk(root):
        subdirs[:] = sorted(d for d in subdirs if d.lower() not in SKIP_DIRS)
        for filename in sorted(names):
            full = os.path.join(directory, filename)
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            lang = detect_language(rel)
            if lang and not should_skip(rel) and not os.path.islink(full):
                files.append((rel, lang))
                if len(files) >= MAX_FILES_SCANNED:
                    return files
    return files


def scan_file_task(task):
    root, rel, lang = task
    full = os.path.join(root, rel)
    try:
        if os.path.getsize(full) > MAX_FILE_BYTES:
            return {"rel": rel, "skip": True}
        with open(full, "r", encoding="utf-8", errors="ignore") as handle:
            content = handle.read()
        if lang == "js":
            content = blank_block_comments(content)
        return {"rel": rel, "lang": lang, "findings": scan_content(rel, content, lang),
                "funcs": extract_functions(rel, content, lang),
                "content": content if lang in ("py", "js") else None}
    except Exception as error:
        return {"rel": rel, "error": f"{type(error).__name__}: {error}"}


def run_parallel(tasks, workers, progress):
    results = []
    for executor_cls in (ProcessPoolExecutor, ThreadPoolExecutor):
        results = []
        try:
            with executor_cls(max_workers=max(1, workers)) as pool:
                futures = [pool.submit(scan_file_task, t) for t in tasks]
                for i, future in enumerate(as_completed(futures), 1):
                    result = future.result()
                    results.append(result)
                    progress.update(i, result.get("rel", ""))
            progress.finish()
            return results
        except Exception as error:
            progress.finish()
            print(f"[!] {executor_cls.__name__} failed ({error}); retrying with threads.", file=sys.stderr)
    return results


def chain_eligible(rel):
    return not is_frontend(rel) and not is_build_file(rel)


def scan_folder(root, workers=20, chains=True, chain_time=90.0, strict=True):
    stage(1, 3, "Collecting source files...")
    files = collect_files(root)
    stage(2, 3, f"Scanning {len(files)} files with {workers} parallel workers...")
    progress = Progress(len(files), "Scanning")
    results = run_parallel([(root, rel, lang) for rel, lang in files], workers, progress) if files else []

    findings, contents, functions, scanned = [], {}, [], 0
    for res in sorted(results, key=lambda r: r["rel"]):
        if res.get("error"):
            print(f"[!] Could not scan {res['rel']}: {res['error']}", file=sys.stderr)
            continue
        if res.get("skip"):
            continue
        scanned += 1
        findings.extend(res["findings"])
        functions.extend(res["funcs"])
        if res.get("content") is not None:
            contents[res["rel"]] = res["content"]

    eligible_funcs = [f for f in functions if chain_eligible(f["file"])]
    eligible_contents = {k: v for k, v in contents.items() if chain_eligible(k)}
    if chains and eligible_funcs:
        skipped = len(functions) - len(eligible_funcs)
        note = f", {skipped} frontend/build functions excluded" if skipped else ""
        mode = "import-aware" if strict else "loose name matching"
        stage(3, 3, f"Cross-file chain analysis ({len(eligible_funcs)} functions{note}; {mode})...")
        chain_findings = analyze_chains(eligible_contents, eligible_funcs, chain_time, strict)
        sinks = {(c.file, c.line, c.family.split(":", 1)[1]) for c in chain_findings}
        findings = [f for f in findings if not (f.confidence == "Low" and (f.file, f.line, f.family) in sinks)]
        findings.extend(chain_findings)
    return findings, scanned


# ---------------------------------------------------------------------------
# Post-processing
# ---------------------------------------------------------------------------

def deduplicate(findings):
    best = {}
    for f in findings:
        origin = (f.chain[0]["file"], f.chain[0]["line"]) if f.chain else None
        key = (f.file, f.line, f.family, origin)
        old = best.get(key)
        if old is None:
            best[key] = f
        elif f.engine == "python-ast" and old.engine != "python-ast":
            best[key] = f
        elif f.score > old.score and old.engine != "python-ast":
            best[key] = f
    return list(best.values())


def group_findings(findings):
    output, groups = [], defaultdict(list)
    for f in findings:
        if f.group:
            groups[(f.file, f.family)].append(f)
        else:
            output.append(f)
    for items in groups.values():
        items.sort(key=lambda x: x.line)
        lines = ", ".join(str(x.line) for x in items[:12]) + (" ..." if len(items) > 12 else "")
        output.append(replace(
            items[0], name=f"{items[0].name} ({len(items)} routes grouped)",
            code=f"{len(items)} state-changing routes without CSRF middleware. Lines: {lines}"))
    return output


def weighted(f):
    return f.score * CONF_WEIGHT[f.confidence]


def calculate_risk(findings):
    risk = 0.0
    for idx, value in enumerate(sorted((weighted(f) for f in findings), reverse=True)):
        risk += (10.0 - risk) * (value / 10.0) * (1.0 if idx == 0 else 0.12)
    return round(min(risk, 10.0), 1)


def risk_label(risk):
    return "Critical" if risk >= 9 else "High" if risk >= 7 else "Medium" if risk >= 4 else "Low"


def evaluate(findings, truth_path):
    with open(truth_path, "r", encoding="utf-8") as handle:
        truth = json.load(handle)
    hits, misses = [], []
    for t in truth:
        ok = any(f.file.endswith(t["file"]) and (not t.get("cwe") or f.cwe == t["cwe"]) for f in findings)
        (hits if ok else misses).append(t)
    total = len(hits) + len(misses)
    return (len(hits) / total if total else 0.0), hits, misses


# ---------------------------------------------------------------------------
# Repository acquisition (git clone first, ZIP fallback)
# ---------------------------------------------------------------------------

def validate_github_url(url):
    parsed = urlparse(url.strip())
    if parsed.scheme != "https":
        raise ValueError("Only HTTPS GitHub URLs are supported.")
    if parsed.netloc.lower() not in {"github.com", "www.github.com"}:
        raise ValueError("Only github.com repository URLs are supported.")
    parts = [p for p in parsed.path.split("/") if p]
    if len(parts) < 2:
        raise ValueError("Expected a URL like https://github.com/<owner>/<repo>")
    owner, repo = parts[0], parts[1]
    if repo.endswith(".git"):
        repo = repo[:-4]
    if not re.fullmatch(r"[A-Za-z0-9_.-]+", owner) or not re.fullmatch(r"[A-Za-z0-9_.-]+", repo):
        raise ValueError("Invalid GitHub owner or repository name.")
    reference = None
    if len(parts) >= 4 and parts[2] == "tree":
        reference = "/".join(parts[3:])
        if not re.fullmatch(r"[A-Za-z0-9_./-]+", reference) or ".." in reference or reference.startswith("-"):
            raise ValueError("Invalid branch or tag name.")
    return owner, repo, reference


def git_clone(owner, repo, reference, destination):
    if not shutil.which("git"):
        raise RuntimeError("git is not installed")
    target = os.path.join(destination, repo)
    cmd = ["git", "clone", "--depth", "1", "--quiet"]
    if reference:
        cmd += ["--branch", reference]
    cmd += ["--", f"https://github.com/{owner}/{repo}.git", target]
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0")
    print(paint("[*] ", 51, bold=True) + f"git clone --depth 1 https://github.com/{owner}/{repo}.git")
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=600, env=env)
    if proc.returncode != 0:
        raise RuntimeError(f"git clone failed: {proc.stderr.strip()[:200]}")
    return target


def download_zip(owner, repo, reference, destination):
    if requests is None:
        raise RuntimeError("Install requests first: pip install requests")
    archive_url = f"https://github.com/{owner}/{repo}/archive/{reference or 'HEAD'}.zip"
    print(paint("[*] ", 51, bold=True) + f"Downloading {archive_url}")
    response = requests.get(archive_url, timeout=(10, 60), stream=True,
                            headers={"User-Agent": "ChainHawk-Scanner"})
    if response.status_code != 200:
        raise RuntimeError(f"Download failed with HTTP {response.status_code}. Is the repository public?")
    buffer, size = io.BytesIO(), 0
    for chunk in response.iter_content(chunk_size=256 * 1024):
        size += len(chunk)
        if size > MAX_ZIP_BYTES:
            raise RuntimeError("Repository archive exceeds the 300 MB limit.")
        buffer.write(chunk)
    buffer.seek(0)
    base = os.path.realpath(destination)
    with zipfile.ZipFile(buffer) as archive:
        entries = archive.infolist()
        if len(entries) > MAX_ARCHIVE_ENTRIES:
            raise RuntimeError("Archive contains too many files.")
        if sum(e.file_size for e in entries) > MAX_UNCOMPRESSED_BYTES:
            raise RuntimeError("Uncompressed archive contents exceed the allowed limit.")
        for entry in entries:
            target = os.path.realpath(os.path.join(base, entry.filename))
            if not (target == base or target.startswith(base + os.sep)):
                raise RuntimeError(f"Unsafe archive path detected: {entry.filename}")
        archive.extractall(base)
    on_disk = os.listdir(base)
    if len(on_disk) == 1 and os.path.isdir(os.path.join(base, on_disk[0])):
        return os.path.join(base, on_disk[0])
    return base


def fetch_repo(url, destination, use_git=True):
    owner, repo, reference = validate_github_url(url)
    if use_git:
        try:
            return git_clone(owner, repo, reference, destination)
        except Exception as error:
            print(f"[!] {error}; falling back to ZIP download.")
    return download_zip(owner, repo, reference, destination)


# ---------------------------------------------------------------------------
# File graph (SVG for HTML, Mermaid for export)
# ---------------------------------------------------------------------------

def chain_svg(steps):
    esc = html.escape
    box_w, box_h, gap = 230, 54, 46
    width = len(steps) * (box_w + gap) + 10
    parts = [f"<svg xmlns='http://www.w3.org/2000/svg' width='{width}' height='{box_h + 30}' "
             f"viewBox='0 0 {width} {box_h + 30}'>",
             "<defs><marker id='arr' markerWidth='8' markerHeight='8' refX='7' refY='4' orient='auto'>"
             "<path d='M0,0 L8,4 L0,8 z' fill='#aaa'/></marker></defs>"]
    for i, s in enumerate(steps):
        x = 5 + i * (box_w + gap)
        color = "#ff2d55" if i == 0 else "#ff9500" if i == len(steps) - 1 else "#0a84ff"
        role = "SOURCE" if i == 0 else "SINK" if i == len(steps) - 1 else "PASS"
        label = os.path.basename(s["file"])[:26]
        parts.append(f"<rect x='{x}' y='18' width='{box_w}' height='{box_h}' rx='8' fill='#101018' "
                     f"stroke='{color}' stroke-width='2'/>")
        parts.append(f"<text x='{x + 8}' y='13' fill='{color}' font-size='11' font-family='Arial'>{role}</text>")
        parts.append(f"<text x='{x + 8}' y='40' fill='#fff' font-size='13' font-family='Arial'>{esc(label)}:{s['line']}</text>")
        parts.append(f"<text x='{x + 8}' y='58' fill='#9ad' font-size='11' font-family='Arial'>{esc(s['func'][:30])}()</text>")
        if i < len(steps) - 1:
            parts.append(f"<line x1='{x + box_w}' y1='45' x2='{x + box_w + gap - 4}' y2='45' "
                         f"stroke='#aaa' stroke-width='2' marker-end='url(#arr)'/>")
    parts.append("</svg>")
    return "".join(parts)


def mermaid_graph(findings):
    nodes, edges = {}, []
    for f in findings:
        if not f.chain:
            continue
        files = chain_files(f.chain)
        for name in files:
            nodes.setdefault(name, f"n{len(nodes)}")
        for a, b in zip(files, files[1:]):
            edge = (nodes[a], nodes[b], f.cwe)
            if edge not in edges:
                edges.append(edge)
    out = ["graph LR"]
    out += [f'    {nid}["{name}"]' for name, nid in nodes.items()]
    out += [f"    {a} -->|{cwe}| {b}" for a, b, cwe in edges]
    return "\n".join(out) + "\n"


# ---------------------------------------------------------------------------
# Reports: HTML, PoC (Markdown), GitHub issue
# ---------------------------------------------------------------------------

SEV_COLOR = {"Critical": "#ff2d55", "High": "#ff9500", "Medium": "#ffcc00", "Low": "#34c759"}
CSS = """
body{font-family:Arial,sans-serif;background:#0a0a0f;color:#fff;padding:20px;max-width:1150px;margin:auto}
.card{background:#1a1a22;padding:15px;margin:12px 0;border-radius:10px}
pre{background:#000;padding:10px;overflow:auto;border-radius:6px;white-space:pre-wrap;word-break:break-all}
code{color:#64d2ff}.box{background:#1a1a22;padding:20px;border-radius:12px;margin:15px 0}
.bar{height:22px;border-radius:6px;margin:4px 0;color:#000;font-weight:bold;padding-left:8px;line-height:22px;min-width:22px}
.meter{background:#222;height:22px;border-radius:10px;overflow:hidden}
.fill{height:100%;background:linear-gradient(90deg,#34c759,#ffcc00,#ff9500,#ff2d55)}
.badge{display:inline-block;padding:2px 8px;border-radius:10px;font-size:12px;background:#333;margin-left:6px}
.graph{overflow:auto;background:#0d0d14;border-radius:8px;padding:6px;margin:8px 0}
.why{background:#14202b;border-left:3px solid #64d2ff;padding:8px 10px;border-radius:6px;margin:8px 0;color:#cfe8ff}
h1{background:linear-gradient(90deg,#00e5ff,#7c4dff,#ff4081);-webkit-background-clip:text;background-clip:text;color:transparent}
details{margin-top:8px;color:#ccc}summary{cursor:pointer;color:#ffd60a}.note{color:#aaa;font-size:13px}
"""


def generate_html(findings, total, risk, target):
    esc = html.escape
    counts = Counter(f.severity for f in findings)
    biggest = max([counts.get(s, 0) for s in SEV_COLOR] + [1])
    bars = "".join(
        f"<b>{esc(s)} ({counts.get(s, 0)})</b><div class='bar' style='width:{int(counts.get(s, 0) / biggest * 100)}%;"
        f"background:{c}'>{counts.get(s, 0)}</div>" for s, c in SEV_COLOR.items())
    cards = []
    for f in sorted(findings, key=weighted, reverse=True):
        graph = f"<div class='graph'>{chain_svg(f.chain)}</div>" if f.chain else ""
        why = f"<div class='why'><b>Why:</b> {esc(f.explain)}</div>" if f.explain else ""
        cards.append(
            f"<div class='card' style='border-left:5px solid {SEV_COLOR[f.severity]}'>"
            f"<b>[{esc(f.severity)} {f.score}] {esc(f.name)}</b>"
            f"<span class='badge'>{esc(f.cwe)}</span><span class='badge'>Confidence: {esc(f.confidence)}</span>"
            f"<span class='badge'>Engine: {esc(f.engine)}</span><br>"
            f"<code>{esc(f.file)}:{f.line}</code>{why}{graph}<pre>{esc(f.code)}</pre>"
            f"<p>Fix: {esc(f.fix)}</p><details><summary>How to verify</summary><p>{esc(f.verify)}</p>"
            f"<p class='note'>Only test systems you own or are authorized to test.</p></details></div>")
    body = "".join(cards) if cards else "<h3>No findings from the current rule set.</h3>"
    chains = sum(1 for f in findings if f.chain)
    return (
        "<!doctype html><html><head><meta charset='utf-8'>"
        "<meta http-equiv='Content-Security-Policy' content=\"default-src 'none'; style-src 'unsafe-inline'; img-src data:\">"
        f"<title>ChainHawk v{VERSION} Report</title><style>{CSS}</style></head><body>"
        f"<h1>ChainHawk v{VERSION}</h1><h2>Target: {esc(target)} | Files: {total} | Findings: {len(findings)} "
        f"| Chains: {chains} | Risk: {risk}/10 ({risk_label(risk)})</h2>"
        f"<div class='box'><h3>Dashboard</h3><p>Risk meter: {risk}/10</p>"
        f"<div class='meter'><div class='fill' style='width:{risk * 10}%'></div></div><br>{bars}"
        "<p class='note'>Static pattern, taint and cross-file chain analysis. High confidence means request data "
        "reaches the sink. Medium means database-sourced data, or a chain through a validator-like function. "
        "Low means pattern-only. Absence of findings does not mean the code is secure.</p></div>"
        f"{body}</body></html>")


def build_poc(findings, target, minimum="High"):
    chosen = [f for f in sorted(findings, key=weighted, reverse=True)
              if SEV_RANK[f.severity] >= SEV_RANK[minimum]]
    out = ["# ChainHawk Proof-of-Concept Report", "",
           f"- Target: {target}", f"- Tool: ChainHawk v{VERSION}",
           f"- Findings included: {len(chosen)} (severity {minimum} or higher)", "",
           "> Static analysis output. Every item below must be manually validated on a system you own "
           "or are authorized to test before it is reported as a confirmed vulnerability.", ""]
    for n, f in enumerate(chosen, 1):
        out += [f"## {n}. {f.name}", "",
                f"- Severity: {f.severity} ({f.score}/10)", f"- Confidence: {f.confidence}",
                f"- CWE: {f.cwe}", f"- Location: `{f.file}:{f.line}`", ""]
        if f.explain:
            out += ["### Why this is flagged", "", f.explain, ""]
        if f.chain:
            out += ["### Data-flow chain", ""]
            for i, s in enumerate(f.chain):
                role = "source/entry" if i == 0 else "sink" if i == len(f.chain) - 1 else "pass-through"
                out.append(f"{i + 1}. `{s['file']}:{s['line']}` in `{s['func']}()` ({role})")
            out.append("")
        out += ["### Evidence", "", "```text", f.code, "```", "",
                "### Validation steps (authorized testing only)", "", f.verify,
                "Use a local or staging copy, benign test values, and record request/response evidence.", "",
                "### Recommended fix", "", f.fix, ""]
    return "\n".join(out)


def build_issue_body(findings, target, limit=10):
    top = sorted(findings, key=weighted, reverse=True)[:limit]
    lines = [f"ChainHawk v{VERSION} static scan of {target}", "",
             "These are static-analysis leads and need manual confirmation.", ""]
    for f in top:
        lines.append(f"- **{f.severity}** {f.name} - `{f.file}:{f.line}` ({f.cwe}, confidence {f.confidence})")
    return "\n".join(lines)[:60000]


def create_github_issue(url, title, body, token):
    if requests is None:
        raise RuntimeError("Install requests first: pip install requests")
    owner, repo, _ = validate_github_url(url)
    response = requests.post(
        f"https://api.github.com/repos/{owner}/{repo}/issues",
        headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
                 "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "ChainHawk-Scanner"},
        json={"title": title, "body": body}, timeout=30)
    if response.status_code != 201:
        raise RuntimeError(f"GitHub API returned HTTP {response.status_code}: {response.text[:200]}")
    return response.json().get("html_url", "")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    except Exception:
        pass

    ap = argparse.ArgumentParser(description="ChainHawk - cross-file taint-aware static scanner")
    ap.add_argument("--url", help="Public GitHub repository URL")
    ap.add_argument("--path", help="Local folder to scan")
    ap.add_argument("--out", default="chainhawk_report.html", help="HTML report path")
    ap.add_argument("--json", help="Write findings as JSON")
    ap.add_argument("--graph", help="Write the chain file graph as a Mermaid (.mmd) file")
    ap.add_argument("--poc", nargs="?", const="chainhawk_poc.md", help="Write a PoC report (Markdown)")
    ap.add_argument("--truth", help="Ground-truth JSON file for recall measurement")
    ap.add_argument("--workers", type=int, default=20, help="Parallel workers (default 20)")
    ap.add_argument("--no-chain", action="store_true", help="Disable cross-file chain analysis")
    ap.add_argument("--loose-chains", action="store_true",
                    help="Also match calls by unique function name when imports cannot resolve them")
    ap.add_argument("--chain-time", type=float, default=90.0, help="Chain analysis time budget in seconds")
    ap.add_argument("--debug", action="store_true", help="Print chain engine diagnostics (same as CHAINHAWK_DEBUG=1)")
    ap.add_argument("--no-git", action="store_true", help="Download a ZIP instead of using git clone")
    ap.add_argument("--create-issue", action="store_true", help="Create a GitHub issue (needs GITHUB_TOKEN)")
    ap.add_argument("--yes", action="store_true", help="Skip the confirmation prompt for --create-issue")
    ap.add_argument("--fail-on", choices=["low", "medium", "high", "critical"],
                    help="Exit with code 1 if a finding at or above this severity exists")
    ap.add_argument("--keep", action="store_true", help="Keep downloaded repository folder")
    args = ap.parse_args()

    if args.debug:
        os.environ["CHAINHAWK_DEBUG"] = "1"

    print(banner_text())
    url = args.url
    if not url and not args.path:
        url = input("GitHub repository URL: ").strip()
        if not url:
            print("A --url or --path is required.")
            return 2
    if args.create_issue and not url:
        print("--create-issue needs --url (the repository that receives the issue).")
        return 2

    tmp = None
    try:
        if args.path:
            root = target = args.path
            if not os.path.isdir(root):
                print(f"Folder not found: {root}")
                return 2
        else:
            tmp = tempfile.mkdtemp(prefix="chainhawk_")
            root, target = fetch_repo(url, tmp, use_git=not args.no_git), url
        findings, total = scan_folder(root, args.workers, not args.no_chain, args.chain_time,
                                      strict=not args.loose_chains)
    except Exception as exc:
        print(f"[!] Error: {exc}")
        return 2
    finally:
        if tmp and not args.keep:
            shutil.rmtree(tmp, ignore_errors=True)

    findings = group_findings(deduplicate(findings))
    risk = calculate_risk(findings)
    counts = Counter(f.severity for f in findings)
    chains = [f for f in findings if f.chain]
    label = risk_label(risk)
    print(paint("\n[OK] Scan complete", 46, bold=True)
          + f" | Files: {total} | Findings: {len(findings)} | Chains: {len(chains)} | Risk: "
          + paint(f"{risk}/10 ({label})", SEV_ANSI[label], bold=True))
    print("   " + " | ".join(paint(f"{sev}: {counts.get(sev, 0)}", SEV_ANSI[sev], bold=True)
                             for sev in ("Critical", "High", "Medium", "Low")))
    for f in sorted(findings, key=weighted, reverse=True)[:25]:
        tag = paint(f"[{f.severity:<8} {f.score:<4} {f.confidence:<6}]", SEV_ANSI[f.severity])
        print(f" {tag} {f.name} - {f.file}:{f.line}")
    if chains:
        print(paint("\nChains found:", 213, bold=True))
    for f in chains[:10]:
        print(paint("  chain: ", 213) + " -> ".join(chain_files(f.chain)))
        print(paint("   why:  ", 244) + paint(f.explain, 250))

    if args.truth:
        if not os.path.isfile(args.truth):
            print(f"\n[!] Ground truth file not found: {args.truth}")
        else:
            recall, hits, misses = evaluate(findings, args.truth)
            print(f"\nRecall vs ground truth: {len(hits)}/{len(hits) + len(misses)} = {recall:.0%}")
            for t in misses:
                print(f"   MISSED: {t['file']} {t.get('cwe', '')}")

    with open(args.out, "w", encoding="utf-8") as fh:
        fh.write(generate_html(findings, total, risk, target))
    print(f"\nReport: {args.out}")
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump({"target": target, "files": total, "risk": risk,
                       "findings": [asdict(f) for f in findings]}, fh, indent=2)
        print(f"JSON:   {args.json}")
    if args.graph:
        with open(args.graph, "w", encoding="utf-8") as fh:
            fh.write(mermaid_graph(findings))
        print(f"Graph:  {args.graph}")
    if args.poc:
        with open(args.poc, "w", encoding="utf-8") as fh:
            fh.write(build_poc(findings, target))
        print(f"PoC:    {args.poc}")

    if args.create_issue:
        token = os.environ.get("GITHUB_TOKEN")
        if not token:
            print("[!] Set the GITHUB_TOKEN environment variable to create an issue.")
        else:
            print("[!] Issues on public repositories are visible to everyone. For real vulnerabilities "
                  "prefer a private security advisory.")
            answer = "yes" if args.yes else input("Create the issue now? Type 'yes' to continue: ").strip().lower()
            if answer == "yes":
                try:
                    link = create_github_issue(url, "ChainHawk security scan findings",
                                               build_issue_body(findings, target), token)
                    print(f"Issue created: {link}")
                except Exception as exc:
                    print(f"[!] Issue creation failed: {exc}")
            else:
                print("Issue creation cancelled.")

    if args.fail_on:
        threshold = SEV_RANK[args.fail_on.capitalize()]
        if any(SEV_RANK[f.severity] >= threshold for f in findings):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
