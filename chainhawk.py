#!/usr/bin/env python3
"""
ChainHawk v5.1 - Taint-aware static scanner for JavaScript/TypeScript and Python.

Usage:
    python3 chainhawk.py --url https://github.com/juice-shop/juice-shop
    python3 chainhawk.py --path ./local_repo
    python3 chainhawk.py --url https://github.com/owner/repo --truth ground_truth.json --json results.json
    python3 chainhawk.py --path . --fail-on high

Only scan code you own or are authorized to test.
"""

import argparse
import ast
import html
import io
import json
import os
import re
import shutil
import sys
import tempfile
import zipfile
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field, replace
from functools import lru_cache
from urllib.parse import urlparse

try:
    import requests
except ImportError:
    requests = None

VERSION = "5.1"

BANNER = (
    "\n=============================================================\n"
    f"  CHAINHAWK v{VERSION}\n"
    "  Python AST Engine | Safer Downloads | Improved Taint Analysis\n"
    "=============================================================\n"
)

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

LANG_BY_EXT = {
    ".js": "js", ".jsx": "js", ".mjs": "js", ".cjs": "js",
    ".ts": "js", ".tsx": "js",
    ".py": "py",
    ".yml": "cfg", ".yaml": "cfg", ".properties": "cfg",
    ".ini": "cfg", ".cfg": "cfg",
}

SKIP_DIRS = {
    "test", "tests", "__tests__", "spec", "e2e", "cypress",
    "mock", "mocks", "__mocks__", "example", "examples", "docs",
    "node_modules", ".git", "dist", "build", "coverage", "vendor",
    "venv", ".venv", "__pycache__", "bower_components", "scripts", "tools",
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

SEV_RANK = {"Low": 1, "Medium": 2, "High": 3, "Critical": 4}
CONF_WEIGHT = {"High": 1.0, "Medium": 0.75, "Low": 0.5}

DUMMY_WORDS = (
    "testing", "dummy", "example", "sample", "placeholder",
    "your_", "your-", "xxx", "test123", "changeme_example", "lorem",
)

IDENT = r"[A-Za-z_$][\w$]*"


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
        if not item:
            return None
        if line - item[0] > SCOPE_WINDOW:
            return None
        return item[1]


# ---------------------------------------------------------------------------
# Rules
# ---------------------------------------------------------------------------

def validate_secret(line, match):
    low_line = line.lower()
    if any(word in low_line for word in DUMMY_WORDS):
        return False

    value = match.group(1)
    low = value.lower()

    blocked_prefixes = (
        "your", "<", "$", "{", "%", "process", "env",
        "http", "/", "./", "#",
    )
    if low.startswith(blocked_prefixes):
        return False

    if len(set(value)) <= 2 or value.isalpha():
        return False

    return True


def rule(**kwargs):
    kwargs.setdefault("langs", ("js", "py"))
    kwargs.setdefault("needs_taint", False)
    kwargs.setdefault("confidence", "Low")
    kwargs.setdefault("first_arg", False)
    kwargs.setdefault("flags", 0)
    kwargs.setdefault("ctx_lines", CONTEXT_LINES)
    kwargs.setdefault("ast_only", False)
    return kwargs


RULES = [
    rule(
        id="eval", name="Code Injection via eval()", langs=("js",),
        sink=r"(?<![\w$.])eval\s*\(",
        severity="Critical", score=9.8, cwe="CWE-95", needs_taint=True,
        untainted={"name": "eval() Usage (Input Not Tainted)", "severity": "Low", "score": 3.0},
        fix="Never pass user-influenced data to eval(). Use JSON.parse or a safe expression parser.",
        verify="Trace the evaluated value back to request, database, file, or environment input.",
    ),
    rule(
        id="eval", name="Code Injection via eval()/exec()", langs=("py",),
        sink=r"(?<![\w.])(?:eval|exec)\s*\(",
        severity="Critical", score=9.8, cwe="CWE-95", needs_taint=True, ast_only=True,
        untainted={"name": "eval()/exec() Usage (Input Not Tainted)", "severity": "Low", "score": 3.0},
        fix="Use ast.literal_eval, JSON parsing, or an explicit parser instead of eval()/exec().",
        verify="Check whether any portion of the evaluated expression is attacker-controlled.",
    ),
    rule(
        id="dyncode", name="Dynamic Code Execution", langs=("js",),
        sink=(r"\bnew\s+Function\s*\(|\bvm\.(?:runIn\w+|compileFunction)\s*\("
              r"|\bnew\s+vm\.Script\s*\("),
        severity="Critical", score=9.5, cwe="CWE-94", needs_taint=True,
        untainted={"name": "Dynamic Code Execution (Input Not Tainted)", "severity": "Low", "score": 3.0},
        fix="Avoid dynamic code generation. The Node.js vm module is not a security boundary.",
        verify="Confirm attacker-controlled data reaches the generated code string.",
    ),
    rule(
        id="cmd", name="Command Injection", langs=("js",),
        sink=(r"(?<![\w$.])(?:exec|execSync|spawn|spawnSync|execFile|execFileSync)\s*\("
              r"|\bchild_process\.\w+\s*\("),
        requires=r"child_process",
        severity="Critical", score=9.8, cwe="CWE-78", needs_taint=True,
        fix="Use execFile() with an argument array and an allowlist. Avoid shell string construction.",
        verify="Check whether user input reaches a command string or argument without strict validation.",
    ),
    rule(
        id="cmd", name="Command Injection", langs=("py",),
        sink=r"\bos\.(?:system|popen)\s*\(|\bsubprocess\.\w+\s*\(",
        severity="Critical", score=9.8, cwe="CWE-78", needs_taint=True, ast_only=True,
        fix="Pass an argument list, avoid shell=True, and validate commands against an allowlist.",
        verify="Check whether user input reaches the command string, executable, or arguments.",
    ),
    rule(
        id="sqli", name="SQL Injection",
        sink=r"\.(?:query|execute|executemany|raw|queryRawUnsafe)\s*\(",
        extra=(r"(?is)\b(?:SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM)\b.*"
               r"(?:[\"']\s*\+|\+\s*[\"']|\$\{|\.format\(|\bf[\"']|[\"']\s*%\s*[\w(])"),
        severity="Critical", score=9.1, cwe="CWE-89", needs_taint=True,
        untainted={"name": "SQL Built by String Interpolation (Unverified)", "severity": "Medium", "score": 5.5},
        fix="Use parameterized queries, bound parameters, or prepared statements.",
        verify="Confirm that interpolated values are attacker-controlled and not strictly validated.",
    ),
    rule(
        id="nosqli", name="NoSQL Injection ($where)", langs=("js",),
        sink=r"\$where\s*:",
        severity="High", score=8.6, cwe="CWE-943", needs_taint=True,
        fix="Never build $where JavaScript expressions from user input. Use structured query operators.",
        verify="Check whether user input is concatenated into the $where expression.",
    ),
    rule(
        id="nosqli", name="NoSQL Operator Injection", langs=("js",),
        sink=(r"\.(?:find|findOne|findOneAndUpdate|updateOne|updateMany"
              r"|update|deleteOne|deleteMany|remove)\s*\("),
        requires=r"(?i)mongo|collection|marsdb|nedb",
        severity="High", score=7.5, cwe="CWE-943", needs_taint=True, ctx_lines=6,
        fix="Cast query values to expected types and reject object inputs before querying.",
        verify="Send an object such as {\"$ne\": null} in a test environment and inspect the resulting filter.",
    ),
    rule(
        id="xss", name="DOM XSS Sink", langs=("js",),
        sink=(r"\.(?:innerHTML|outerHTML)\s*=(?!=)|\bdocument\.write(?:ln)?\s*\("
              r"|\.insertAdjacentHTML\s*\("),
        severity="High", score=7.5, cwe="CWE-79", needs_taint=True,
        fix="Use textContent, safe templating, and output encoding.",
        verify="Check whether attacker-controlled data reaches an HTML-execution sink.",
    ),
    rule(
        id="xss_ng", name="Angular Sanitizer Bypass", langs=("js",),
        sink=r"\bbypassSecurityTrust(?:Html|Script|Style|Url|ResourceUrl)\s*\(",
        severity="High", score=7.5, cwe="CWE-79", needs_taint=True,
        untainted={"name": "Angular Sanitizer Bypass (Unverified)", "severity": "Low", "score": 2.5},
        fix="Avoid bypassSecurityTrust* APIs. Let Angular sanitize untrusted content.",
        verify="Check whether route parameters, query parameters, or API data reach the bypass call.",
    ),
    rule(
        id="ssrf", name="SSRF", langs=("js",),
        sink=(r"(?<![\w$.])(?:fetch|axios|got|needle|request)\s*\("
              r"|\baxios\.(?:get|post|put|delete|head|request)\s*\("
              r"|\bhttps?\.(?:get|request)\s*\("),
        severity="High", score=8.0, cwe="CWE-918", needs_taint=True, first_arg=True,
        fix="Allowlist destinations, resolve DNS, and block private/internal IP ranges.",
        verify="Check whether the URL or host is attacker-controlled and which internal services are reachable.",
    ),
    rule(
        id="ssrf", name="SSRF", langs=("py",),
        sink=(r"\brequests\.(?:get|post|put|delete|head|request)\s*\("
              r"|\burllib\.request\.urlopen\s*\("
              r"|\bhttpx\.(?:get|post|request)\s*\("),
        severity="High", score=8.0, cwe="CWE-918", needs_taint=True, first_arg=True, ast_only=True,
        fix="Allowlist destinations, resolve DNS, and block private/internal IP ranges.",
        verify="Check whether the URL or host is attacker-controlled and which internal services are reachable.",
    ),
    rule(
        id="path", name="Path Traversal", langs=("js",),
        sink=(r"\bfs(?:\.promises)?\.(?:readFile|readFileSync|createReadStream"
              r"|writeFile|writeFileSync|appendFile|unlink|unlinkSync"
              r"|readdir|readdirSync)\s*\("
              r"|\b(?:res|response)\.(?:sendFile|download)\s*\("
              r"|(?<![\w$.])sendFile\s*\("),
        severity="High", score=7.8, cwe="CWE-22", needs_taint=True, first_arg=True,
        fix="Resolve paths and ensure they remain inside an allowlisted base directory.",
        verify="Test traversal payloads such as ../ and absolute paths against the endpoint.",
    ),
    rule(
        id="path", name="Path Traversal", langs=("py",),
        sink=(r"(?<![\w.])open\s*\(|\bsend_file\s*\(|\bsend_from_directory\s*\("
              r"|\bos\.(?:remove|unlink|listdir)\s*\("),
        severity="High", score=7.8, cwe="CWE-22", needs_taint=True, first_arg=True, ast_only=True,
        fix="Use werkzeug.utils.secure_filename and verify the resolved path remains in the base directory.",
        verify="Test traversal payloads such as ../ and absolute paths against the endpoint.",
    ),
    rule(
        id="redirect", name="Open Redirect",
        sink=r"\b(?:res|response)\.redirect\s*\(|(?<![\w.$])redirect\s*\(",
        severity="Medium", score=6.1, cwe="CWE-601", needs_taint=True, first_arg=True,
        fix="Redirect only to exact allowlisted targets; do not rely on substring checks.",
        verify="Check whether arbitrary external URLs are accepted and how allowlists compare values.",
    ),
    rule(
        id="ssti", name="Server-Side Template Injection",
        sink=(r"\brender_template_string\s*\("
              r"|\b(?:ejs|pug|jade|handlebars|nunjucks)\.(?:render|compile|renderString)\s*\("),
        severity="High", score=8.5, cwe="CWE-1336", needs_taint=True,
        fix="Never compile templates from user input. Pass data as template variables only.",
        verify="Check whether the template source, rather than only template data, is attacker-controlled.",
    ),
    rule(
        id="deser", name="Unsafe Deserialization", langs=("py",),
        sink=r"\bpickle\.loads?\s*\(|\byaml\.load\s*\(|\bmarshal\.loads?\s*\(",
        skip_if=r"SafeLoader|safe_load",
        severity="Critical", score=9.0, cwe="CWE-502", needs_taint=True, ast_only=True,
        untainted={"name": "Unsafe Deserialization API (Unverified)", "severity": "Medium", "score": 5.0},
        fix="Use yaml.safe_load or JSON. Never deserialize untrusted data with pickle.",
        verify="Check whether the deserialized data can originate from a user or untrusted network source.",
    ),
    rule(
        id="xxe", name="XXE: External Entities Enabled",
        sink=r"\bnoent\s*:\s*true|\bresolve_entities\s*=\s*True",
        severity="High", score=7.5, cwe="CWE-611", confidence="Medium",
        fix="Disable entity expansion and external entity loading in XML parsers.",
        verify="Check whether the parser processes user-supplied or uploaded XML.",
    ),
    rule(
        id="xxe", name="XML Parsing: Review for XXE", langs=("js",),
        sink=r"\blibxml\w*\.parseXml\w*\s*\(|\bparseXml(?:String)?\s*\(",
        severity="Medium", score=5.5, cwe="CWE-611", confidence="Low",
        fix="Disable external entities and DTD loading in the XML parser.",
        verify="Inspect parser options and whether XML originates from user uploads.",
    ),
    rule(
        id="secret", name="Hardcoded Secret", langs=("js", "py", "cfg"),
        sink=(r"(?i)\b[\w$.]*(?:api[_-]?key|apikey|passw(?:or)?d|secret"
              r"|token|private[_-]?key)[\w$]*\s*[:=]\s*"
              r"['\"`]([^'\"`\s]{8,})['\"`]"),
        validate=validate_secret,
        severity="High", score=7.0, cwe="CWE-798", confidence="Medium",
        fix="Move secrets to environment variables or a secrets manager and rotate exposed values.",
        verify="Confirm the value is a real credential, not a label or test fixture, and rotate it if necessary.",
    ),
    rule(
        id="privkey", name="Hardcoded Private Key", langs=("js", "py", "cfg"),
        sink=r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----",
        severity="High", score=8.0, cwe="CWE-798", confidence="High",
        fix="Never commit private keys. Load them from secure storage and rotate exposed keys.",
        verify="Check whether the key is used for TLS, JWT signing, or other production cryptography.",
    ),
    rule(
        id="jwtnone", name="JWT 'none' Algorithm Allowed",
        sink=r"algorithms\s*:\s*\[\s*['\"]none['\"]",
        severity="High", score=8.0, cwe="CWE-347", confidence="Medium",
        fix="Pin an explicit strong algorithm allowlist when verifying JWTs.",
        verify="Attempt verification of an unsigned token in a controlled test environment.",
    ),
    rule(
        id="hash", name="Weak Hash Algorithm",
        sink=r"\bcreateHash\s*\(\s*['\"](?:md5|sha1)['\"]|\bhashlib\.(?:md5|sha1)\s*\(",
        severity="Medium", score=5.3, cwe="CWE-327", confidence="Medium",
        fix="Use bcrypt or Argon2 for passwords and SHA-256 or stronger for integrity.",
        verify="Check whether the hash protects passwords, tokens, or other security-sensitive data.",
    ),
    rule(
        id="cors", name="Permissive CORS",
        sink=(r"Access-Control-Allow-Origin['\"]?\s*[,:].*\*"
              r"|\borigin\s*:\s*['\"]\*['\"]"
              r"|(?<![\w$.])cors\(\s*\)|\bCORS\(\s*app\s*\)"),
        severity="Medium", score=5.0, cwe="CWE-942", confidence="Medium",
        fix="Allow specific trusted origins only.",
        verify="Check whether credentials or cookies are sent and whether sensitive endpoints are exposed.",
    ),
    rule(
        id="tls", name="TLS Verification Disabled",
        sink=(r"rejectUnauthorized\s*:\s*false|\bverify\s*=\s*False"
              r"|NODE_TLS_REJECT_UNAUTHORIZED['\"]?\]?\s*=\s*['\"]?0"),
        severity="Medium", score=5.9, cwe="CWE-295", confidence="Medium",
        fix="Keep certificate verification enabled; use a custom CA bundle when required.",
        verify="Check whether the code path runs in production or only in local development.",
    ),
    rule(
        id="debug", name="Debug Mode Enabled", langs=("py",),
        sink=r"\.run\([^)]*debug\s*=\s*True",
        severity="Medium", score=5.0, cwe="CWE-489", ast_only=True,
        fix="Disable debug mode in production. Development debuggers can enable code execution.",
        verify="Check whether this entry point is used in production deployments.",
    ),
    rule(
        id="csrf", name="Missing CSRF Protection", group=True,
        sink=(r"\b(?:app|router)\.(?:post|put|delete|patch)\s*\("
              r"|@\w+\.route\(.*methods\s*=\s*\[[^\]]*['\"](?:POST|PUT|DELETE|PATCH)"),
        unless_file=r"(?i)csurf|csrf|xsrf|CSRFProtect",
        severity="Low", score=3.0, cwe="CWE-352", confidence="Low",
        fix="Add CSRF protection or use SameSite cookies where applicable.",
        verify="CSRF matters primarily when authentication relies on cookies rather than bearer tokens.",
    ),
]

for _item in RULES:
    _item["_sink"] = re.compile(_item["sink"], _item["flags"])
    for _key in ("requires", "extra", "skip_if", "unless_file"):
        _item["_" + _key] = re.compile(_item[_key]) if _item.get(_key) else None

RULES_BY_LANG = defaultdict(list)
for _item in RULES:
    for _lang in _item["langs"]:
        RULES_BY_LANG[_lang].append(_item)


# ---------------------------------------------------------------------------
# Taint analysis (regex engine)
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
    r"(?<![\w$])(?:parseInt|parseFloat|Number|Boolean|encodeURIComponent|encodeURI"
    r"|escapeHtml|escape|sanitize\w*|DOMPurify\.sanitize|path\.basename|basename"
    r"|isInt|isUUID|isNumeric|int|float|shlex\.quote|bleach\.clean|html\.escape)"
    r"\s*\((?:[^()]|\([^()]*\))*\)"
)

ASSIGN_RE = re.compile(
    r"^\s*(?:(?:export\s+)?(?:const|let|var)\s+)?"
    r"(" + IDENT + r")\s*"
    r"(?::\s*[\w<>\[\],.| ]+?)?\s*(\+?=)(?![=>])\s*(.*)$"
)

DESTRUCT_RE = re.compile(
    r"^\s*(?:export\s+)?(?:const|let|var)\s*\{([^}]*)\}\s*=\s*(.*)$"
)

HANDLER_PARAM_RE = re.compile(r"\(\s*\{\s*([^}]*?)\s*\}\s*:\s*Request\b")
REQUEST_PART_NAMES = {"query", "body", "params", "headers", "cookies"}

RESET_RE = {
    "js": re.compile(
        r"^(?:export\s+)?(?:default\s+)?(?:async\s+)?function\b"
        r"|^module\.exports\b|^export\s+(?:default|class)\b"
    ),
    "py": re.compile(r"^\s*(?:async\s+)?def\s"),
    "cfg": None,
}


@lru_cache(maxsize=4096)
def variable_regex(name):
    return re.compile(r"(?<![\w$.])" + re.escape(name) + r"\b(?!\.length)(?!\s*:(?!:))")


def taint_in_text(text, state, line):
    cleaned = SANITIZER_CALL_RE.sub("", text)

    if SOURCE_RE.search(cleaned):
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


def rhs_origin(rhs, state, line):
    cleaned = SANITIZER_CALL_RE.sub("", rhs)
    origin = taint_in_text(cleaned, state, line)
    if origin:
        return origin
    if DB_SOURCE_RE.search(cleaned):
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


def update_regex_state(state, lines, index):
    raw = lines[index]
    line = index + 1

    destruct = DESTRUCT_RE.match(raw)
    if destruct:
        rhs = destruct.group(2) or (lines[index + 1] if index + 1 < len(lines) else "")
        origin = rhs_origin(rhs, state, line)
        for part in destruct.group(1).split(","):
            name = part.split(":")[-1].split("=")[0].strip().lstrip(".")
            if re.fullmatch(IDENT, name or ""):
                if origin:
                    state.set(name, line, origin)
                else:
                    state.clear_name(name)
        return

    assignment = ASSIGN_RE.match(raw)
    if not assignment:
        return

    name, operator, rhs = assignment.groups()
    if not rhs.strip():
        rhs = lines[index + 1] if index + 1 < len(lines) else ""

    origin = rhs_origin(rhs, state, line)
    if origin:
        state.set(name, line, origin)
    elif operator != "+=":
        state.clear_name(name)


def first_argument(text):
    depth = 0
    quote = None
    output = []
    index = 0

    while index < len(text):
        char = text[index]
        if quote:
            output.append(char)
            if char == "\\" and index + 1 < len(text):
                index += 1
                output.append(text[index])
            elif char == quote:
                quote = None
        elif char in "'\"`":
            quote = char
            output.append(char)
        elif char in "([{":
            depth += 1
            output.append(char)
        elif char in ")]}":
            if depth == 0:
                break
            depth -= 1
            output.append(char)
        elif char == "," and depth == 0:
            break
        else:
            output.append(char)
        index += 1

    return "".join(output)


# ---------------------------------------------------------------------------
# Python AST engine
# ---------------------------------------------------------------------------

PY_SOURCE_CALLS = {
    "request.args.get", "request.form.get", "request.json.get",
    "request.values.get", "request.get_json", "input",
}
PY_SANITIZER_CALLS = {"int", "float", "bool", "html.escape", "shlex.quote", "os.path.basename"}


class PythonAstEngine:
    def __init__(self, source, file_path):
        self.source = source
        self.file_path = file_path
        self.lines = source.splitlines()
        self.findings = []
        self.state = TaintState()
        self.tree = None
        self.parsed = False

    def analyze(self):
        try:
            self.tree = ast.parse(self.source, filename=self.file_path)
        except (SyntaxError, ValueError, RecursionError):
            return []
        self.parsed = True
        self.walk(self.tree)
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
        end = min(node.lineno + CONTEXT_LINES, len(self.lines))
        return " ".join(p.strip() for p in self.lines[start:end])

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
            origin = self.taint(node.func) if isinstance(node.func, ast.Attribute) else None
            if origin:
                return origin
            for arg in node.args:
                origin = self.taint(arg)
                if origin:
                    return origin
            for kw in node.keywords:
                origin = self.taint(kw.value)
                if origin:
                    return origin
            return None

        if isinstance(node, ast.BinOp):
            return self.taint(node.left) or self.taint(node.right)

        if isinstance(node, ast.JoinedStr):
            for value in node.values:
                origin = self.taint(value)
                if origin:
                    return origin
            return None

        if isinstance(node, ast.FormattedValue):
            return self.taint(node.value)

        if isinstance(node, ast.Starred):
            return self.taint(node.value)

        if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
            for element in node.elts:
                origin = self.taint(element)
                if origin:
                    return origin
            return None

        if isinstance(node, ast.Dict):
            for value in node.values:
                origin = self.taint(value)
                if origin:
                    return origin
            return None

        if isinstance(node, ast.IfExp):
            return self.taint(node.body) or self.taint(node.orelse)

        if isinstance(node, ast.BoolOp):
            for value in node.values:
                origin = self.taint(value)
                if origin:
                    return origin
            return None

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

            props = item
            confidence = item["confidence"]

            if item["needs_taint"]:
                if item.get("first_arg"):
                    targets = node.args[:1]
                else:
                    targets = list(node.args) + [kw.value for kw in node.keywords]

                origin = None
                for target in targets:
                    origin = self.taint(target)
                    if origin:
                        break

                if origin is None:
                    fallback = item.get("untainted")
                    if not fallback:
                        continue
                    props = {**item, **fallback}
                    confidence = "Low"
                else:
                    confidence = "High" if origin == "request" else "Medium"

            self.findings.append(Finding(
                file=self.file_path, line=node.lineno, code=self.line_text(node),
                name=props["name"], family=item["id"], severity=props["severity"],
                score=props["score"], cwe=item["cwe"], fix=item["fix"],
                verify=item["verify"], confidence=confidence,
                group=bool(item.get("group")), engine="python-ast",
            ))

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

    def handle_assign(self, node):
        origin = self.taint(node.value)
        for target in node.targets:
            self.assign_target(target, origin, node.lineno)

    def handle_ann_assign(self, node):
        if node.value is not None:
            self.assign_target(node.target, self.taint(node.value), node.lineno)

    def handle_aug_assign(self, node):
        origin = self.taint(node.value)
        if isinstance(node.target, ast.Name) and origin:
            self.state.set(node.target.id, node.lineno, origin)

    def handle_with(self, node):
        for item in node.items:
            origin = self.taint(item.context_expr)
            if item.optional_vars is not None:
                self.assign_target(item.optional_vars, origin, node.lineno)

    def handle_for(self, node):
        self.assign_target(node.target, self.taint(node.iter), node.lineno)

    def handle_function(self, node):
        saved = dict(self.state.variables)
        self.state.clear()
        self.walk(node)
        self.state.variables = saved

    def walk(self, node):
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self.handle_function(child)
                continue

            if isinstance(child, ast.Assign):
                for sub in ast.walk(child.value):
                    pass
                self.handle_assign(child)
            elif isinstance(child, ast.AnnAssign):
                self.handle_ann_assign(child)
            elif isinstance(child, ast.AugAssign):
                self.handle_aug_assign(child)
            elif isinstance(child, (ast.With, ast.AsyncWith)):
                self.handle_with(child)
            elif isinstance(child, (ast.For, ast.AsyncFor)):
                self.handle_for(child)
            elif isinstance(child, ast.Call):
                self.scan_call(child)

            self.walk(child)


# ---------------------------------------------------------------------------
# File scanning
# ---------------------------------------------------------------------------

def detect_language(relative_path):
    name = os.path.basename(relative_path).lower()
    if name.startswith(".env"):
        return "cfg"
    return LANG_BY_EXT.get(os.path.splitext(name)[1])


def should_skip(relative_path):
    lowered = relative_path.lower()
    name = os.path.basename(lowered)

    if name in SKIP_NAMES:
        return True
    if any(part in name for part in SKIP_NAME_PARTS):
        return True
    if any(lowered.startswith(prefix) for prefix in SKIP_PATH_PREFIXES):
        return True
    return any(d in SKIP_DIRS for d in lowered.split("/")[:-1])


def is_comment(line):
    return line.strip().startswith(("//", "#", "*", "/*", "<!--"))


def build_context(lines, index, start_column, span=CONTEXT_LINES):
    parts = [lines[index][start_column:]]
    if not lines[index].rstrip().endswith(";"):
        for offset in range(index + 1, min(index + span, len(lines))):
            parts.append(lines[offset])
            if lines[offset].rstrip().endswith(";"):
                break
    return " ".join(part.strip() for part in parts)


def scan_regex(rel, content, language, skip_ast_only=False):
    lines = content.splitlines()
    rules = RULES_BY_LANG.get(language, [])

    if skip_ast_only:
        rules = [r for r in rules if not r.get("ast_only")]

    if "/frontend/" in "/" + rel or rel.endswith((".component.ts", ".service.ts")):
        rules = [r for r in rules if r["id"] != "secret"]

    if not rules:
        return []

    findings = []
    state = TaintState()
    requires_cache = {}
    unless_cache = {}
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
            match = item["_sink"].search(raw)
            if not match:
                continue

            cache_key = item["id"] + item["name"]

            if item["_requires"]:
                if cache_key not in requires_cache:
                    requires_cache[cache_key] = bool(item["_requires"].search(content))
                if not requires_cache[cache_key]:
                    continue

            if item["_unless_file"]:
                if item["id"] not in unless_cache:
                    unless_cache[item["id"]] = bool(item["_unless_file"].search(content))
                if unless_cache[item["id"]]:
                    continue

            if item.get("validate") and not item["validate"](raw, match):
                continue

            context = build_context(lines, index, match.start(), item["ctx_lines"])

            if item["_extra"] and not item["_extra"].search(context):
                continue
            if item["_skip_if"] and item["_skip_if"].search(context):
                continue

            props = item
            confidence = item["confidence"]

            if item["needs_taint"]:
                after = context[match.end() - match.start():]
                target = first_argument(after) if item["first_arg"] else context
                origin = taint_in_text(target, state, line)

                if origin is None:
                    fallback = item.get("untainted")
                    if not fallback:
                        continue
                    props = {**item, **fallback}
                    confidence = "Low"
                else:
                    confidence = "High" if origin == "request" else "Medium"

            findings.append(Finding(
                file=rel, line=line, code=raw.strip()[:220],
                name=props["name"], family=item["id"], severity=props["severity"],
                score=props["score"], cwe=item["cwe"], fix=item["fix"],
                verify=item["verify"], confidence=confidence,
                group=bool(item.get("group")), engine="regex",
            ))

        if language != "py":
            update_regex_state(state, lines, index)
        else:
            update_py_regex_state(state, lines, index)

    return findings


def update_py_regex_state(state, lines, index):
    assignment = ASSIGN_RE.match(lines[index])
    if not assignment:
        return
    name, operator, rhs = assignment.groups()
    origin = rhs_origin(rhs, state, index + 1)
    if origin:
        state.set(name, index + 1, origin)
    elif operator != "+=":
        state.clear_name(name)


def scan_content(rel, content, language):
    if language == "py":
        engine = PythonAstEngine(content, rel)
        try:
            ast_findings = engine.analyze()
        except Exception as error:
            print(f"[!] AST analysis failed for {rel}: {error}", file=sys.stderr)
            ast_findings = []
            engine.parsed = False

        regex_findings = scan_regex(rel, content, language, skip_ast_only=engine.parsed)
        return ast_findings + regex_findings

    return scan_regex(rel, content, language)


def scan_folder(root):
    findings = []
    total = 0

    for directory, subdirectories, filenames in os.walk(root):
        subdirectories[:] = [d for d in subdirectories if d.lower() not in SKIP_DIRS]

        for filename in filenames:
            if total >= MAX_FILES_SCANNED:
                return findings, total

            full_path = os.path.join(directory, filename)
            rel = os.path.relpath(full_path, root).replace(os.sep, "/")
            language = detect_language(rel)

            if not language or should_skip(rel):
                continue

            try:
                if os.path.getsize(full_path) > MAX_FILE_BYTES:
                    continue
                with open(full_path, "r", encoding="utf-8", errors="ignore") as handle:
                    content = handle.read()
            except OSError as error:
                print(f"[!] Could not read {rel}: {error}", file=sys.stderr)
                continue

            total += 1
            findings.extend(scan_content(rel, content, language))

    return findings, total


# ---------------------------------------------------------------------------
# Post-processing
# ---------------------------------------------------------------------------

def deduplicate(findings):
    best = {}
    for finding in findings:
        key = (finding.file, finding.line, finding.family)
        existing = best.get(key)
        if existing is None:
            best[key] = finding
        elif finding.engine == "python-ast" and existing.engine != "python-ast":
            best[key] = finding
        elif finding.score > existing.score and existing.engine != "python-ast":
            best[key] = finding
    return list(best.values())


def group_findings(findings):
    output = []
    groups = defaultdict(list)

    for finding in findings:
        if finding.group:
            groups[(finding.file, finding.family)].append(finding)
        else:
            output.append(finding)

    for items in groups.values():
        items.sort(key=lambda item: item.line)
        lines = ", ".join(str(item.line) for item in items[:12])
        suffix = " ..." if len(items) > 12 else ""

        output.append(replace(
            items[0],
            name=f"{items[0].name} ({len(items)} routes grouped)",
            code=(f"{len(items)} state-changing routes without CSRF middleware. "
                  f"Lines: {lines}{suffix}"),
        ))

    return output


def calculate_risk(findings):
    values = sorted((f.score * CONF_WEIGHT[f.confidence] for f in findings), reverse=True)
    risk = 0.0
    for index, value in enumerate(values):
        multiplier = 1.0 if index == 0 else 0.12
        risk += (10.0 - risk) * (value / 10.0) * multiplier
    return round(min(risk, 10.0), 1)


def risk_label(risk):
    if risk >= 9:
        return "Critical"
    if risk >= 7:
        return "High"
    if risk >= 4:
        return "Medium"
    return "Low"


def evaluate(findings, truth_path):
    with open(truth_path, "r", encoding="utf-8") as handle:
        truth = json.load(handle)

    hits, misses = [], []
    for expected in truth:
        matched = any(
            f.file.endswith(expected["file"]) and (not expected.get("cwe") or f.cwe == expected["cwe"])
            for f in findings
        )
        (hits if matched else misses).append(expected)

    total = len(hits) + len(misses)
    return (len(hits) / total if total else 0.0), hits, misses


# ---------------------------------------------------------------------------
# Secure GitHub download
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

    if not re.fullmatch(r"[A-Za-z0-9_.-]+", owner):
        raise ValueError("Invalid GitHub owner name.")
    if not re.fullmatch(r"[A-Za-z0-9_.-]+", repo):
        raise ValueError("Invalid GitHub repository name.")

    reference = "HEAD"
    if len(parts) >= 4 and parts[2] == "tree":
        reference = parts[3]
        if not re.fullmatch(r"[A-Za-z0-9_./-]+", reference) or ".." in reference:
            raise ValueError("Invalid branch or tag name.")

    return owner, repo, reference


def download_repo(url, destination):
    if requests is None:
        raise RuntimeError("Install requests first: pip install requests")

    owner, repo, reference = validate_github_url(url)
    archive_url = f"https://github.com/{owner}/{repo}/archive/{reference}.zip"
    print(f"[*] Downloading {archive_url}")

    response = requests.get(
        archive_url, timeout=(10, 60), stream=True, allow_redirects=True,
        headers={"User-Agent": "ChainHawk-Scanner"},
    )

    if response.status_code != 200:
        raise RuntimeError(f"Download failed with HTTP {response.status_code}. Is the repository public?")

    buffer = io.BytesIO()
    downloaded = 0
    for chunk in response.iter_content(chunk_size=256 * 1024):
        if not chunk:
            continue
        downloaded += len(chunk)
        if downloaded > MAX_ZIP_BYTES:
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


# ---------------------------------------------------------------------------
# HTML report
# ---------------------------------------------------------------------------

SEV_COLOR = {"Critical": "#ff2d55", "High": "#ff9500", "Medium": "#ffcc00", "Low": "#34c759"}

CSS = """
body{font-family:Arial,sans-serif;background:#0a0a0f;color:#fff;padding:20px;max-width:1100px;margin:auto}
.card{background:#1a1a22;padding:15px;margin:12px 0;border-radius:10px}
pre{background:#000;padding:10px;overflow:auto;border-radius:6px;white-space:pre-wrap;word-break:break-all}
code{color:#64d2ff}
.box{background:#1a1a22;padding:20px;border-radius:12px;margin:15px 0}
.bar{height:22px;border-radius:6px;margin:4px 0;color:#000;font-weight:bold;padding-left:8px;line-height:22px;min-width:22px}
.meter{background:#222;height:22px;border-radius:10px;overflow:hidden}
.fill{height:100%;background:linear-gradient(90deg,#34c759,#ffcc00,#ff9500,#ff2d55)}
.badge{display:inline-block;padding:2px 8px;border-radius:10px;font-size:12px;background:#333;margin-left:6px}
details{margin-top:8px;color:#ccc}
summary{cursor:pointer;color:#ffd60a}
.note{color:#aaa;font-size:13px}
"""


def generate_html(findings, total, risk, target):
    esc = html.escape
    counts = Counter(f.severity for f in findings)
    maximum = max([counts.get(s, 0) for s in SEV_COLOR] + [1])

    bars = "".join(
        f"<b>{esc(s)} ({counts.get(s, 0)})</b>"
        f"<div class='bar' style='width:{int(counts.get(s, 0) / maximum * 100)}%;"
        f"background:{c}'>{counts.get(s, 0)}</div>"
        for s, c in SEV_COLOR.items()
    )

    ordered = sorted(findings, key=lambda f: f.score * CONF_WEIGHT[f.confidence], reverse=True)

    cards = []
    for f in ordered:
        cards.append(
            f"<div class='card' style='border-left:5px solid {SEV_COLOR[f.severity]}'>"
            f"<b>[{esc(f.severity)} {f.score}] {esc(f.name)}</b>"
            f"<span class='badge'>{esc(f.cwe)}</span>"
            f"<span class='badge'>Confidence: {esc(f.confidence)}</span>"
            f"<span class='badge'>Engine: {esc(f.engine)}</span><br>"
            f"<code>{esc(f.file)}:{f.line}</code>"
            f"<pre>{esc(f.code)}</pre>"
            f"<p>Fix: {esc(f.fix)}</p>"
            f"<details><summary>How to verify</summary><p>{esc(f.verify)}</p>"
            f"<p class='note'>Only test systems you own or are authorized to test.</p>"
            f"</details></div>"
        )

    body = "".join(cards) if cards else "<h3>No findings from the current rule set.</h3>"

    return (
        "<!doctype html><html><head><meta charset='utf-8'>"
        "<meta http-equiv='Content-Security-Policy' content=\"default-src 'none'; style-src 'unsafe-inline'\">"
        f"<title>ChainHawk v{VERSION} Report</title><style>{CSS}</style></head><body>"
        f"<h1>ChainHawk v{VERSION}</h1>"
        f"<h2>Target: {esc(target)} | Files: {total} | Findings: {len(findings)} | "
        f"Risk: {risk}/10 ({risk_label(risk)})</h2>"
        f"<div class='box'><h3>Dashboard</h3><p>Risk meter: {risk}/10</p>"
        f"<div class='meter'><div class='fill' style='width:{risk * 10}%'></div></div><br>{bars}"
        "<p class='note'>Static pattern and taint analysis. High confidence means request data "
        "reaches the sink. Medium means database-sourced data or contextual pattern. Low means "
        "pattern-only. Absence of findings does not mean the code is secure.</p></div>"
        f"{body}</body></html>"
    )


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass

    parser = argparse.ArgumentParser(description="ChainHawk - taint-aware static scanner")
    parser.add_argument("--url", help="Public GitHub repository URL")
    parser.add_argument("--path", help="Local folder to scan")
    parser.add_argument("--out", default="chainhawk_report.html", help="HTML report path")
    parser.add_argument("--json", help="Write findings as JSON")
    parser.add_argument("--truth", help="Ground-truth JSON file for recall measurement")
    parser.add_argument("--fail-on", choices=["low", "medium", "high", "critical"],
                        help="Exit with code 1 if a finding at or above this severity exists")
    parser.add_argument("--keep", action="store_true", help="Keep downloaded repository folder")
    args = parser.parse_args()

    print(BANNER)

    url = args.url
    if not url and not args.path:
        url = input("GitHub repository URL: ").strip()
        if not url:
            print("A --url or --path is required.")
            return 2

    temporary_directory = None

    try:
        if args.path:
            root = target = args.path
            if not os.path.isdir(root):
                print(f"Folder not found: {root}")
                return 2
        else:
            temporary_directory = tempfile.mkdtemp(prefix="chainhawk_")
            root = download_repo(url, temporary_directory)
            target = url

        print("[*] Scanning...")
        findings, total = scan_folder(root)

    except Exception as error:
        print(f"[!] Error: {error}")
        return 2

    finally:
        if temporary_directory and not args.keep:
            shutil.rmtree(temporary_directory, ignore_errors=True)

    findings = group_findings(deduplicate(findings))
    risk = calculate_risk(findings)
    counts = Counter(f.severity for f in findings)

    print(f"\n[OK] Scan complete | Files: {total} | Findings: {len(findings)} | "
          f"Risk: {risk}/10 ({risk_label(risk)})")
    print("   " + " | ".join(f"{s}: {counts.get(s, 0)}" for s in ("Critical", "High", "Medium", "Low")))

    top = sorted(findings, key=lambda f: f.score * CONF_WEIGHT[f.confidence], reverse=True)[:25]
    for f in top:
        print(f" [{f.severity:<8} {f.score:<4} {f.confidence:<6}] {f.name} - {f.file}:{f.line}")

    if args.truth:
        if not os.path.isfile(args.truth):
            print(f"\n[!] Ground-truth file not found: {args.truth}")
        else:
            recall, hits, misses = evaluate(findings, args.truth)
            print(f"\nRecall vs ground truth: {len(hits)}/{len(hits) + len(misses)} = {recall:.0%}")
            for missed in misses:
                print(f"   MISSED: {missed['file']} {missed.get('cwe', '')}")

    with open(args.out, "w", encoding="utf-8") as handle:
        handle.write(generate_html(findings, total, risk, target))
    print(f"\nReport: {args.out}")

    if args.json:
        with open(args.json, "w", encoding="utf-8") as handle:
            json.dump({"target": target, "files": total, "risk": risk,
                       "findings": [asdict(f) for f in findings]}, handle, indent=2)
        print(f"JSON: {args.json}")

    if args.fail_on:
        threshold = SEV_RANK[args.fail_on.capitalize()]
        if any(SEV_RANK[f.severity] >= threshold for f in findings):
            return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
