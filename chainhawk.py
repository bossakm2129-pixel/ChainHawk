#!/usr/bin/env python3
"""
ChainHawk v4.2 - Lightweight taint-aware static scanner for JavaScript/TypeScript and Python.

Usage:
    python3 chainhawk.py --url https://github.com/juice-shop/juice-shop
    python3 chainhawk.py --path ./local_repo
    python3 chainhawk.py --url <repo> --truth ground_truth.json --json results.json
    python3 chainhawk.py --path . --fail-on high      (exit code 1 if High/Critical found)

Only scan code you own or are authorized to test.
"""
import argparse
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
from functools import lru_cache
from urllib.parse import urlparse

try:
    import requests
except ImportError:
    requests = None

VERSION = "4.2"

BANNER = r"""
 ██████╗██╗  ██╗ █████╗ ██╗███╗   ██╗██╗  ██╗ █████╗ ██╗    ██╗██╗  ██╗
██╔════╝██║  ██║██╔══██╗██║████╗  ██║██║  ██║██╔══██╗██║    ██║██║ ██╔╝
██║     ███████║███████║██║██╔██╗ ██║███████║███████║██║ █╗ ██║█████╔╝
██║     ██╔══██║██╔══██║██║██║╚██╗██║██╔══██║██╔══██║██║███╗██║██╔═██╗
╚██████╗██║  ██║██║  ██║██║██║ ╚████║██║  ██║██║  ██║╚███╔███╔╝██║  ██╗
 ╚═════╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝╚═╝  ╚═══╝╚═╝  ╚═╝╚═╝  ╚═╝ ╚══╝╚══╝ ╚═╝  ╚═╝
      v4.2 - Handler Param Sources | Multiline Rules | Calibrated Risk
"""

# ----------------------------------------------------------------------------
# Configuration
# ----------------------------------------------------------------------------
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
SCOPE_WINDOW = 150          # a tainted variable "expires" after this many lines
CONTEXT_LINES = 5           # default number of lines a sink statement may span

SEV_RANK = {"Low": 1, "Medium": 2, "High": 3, "Critical": 4}
CONF_WEIGHT = {"High": 1.0, "Medium": 0.75, "Low": 0.5}
DUMMY_WORDS = ("testing", "dummy", "example", "sample", "placeholder", "your_", "your-",
               "xxx", "test123", "changeme_example", "lorem")

# ----------------------------------------------------------------------------
# Taint model: sources, sanitizers, propagation
# ----------------------------------------------------------------------------
IDENT = r"[A-Za-z_$][\w$]*"

SOURCE_RE = re.compile(
    r"\b(?:req|request)\.(?:body|query|params|headers|cookies|files?|url|originalUrl)\b"
    r"|\brequest\.(?:args|form|values|json|data)\b"
    r"|\bprocess\.argv\b|\bsys\.argv\b"
    r"|\blocation\.(?:search|hash|href)\b|\bwindow\.location\b"
    r"|\bdocument\.(?:cookie|location|referrer|URL)\b"
    r"|\bqueryParams\b|\bsnapshot\.(?:params|queryParams)\b"
    r"|(?<![\w.$])input\s*\("
)
# Values read from a database are "second-order" sources (lower confidence).
DB_SOURCE_RE = re.compile(r"\.(?:findOne|findByPk|findAll|findById|findOrCreate)\s*\(")

# Express handlers written as: ({ query, body, params }: Request, res, next) => ...
HANDLER_PARAM_RE = re.compile(r"\(\s*\{\s*([^}]*?)\s*\}\s*:\s*Request\b")
REQUEST_PART_NAMES = {"query", "body", "params", "headers", "cookies"}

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

# Heuristic scope reset (a top-level function / python def starts a new scope)
RESET_RE = {
    "js": re.compile(r"^(?:export\s+)?(?:default\s+)?(?:async\s+)?function\b|"
                     r"^module\.exports\b|^export\s+(?:default|class)\b"),
    "py": re.compile(r"^\s*(?:async\s+)?def\s"),
    "cfg": None,
}


@lru_cache(maxsize=4096)
def var_regex(name):
    return re.compile(r"(?<![\w$.])" + re.escape(name) + r"\b(?!\.length)(?!\s*:(?!:))")


def taint_in(text, state):
    """Return 'request', 'db' or None for the given expression text."""
    text = SANITIZER_CALL_RE.sub("", text)
    if SOURCE_RE.search(text):
        return "request"
    found = None
    for var, (_, origin) in state.items():
        if var_regex(var).search(text):
            if origin == "request":
                return "request"
            found = "db"
    return found


def rhs_origin(rhs, state):
    clean = SANITIZER_CALL_RE.sub("", rhs)
    origin = taint_in(clean, state)
    if origin:
        return origin
    if DB_SOURCE_RE.search(clean):
        return "db"
    return None


def seed_from_params(raw, lineno, state):
    """({ query, body }: Request, ...) => ...  ->  those names hold request data."""
    m = HANDLER_PARAM_RE.search(raw)
    if not m:
        return
    for part in m.group(1).split(","):
        name = part.split(":")[-1].split("=")[0].strip()
        if name in REQUEST_PART_NAMES:
            state[name] = (lineno, "request")


def update_state(state, lines, i):
    raw = lines[i]
    lineno = i + 1
    d = DESTRUCT_RE.match(raw)
    if d:
        rhs = d.group(2) or (lines[i + 1] if i + 1 < len(lines) else "")
        origin = rhs_origin(rhs, state)
        for part in d.group(1).split(","):
            name = part.split(":")[-1].split("=")[0].strip().lstrip(".")
            if re.fullmatch(IDENT, name or ""):
                if origin:
                    state[name] = (lineno, origin)
                else:
                    state.pop(name, None)
        return
    a = ASSIGN_RE.match(raw)
    if not a:
        return
    name, op, rhs = a.group(1), a.group(2), a.group(3)
    if not rhs.strip():
        rhs = lines[i + 1] if i + 1 < len(lines) else ""
    origin = rhs_origin(rhs, state)
    if origin:
        state[name] = (lineno, origin)
    elif op != "+=":
        state.pop(name, None)          # a clean reassignment clears taint


def first_argument(text):
    """Return the text of the first call argument (text starts right after '(')."""
    depth, quote, out, i = 0, None, [], 0
    while i < len(text):
        c = text[i]
        if quote:
            out.append(c)
            if c == "\\" and i + 1 < len(text):
                i += 1
                out.append(text[i])
            elif c == quote:
                quote = None
        elif c in "'\"`":
            quote = c
            out.append(c)
        elif c in "([{":
            depth += 1
            out.append(c)
        elif c in ")]}":
            if depth == 0:
                break
            depth -= 1
            out.append(c)
        elif c == "," and depth == 0:
            break
        else:
            out.append(c)
        i += 1
    return "".join(out)


# ----------------------------------------------------------------------------
# Rules
# ----------------------------------------------------------------------------
def validate_secret(line, m):
    low_line = line.lower()
    if any(w in low_line for w in DUMMY_WORDS):
        return False
    value = m.group(1)
    low = value.lower()
    if low.startswith(("your", "<", "$", "{", "%", "process", "env", "http", "/", "./", "#")):
        return False
    if len(set(value)) <= 2 or value.isalpha():     # "aaaaaaaa" or plain words/labels
        return False
    return True


def rule(**kw):
    kw.setdefault("langs", ("js", "py"))
    kw.setdefault("needs_taint", False)
    kw.setdefault("confidence", "Low")
    kw.setdefault("first_arg", False)
    kw.setdefault("flags", 0)
    kw.setdefault("ctx_lines", CONTEXT_LINES)
    return kw


RULES = [
    rule(id="eval", name="Code Injection via eval()", langs=("js",), sink=r"(?<![\w$.])eval\s*\(",
         severity="Critical", score=9.8, cwe="CWE-95", needs_taint=True,
         untainted=dict(name="eval() Usage (Input Not Tainted)", severity="Low", score=3.0),
         fix="Never eval() user-influenced data. Use a safe parser (JSON.parse, a math expression library).",
         verify="Trace the evaluated value back to a request/DB source. If an attacker controls any part of it, code execution is possible."),
    rule(id="eval", name="Code Injection via eval()/exec()", langs=("py",),
         sink=r"(?<![\w.])(?:eval|exec)\s*\(", severity="Critical", score=9.8, cwe="CWE-95",
         needs_taint=True,
         untainted=dict(name="eval()/exec() Usage (Input Not Tainted)", severity="Low", score=3.0),
         fix="Use ast.literal_eval or a dedicated parser instead of eval/exec.",
         verify="Check whether any part of the evaluated string is attacker-controlled."),
    rule(id="dyncode", name="Dynamic Code Execution (Function/vm)", langs=("js",),
         sink=r"\bnew\s+Function\s*\(|\bvm\.(?:runIn\w+|compileFunction)\s*\(|\bnew\s+vm\.Script\s*\(",
         severity="Critical", score=9.5, cwe="CWE-94", needs_taint=True,
         untainted=dict(name="Dynamic Code Execution (Input Not Tainted)", severity="Low", score=3.0),
         fix="Avoid dynamic code generation. The vm module is not a security boundary.",
         verify="Confirm attacker data reaches the code string; vm sandbox escapes are well documented."),
    rule(id="cmd", name="Command Injection (Tainted)", langs=("js",),
         sink=r"(?<![\w$.])(?:exec|execSync|spawn|spawnSync|execFile|execFileSync)\s*\(|\bchild_process\.\w+\s*\(",
         requires=r"child_process", severity="Critical", score=9.8, cwe="CWE-78", needs_taint=True,
         fix="Do not build shell commands from user input. Use execFile with an argument array + allowlist.",
         verify="Check that user data reaches the command string or arguments without an allowlist."),
    rule(id="cmd", name="Command Injection (Tainted)", langs=("py",),
         sink=r"\bos\.(?:system|popen)\s*\(|\bsubprocess\.\w+\s*\(",
         severity="Critical", score=9.8, cwe="CWE-78", needs_taint=True,
         fix="Pass an argument list (no shell=True) and validate against an allowlist.",
         verify="Check that user data reaches the command string or arguments without an allowlist."),
    rule(id="sqli", name="SQL Injection (Tainted)", sink=r"\.(?:query|execute|executemany|raw|queryRawUnsafe)\s*\(",
         extra=r"(?is)\b(?:SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM)\b.*"
               r"(?:[\"']\s*\+|\+\s*[\"']|\$\{|\.format\(|\bf[\"']|[\"']\s*%\s*[\w(])",
         severity="Critical", score=9.1, cwe="CWE-89", needs_taint=True,
         untainted=dict(name="SQL Built by String Interpolation (Unverified)", severity="Medium", score=5.5),
         fix="Use parameterized queries / bound parameters (replacements, bind, prepared statements).",
         verify="Confirm the interpolated value is attacker-controlled and not cast/validated beforehand."),
    rule(id="nosqli", name="NoSQL Injection ($where, Tainted)", langs=("js",), sink=r"\$where\s*:",
         severity="High", score=8.6, cwe="CWE-943", needs_taint=True,
         fix="Never build $where JavaScript strings from input. Use structured query operators.",
         verify="Check that user input is concatenated into the $where expression."),
    rule(id="nosqli", name="NoSQL Operator Injection (Request Data in Query)", langs=("js",),
         sink=r"\.(?:find|findOne|findOneAndUpdate|updateOne|updateMany|update|deleteOne|deleteMany|remove)\s*\(",
         requires=r"(?i)mongo|collection|marsdb|nedb", severity="High", score=7.5, cwe="CWE-943",
         needs_taint=True, ctx_lines=6,
         fix="Cast values to expected types (String(), Number()) and reject objects before querying.",
         verify="In a test environment, send an object like {\"$ne\": null} instead of a scalar and check whether the filter changes."),
    rule(id="xss", name="DOM XSS Sink (Tainted)", langs=("js",),
         sink=r"\.(?:innerHTML|outerHTML)\s*=(?!=)|\bdocument\.write(?:ln)?\s*\(|\.insertAdjacentHTML\s*\(",
         severity="High", score=7.5, cwe="CWE-79", needs_taint=True,
         fix="Use textContent / safe templating and encode output.",
         verify="Check whether the value is attacker-controlled and rendered without encoding."),
    rule(id="xss_ng", name="Angular Sanitizer Bypass (Tainted)", langs=("js",),
         sink=r"\bbypassSecurityTrust(?:Html|Script|Style|Url|ResourceUrl)\s*\(",
         severity="High", score=7.5, cwe="CWE-79", needs_taint=True,
         untainted=dict(name="Angular Sanitizer Bypass (Unverified)", severity="Low", score=2.5),
         fix="Avoid bypassSecurityTrust*. Let Angular's sanitizer handle untrusted content.",
         verify="Check if the trusted value originates from route params, query params or API data."),
    rule(id="ssrf", name="SSRF (Tainted URL)", langs=("js",),
         sink=r"(?<![\w$.])(?:fetch|axios|got|needle|request)\s*\(|\baxios\.(?:get|post|put|delete|head|request)\s*\(|\bhttps?\.(?:get|request)\s*\(",
         severity="High", score=8.0, cwe="CWE-918", needs_taint=True, first_arg=True,
         fix="Allowlist hosts, resolve and block internal/private IP ranges.",
         verify="Check whether the destination URL is attacker-controlled and which internal hosts are reachable."),
    rule(id="ssrf", name="SSRF (Tainted URL)", langs=("py",),
         sink=r"\brequests\.(?:get|post|put|delete|head|request)\s*\(|\burllib\.request\.urlopen\s*\(|\bhttpx\.(?:get|post|request)\s*\(",
         severity="High", score=8.0, cwe="CWE-918", needs_taint=True, first_arg=True,
         fix="Allowlist hosts, resolve and block internal/private IP ranges.",
         verify="Check whether the destination URL is attacker-controlled and which internal hosts are reachable."),
    rule(id="path", name="Path Traversal (Tainted Path)", langs=("js",),
         sink=r"\bfs(?:\.promises)?\.(?:readFile|readFileSync|createReadStream|writeFile|writeFileSync|appendFile|unlink|unlinkSync|readdir|readdirSync)\s*\(|"
              r"\b(?:res|response)\.(?:sendFile|download)\s*\(|(?<![\w$.])sendFile\s*\(",
         severity="High", score=7.8, cwe="CWE-22", needs_taint=True, first_arg=True,
         fix="Resolve the path, verify it stays inside an allowed base directory, or use basename + allowlist.",
         verify="Check whether '../' sequences in the input can escape the intended directory."),
    rule(id="path", name="Path Traversal (Tainted Path)", langs=("py",),
         sink=r"(?<![\w.])open\s*\(|\bsend_file\s*\(|\bsend_from_directory\s*\(|\bos\.(?:remove|unlink|listdir)\s*\(",
         severity="High", score=7.8, cwe="CWE-22", needs_taint=True, first_arg=True,
         fix="Use werkzeug.utils.secure_filename and verify the resolved path stays in the base directory.",
         verify="Check whether '../' sequences in the input can escape the intended directory."),
    rule(id="redirect", name="Open Redirect (Tainted)",
         sink=r"\b(?:res|response)\.redirect\s*\(|(?<![\w.$])redirect\s*\(",
         severity="Medium", score=6.1, cwe="CWE-601", needs_taint=True, first_arg=True,
         fix="Redirect only to allowlisted targets (exact match, not substring/includes).",
         verify="Check whether an arbitrary external URL is accepted, and how the allowlist compares values."),
    rule(id="ssti", name="Server-Side Template Injection (Tainted)",
         sink=r"\brender_template_string\s*\(|\b(?:ejs|pug|jade|handlebars|nunjucks)\.(?:render|compile|renderString)\s*\(",
         severity="High", score=8.5, cwe="CWE-1336", needs_taint=True,
         fix="Never compile templates from user input. Pass data as template variables only.",
         verify="Check whether the template source (not just its data) is attacker-controlled."),
    rule(id="deser", name="Unsafe Deserialization (Tainted)", langs=("py",),
         sink=r"\bpickle\.loads?\s*\(|\byaml\.load\s*\(|\bmarshal\.loads?\s*\(", skip_if=r"SafeLoader|safe_load",
         severity="Critical", score=9.0, cwe="CWE-502", needs_taint=True,
         untainted=dict(name="Unsafe Deserialization API (Unverified)", severity="Medium", score=5.0),
         fix="Use yaml.safe_load / JSON. Never unpickle untrusted data.",
         verify="Check whether the deserialized data can come from a user or an untrusted network source."),
    rule(id="xxe", name="XXE: External Entities Enabled", sink=r"\bnoent\s*:\s*true|\bresolve_entities\s*=\s*True",
         severity="High", score=7.5, cwe="CWE-611", confidence="Medium",
         fix="Disable entity expansion / external entity loading in the XML parser.",
         verify="Check whether the parser handles user-uploaded or user-supplied XML."),
    rule(id="xxe", name="XML Parsing (Review for XXE)", langs=("js",),
         sink=r"\blibxml\w*\.parseXml\w*\s*\(|\bparseXml(?:String)?\s*\(",
         severity="Medium", score=5.5, cwe="CWE-611", confidence="Low",
         fix="Make sure external entities / DTD loading are disabled in the XML parser.",
         verify="Check the parser options and whether the XML comes from user uploads."),
    rule(id="secret", name="Hardcoded Secret", langs=("js", "py", "cfg"),
         sink=r"(?i)\b[\w$.]*(?:api[_-]?key|apikey|passw(?:or)?d|secret|token|private[_-]?key)[\w$]*"
              r"\s*[:=]\s*['\"`]([^'\"`\s]{8,})['\"`]",
         validate=validate_secret, severity="High", score=7.0, cwe="CWE-798", confidence="Medium",
         fix="Move secrets to environment variables / a secrets manager and rotate the exposed value.",
         verify="Confirm the value is a real credential (not a label or test fixture) and rotate it if so."),
    rule(id="privkey", name="Hardcoded Private Key", langs=("js", "py", "cfg"),
         sink=r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----",
         severity="High", score=8.0, cwe="CWE-798", confidence="High",
         fix="Never commit private keys. Load them from secure storage and rotate this key.",
         verify="Check whether this key is used for signing tokens or TLS in a real deployment."),
    rule(id="jwtnone", name="JWT 'none' Algorithm Allowed", sink=r"algorithms\s*:\s*\[\s*['\"]none['\"]",
         severity="High", score=8.0, cwe="CWE-347", confidence="Medium",
         fix="Pin an explicit strong algorithm list (e.g. RS256/HS256) when verifying tokens.",
         verify="Try verifying an unsigned token in a test environment."),
    rule(id="hash", name="Weak Hash Algorithm (MD5/SHA1)",
         sink=r"\bcreateHash\s*\(\s*['\"](?:md5|sha1)['\"]|\bhashlib\.(?:md5|sha1)\s*\(",
         severity="Medium", score=5.3, cwe="CWE-327", confidence="Medium",
         fix="Use bcrypt/argon2 for passwords and SHA-256+ for integrity.",
         verify="Check whether this hash protects passwords or security tokens."),
    rule(id="cors", name="Permissive CORS",
         sink=r"Access-Control-Allow-Origin['\"]?\s*[,:].*\*|\borigin\s*:\s*['\"]\*['\"]|(?<![\w$.])cors\(\s*\)|\bCORS\(\s*app\s*\)",
         severity="Medium", score=5.0, cwe="CWE-942", confidence="Medium",
         fix="Allow specific trusted origins only.",
         verify="Check if credentials/cookies are sent and whether sensitive endpoints are exposed cross-origin."),
    rule(id="tls", name="TLS Verification Disabled",
         sink=r"rejectUnauthorized\s*:\s*false|\bverify\s*=\s*False|NODE_TLS_REJECT_UNAUTHORIZED['\"]?\]?\s*=\s*['\"]?0",
         severity="Medium", score=5.9, cwe="CWE-295", confidence="Medium",
         fix="Keep certificate verification enabled; trust a custom CA if needed.",
         verify="Check if this code path runs in production and not only in local tests."),
    rule(id="debug", name="Debug Mode Enabled", langs=("py",), sink=r"\.run\([^)]*debug\s*=\s*True",
         severity="Medium", score=5.0, cwe="CWE-489",
         fix="Disable debug mode in production (the Werkzeug debugger allows code execution).",
         verify="Check whether this entry point is used in production."),
    rule(id="csrf", name="Missing CSRF Protection", group=True,
         sink=r"\b(?:app|router)\.(?:post|put|delete|patch)\s*\(|@\w+\.route\(.*methods\s*=\s*\[[^\]]*['\"](?:POST|PUT|DELETE|PATCH)",
         unless_file=r"(?i)csurf|csrf|xsrf|CSRFProtect",
         severity="Low", score=3.0, cwe="CWE-352", confidence="Low",
         fix="Add CSRF tokens (or SameSite cookies). Token-in-header APIs (Bearer JWT) are less exposed.",
         verify="CSRF matters mainly when authentication relies on cookies. Check how the session is carried."),
]

for _r in RULES:
    _r["_sink"] = re.compile(_r["sink"], _r["flags"])
    for key in ("requires", "extra", "skip_if", "unless_file"):
        _r["_" + key] = re.compile(_r[key]) if _r.get(key) else None

RULES_BY_LANG = defaultdict(list)
for _r in RULES:
    for _l in _r["langs"]:
        RULES_BY_LANG[_l].append(_r)


# ----------------------------------------------------------------------------
# File handling
# ----------------------------------------------------------------------------
def detect_lang(rel):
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
    return any(part in SKIP_DIRS for part in low.split("/")[:-1])


def is_comment(line):
    return line.strip().startswith(("//", "#", "*", "/*", "<!--"))


def build_context(lines, i, start_col, span=CONTEXT_LINES):
    parts = [lines[i][start_col:]]
    if not lines[i].rstrip().endswith(";"):
        for j in range(i + 1, min(i + span, len(lines))):
            parts.append(lines[j])
            if lines[j].rstrip().endswith(";"):
                break
    return " ".join(p.strip() for p in parts)


def scan_content(rel, content, lang):
    lines = content.splitlines()
    rules = RULES_BY_LANG.get(lang, [])
    # Frontend components/services hold UI labels, not real secrets.
    if "/frontend/" in "/" + rel or rel.endswith((".component.ts", ".service.ts")):
        rules = [r for r in rules if r["id"] != "secret"]
    if not rules:
        return []
    requires_cache, unless_cache = {}, {}
    reset = RESET_RE.get(lang)
    state, out = {}, []

    for i, raw in enumerate(lines):
        if not raw.strip() or is_comment(raw):
            continue
        lineno = i + 1
        if reset and reset.match(raw):
            state.clear()
        for k in [k for k, (ln, _) in state.items() if lineno - ln > SCOPE_WINDOW]:
            del state[k]
        if lang == "js":
            seed_from_params(raw, lineno, state)

        for r in rules:
            m = r["_sink"].search(raw)
            if not m:
                continue
            if r["_requires"] is not None:
                ck = r["id"] + r["name"]
                if ck not in requires_cache:
                    requires_cache[ck] = bool(r["_requires"].search(content))
                if not requires_cache[ck]:
                    continue
            if r["_unless_file"] is not None:
                if r["id"] not in unless_cache:
                    unless_cache[r["id"]] = bool(r["_unless_file"].search(content))
                if unless_cache[r["id"]]:
                    continue
            if r.get("validate") and not r["validate"](raw, m):
                continue

            ctx = build_context(lines, i, m.start(), r["ctx_lines"])
            if r["_extra"] is not None and not r["_extra"].search(ctx):
                continue
            if r["_skip_if"] is not None and r["_skip_if"].search(ctx):
                continue

            props, confidence = r, r["confidence"]
            if r["needs_taint"]:
                after = ctx[m.end() - m.start():]
                target = first_argument(after) if r["first_arg"] else ctx
                origin = taint_in(target, state)
                if origin is None:
                    fb = r.get("untainted")
                    if not fb:
                        continue
                    props, confidence = {**r, **fb}, "Low"
                else:
                    confidence = "High" if origin == "request" else "Medium"

            out.append({
                "file": rel, "line": lineno, "code": raw.strip()[:220],
                "name": props["name"], "family": r["id"], "severity": props["severity"],
                "score": props["score"], "cwe": r["cwe"], "fix": r["fix"], "verify": r["verify"],
                "confidence": confidence, "group": bool(r.get("group")),
            })
        update_state(state, lines, i)
    return out


def scan_folder(root):
    findings, total = [], 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d.lower() not in SKIP_DIRS]
        for fname in filenames:
            full = os.path.join(dirpath, fname)
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            lang = detect_lang(rel)
            if not lang or should_skip(rel):
                continue
            try:
                if os.path.getsize(full) > MAX_FILE_BYTES:
                    continue
                with open(full, "r", encoding="utf-8", errors="ignore") as fh:
                    content = fh.read()
            except OSError as e:
                print(f"[!] Could not read {rel}: {e}", file=sys.stderr)
                continue
            total += 1
            findings.extend(scan_content(rel, content, lang))
    return findings, total


# ----------------------------------------------------------------------------
# Post-processing
# ----------------------------------------------------------------------------
def dedupe(findings):
    best = {}
    for f in findings:
        key = (f["file"], f["line"], f["family"])
        if key not in best or f["score"] > best[key]["score"]:
            best[key] = f
    return list(best.values())


def group_findings(findings):
    out, groups = [], defaultdict(list)
    for f in findings:
        if f["group"]:
            groups[(f["file"], f["family"])].append(f)
        else:
            out.append(f)
    for (_, _), items in groups.items():
        items.sort(key=lambda x: x["line"])
        first = dict(items[0])
        lines_txt = ", ".join(str(x["line"]) for x in items[:12]) + (" ..." if len(items) > 12 else "")
        first["name"] = f"{first['name']} ({len(items)} routes grouped)"
        first["code"] = f"{len(items)} state-changing routes without CSRF middleware. Lines: {lines_txt}"
        out.append(first)
    return out


def calc_risk(findings):
    """Severity/confidence driven, independent of repo size, slow saturation."""
    vals = sorted((f["score"] * CONF_WEIGHT[f["confidence"]] for f in findings), reverse=True)
    risk = 0.0
    for idx, s in enumerate(vals):
        risk += (10.0 - risk) * (s / 10.0) * (1.0 if idx == 0 else 0.12)
    return round(min(risk, 10.0), 1)


def risk_label(risk):
    return "Critical" if risk >= 9 else "High" if risk >= 7 else "Medium" if risk >= 4 else "Low"


def evaluate(findings, truth_path):
    """Ground truth file: [{"file": "routes/login.ts", "cwe": "CWE-89"}, ...]"""
    with open(truth_path, "r", encoding="utf-8") as fh:
        truth = json.load(fh)
    hits, misses = [], []
    for t in truth:
        ok = any(f["file"].endswith(t["file"]) and (not t.get("cwe") or f["cwe"] == t["cwe"])
                 for f in findings)
        (hits if ok else misses).append(t)
    recall = len(hits) / len(truth) if truth else 0.0
    return recall, hits, misses


# ----------------------------------------------------------------------------
# Download (GitHub)
# ----------------------------------------------------------------------------
def download_repo(url, dest):
    if requests is None:
        raise RuntimeError("The 'requests' package is required: pip install requests")
    p = urlparse(url)
    parts = [x for x in p.path.split("/") if x]
    if p.netloc.lower() not in ("github.com", "www.github.com") or len(parts) < 2:
        raise ValueError("Expected a URL like https://github.com/<owner>/<repo>")
    owner, repo = parts[0], parts[1]
    if repo.endswith(".git"):
        repo = repo[:-4]
    ref = parts[3] if len(parts) >= 4 and parts[2] == "tree" else "HEAD"
    zurl = f"https://github.com/{owner}/{repo}/archive/{ref}.zip"
    print(f"[*] Downloading {zurl}")
    r = requests.get(zurl, timeout=60, stream=True)
    if r.status_code != 200:
        raise RuntimeError(f"Download failed (HTTP {r.status_code}). Is the repo public?")
    buf, size = io.BytesIO(), 0
    for chunk in r.iter_content(1024 * 256):
        size += len(chunk)
        if size > MAX_ZIP_BYTES:
            raise RuntimeError("Repository archive is too large (limit 300 MB).")
        buf.write(chunk)
    base = os.path.realpath(dest)
    with zipfile.ZipFile(buf) as z:
        for member in z.infolist():                       # zip-slip protection
            target = os.path.realpath(os.path.join(base, member.filename))
            if not (target == base or target.startswith(base + os.sep)):
                raise RuntimeError(f"Unsafe path in archive: {member.filename}")
        z.extractall(base)
    entries = os.listdir(base)
    if len(entries) == 1 and os.path.isdir(os.path.join(base, entries[0])):
        return os.path.join(base, entries[0])
    return base


# ----------------------------------------------------------------------------
# HTML report (no inline JS; strict CSP; everything escaped)
# ----------------------------------------------------------------------------
SEV_COLOR = {"Critical": "#ff2d55", "High": "#ff9500", "Medium": "#ffcc00", "Low": "#34c759"}
CSS = """
body{font-family:Arial,sans-serif;background:#0a0a0f;color:#fff;padding:20px;max-width:1100px;margin:auto}
.card{background:#1a1a22;padding:15px;margin:12px 0;border-radius:10px}
pre{background:#000;padding:10px;overflow:auto;border-radius:6px;white-space:pre-wrap;word-break:break-all}
code{color:#64d2ff}.box{background:#1a1a22;padding:20px;border-radius:12px;margin:15px 0}
.bar{height:22px;border-radius:6px;margin:4px 0;color:#000;font-weight:bold;padding-left:8px;line-height:22px;min-width:22px}
.meter{background:#222;height:22px;border-radius:10px;overflow:hidden}
.fill{height:100%;background:linear-gradient(90deg,#34c759,#ffcc00,#ff9500,#ff2d55)}
.badge{display:inline-block;padding:2px 8px;border-radius:10px;font-size:12px;background:#333;margin-left:6px}
details{margin-top:8px;color:#ccc}summary{cursor:pointer;color:#ffd60a}.note{color:#aaa;font-size:13px}
"""


def gen_html(findings, total, risk, target):
    e = html.escape
    counts = Counter(f["severity"] for f in findings)
    max_c = max([counts.get(s, 0) for s in SEV_COLOR] + [1])
    bars = "".join(
        f"<b>{s} ({counts.get(s, 0)})</b><div class='bar' style='width:{int(counts.get(s, 0) / max_c * 100)}%;"
        f"background:{c}'>{counts.get(s, 0)}</div>" for s, c in SEV_COLOR.items())
    ordered = sorted(findings, key=lambda x: (x["score"] * CONF_WEIGHT[x["confidence"]]), reverse=True)
    cards = []
    for f in ordered:
        cards.append(
            f"<div class='card' style='border-left:5px solid {SEV_COLOR[f['severity']]}'>"
            f"<b>[{e(f['severity'])} {f['score']}] {e(f['name'])}</b>"
            f"<span class='badge'>{e(f['cwe'])}</span>"
            f"<span class='badge'>Confidence: {e(f['confidence'])}</span><br>"
            f"<code>{e(f['file'])}:{f['line']}</code><pre>{e(f['code'])}</pre>"
            f"<p>🛠️ Fix: {e(f['fix'])}</p>"
            f"<details><summary>How to verify</summary><p>{e(f['verify'])}</p>"
            f"<p class='note'>Only test systems you own or are authorized to test.</p></details></div>")
    body = "".join(cards) if cards else "<h3>No findings from the current rule set.</h3>"
    return (
        "<!doctype html><html><head><meta charset='utf-8'>"
        "<meta http-equiv='Content-Security-Policy' content=\"default-src 'none'; style-src 'unsafe-inline'\">"
        f"<title>ChainHawk v{VERSION} Report</title><style>{CSS}</style></head><body>"
        f"<h1>🦅 ChainHawk v{VERSION}</h1>"
        f"<h2>Target: {e(target)} | Files: {total} | Findings: {len(findings)} | Risk: {risk}/10 ({risk_label(risk)})</h2>"
        f"<div class='box'><h3>📊 Dashboard</h3><p>Risk meter: {risk}/10</p>"
        f"<div class='meter'><div class='fill' style='width:{risk * 10}%'></div></div><br>{bars}"
        "<p class='note'>Static pattern + taint analysis. 'High' confidence = request data reaches the sink; "
        "'Medium' = database-sourced data or pattern with context; 'Low' = pattern only. "
        "Absence of findings does not mean the code is secure.</p></div>"
        f"{body}</body></html>")


# ----------------------------------------------------------------------------
# CLI
# ----------------------------------------------------------------------------
def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass
    ap = argparse.ArgumentParser(description="ChainHawk - taint-aware static scanner")
    ap.add_argument("--url", help="Public GitHub repository URL")
    ap.add_argument("--path", help="Local folder to scan")
    ap.add_argument("--out", default="chainhawk_report.html", help="HTML report path")
    ap.add_argument("--json", help="Also write findings as JSON")
    ap.add_argument("--truth", help="Ground-truth JSON file for recall measurement")
    ap.add_argument("--fail-on", choices=["low", "medium", "high", "critical"],
                    help="Exit with code 1 if a finding at/above this severity exists")
    ap.add_argument("--keep", action="store_true", help="Keep downloaded repo folder")
    args = ap.parse_args()

    print(BANNER)
    url = args.url
    if not url and not args.path:
        url = input("GitHub Repo URL: ").strip()
        if not url:
            print("A URL or --path is required.")
            return 2

    tmp = None
    try:
        if args.path:
            root, target = args.path, args.path
            if not os.path.isdir(root):
                print(f"Folder not found: {root}")
                return 2
        else:
            tmp = tempfile.mkdtemp(prefix="chainhawk_")
            root, target = download_repo(url, tmp), url
        print("[*] Scanning...")
        findings, total = scan_folder(root)
    except Exception as exc:
        print(f"[!] Error: {exc}")
        return 2
    finally:
        if tmp and not args.keep:
            shutil.rmtree(tmp, ignore_errors=True)

    findings = group_findings(dedupe(findings))
    risk = calc_risk(findings)
    counts = Counter(f["severity"] for f in findings)
    print(f"\n✅ Scan complete | Files: {total} | Findings: {len(findings)} | Risk: {risk}/10 ({risk_label(risk)})")
    print("   " + " | ".join(f"{s}: {counts.get(s, 0)}" for s in ("Critical", "High", "Medium", "Low")))
    for f in sorted(findings, key=lambda x: x["score"] * CONF_WEIGHT[x["confidence"]], reverse=True)[:25]:
        print(f" [{f['severity']:<8} {f['score']:<4} {f['confidence']:<6}] {f['name']} - {f['file']}:{f['line']}")

    if args.truth:
        if not os.path.isfile(args.truth):
            print(f"\n[!] Ground truth file not found: {args.truth}")
        else:
            recall, hits, misses = evaluate(findings, args.truth)
            print(f"\n📏 Recall vs ground truth: {len(hits)}/{len(hits) + len(misses)} = {recall:.0%}")
            for t in misses:
                print(f"   MISSED: {t['file']} {t.get('cwe', '')}")

    with open(args.out, "w", encoding="utf-8") as fh:
        fh.write(gen_html(findings, total, risk, target))
    print(f"\n📄 Report: {args.out}")
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump({"target": target, "files": total, "risk": risk, "findings": findings}, fh, indent=2)
        print(f"🧾 JSON:   {args.json}")

    if args.fail_on:
        threshold = SEV_RANK[args.fail_on.capitalize()]
        if any(SEV_RANK[f["severity"]] >= threshold for f in findings):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
