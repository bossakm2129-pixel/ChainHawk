import os, re, requests, zipfile, io, html
from collections import Counter, defaultdict
from urllib.parse import urlparse

# --- CHAINHAWK V4.0 CONFIG ---
BANNER = r"""
 ██████╗██╗  ██╗ █████╗ ██╗███╗   ██╗██╗  ██╗ █████╗ ██╗    ██╗██╗  ██╗
██╔════╝██║  ██║██╔══██╗██║████╗  ██║██║  ██║██╔══██╗██║    ██║██║ ██╔╝
██║     ███████║███████║██║██╔██╗ ██║███████║███████║██║ █╗ ██║█████╔╝
██║     ██╔══██║██╔══██║██║██║╚██╗██║██╔══██║██╔══██║██║███╗██║██╔═██╗
╚██████╗██║  ██║██║  ██║██║██║ ╚████║██║  ██║██║  ██║╚███╔███╔╝██║  ██╗
 ╚═════╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝╚═╝  ╚═══╝╚═╝  ╚═╝╚═╝  ╚═╝ ╚══╝╚══╝ ╚═╝  ╚═╝
                 v4.0 - Smart Taint Tracking | Grouped Report
"""

SKIP_FOLDERS = ["test", "tests", "e2e", "cypress", "spec", "__tests__", "mock", "example", "examples", "docs", "node_modules", ".git", "dist", "build", "data/static", "static", "codefixes", "coverage"]
SKIP_EXT = [".md", ".txt", ".json", ".lock", ".png", ".jpg", ".svg", ".ico"]

# Direct user-controlled sources
TAINT_SOURCES = r"(req\.body|req\.query|req\.params|req\.headers|request\.args|request\.form|input\(|process\.argv|location\.search|document\.cookie)"
# Assignment pattern to track tainted variables: const x = req.body.y  OR  let code = req.query.code  OR  x = req.params.id
TAINT_ASSIGN_RE = re.compile(r"(?:const|let|var)?\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*.*(?:" + TAINT_SOURCES + r")", re.IGNORECASE)
# Destructuring: const { code } = req.body  OR  const { username, code } = req.body
DESTRUCT_RE = re.compile(r"const\s*\{\s*([^}]+)\}\s*=\s*.*(?:" + TAINT_SOURCES + r")", re.IGNORECASE)

VULN_PATTERNS = [
    {"name": "Command Injection (Tainted eval)", "pattern": r"eval\s*\(", "severity": "Critical", "score": 9.8, "cwe": "CWE-78", "fix": "Never run eval() on user input. Use a safe parser.", "needs_taint": True},
    {"name": "Command Injection (exec Tainted)", "pattern": r"(exec|spawn|execSync|system|os\.system|subprocess)\s*\(", "severity": "Critical", "score": 9.8, "cwe": "CWE-78", "fix": "Do not join user input into shell commands. Use shlex + allowlist.", "needs_taint": True},
    {"name": "eval() - Bad Practice (Not Tainted)", "pattern": r"eval\s*\(", "severity": "Low", "score": 3.0, "cwe": "CWE-95", "fix": "Replace eval() with a safe function. Not exploitable because input is server-generated.", "needs_taint": False},
    {"name": "SQL Injection (Tainted)", "pattern": r"(SELECT|INSERT|UPDATE|DELETE|query|execute)\s*\(.*\+", "severity": "Critical", "score": 9.1, "cwe": "CWE-89", "fix": "Use parameterized queries / Prepared Statements.", "needs_taint": True},
    {"name": "SQL Injection (Possible)", "pattern": r"(query|execute)\s*\(.*\+", "severity": "Medium", "score": 5.5, "cwe": "CWE-89", "fix": "Do not build queries with string concatenation.", "needs_taint": False},
    {"name": "Reflected XSS (Tainted)", "pattern": r"(innerHTML|document\.write|outerHTML)\s*=", "severity": "High", "score": 7.5, "cwe": "CWE-79", "fix": "Use textContent instead of innerHTML + output encoding.", "needs_taint": True},
    {"name": "SSRF (Tainted)", "pattern": r"(requests\.get|fetch|axios|urllib|http\.get).*?\(", "severity": "High", "score": 8.0, "cwe": "CWE-918", "fix": "Apply URL allowlist, block internal IPs.", "needs_taint": True},
    {"name": "CORS Wildcard", "pattern": r"Access-Control-Allow-Origin.*\*|origin:\s*['\"]\*", "severity": "Medium", "score": 5.0, "cwe": "CWE-942", "fix": "Allow specific origins only, never use *.", "needs_taint": False},
    {"name": "Missing CSRF Protection", "pattern": r"@app\.route.*POST|@post\(|app\.post\(", "severity": "Low", "score": 4.0, "cwe": "CWE-352", "fix": "Check CSRF token. Use Flask-WTF / csrf_protect.", "needs_taint": False, "group": True},
    {"name": "Hardcoded Secret", "pattern": r"(api[_-]?key|password|secret|token)\s*=\s*['\"][A-Za-z0-9_\-]{8,}['\"]", "severity": "High", "score": 7.5, "cwe": "CWE-798", "fix": "Move secret to .env file, never hardcode in code.", "needs_taint": False},
    {"name": "Path Traversal (Tainted)", "pattern": r"(open|readFile|send_file)\s*\(", "severity": "High", "score": 7.8, "cwe": "CWE-22", "fix": "Normalize path + check with allowlist.", "needs_taint": True},
]

def should_skip(path):
    low = path.lower()
    if ".spec." in low or ".test." in low or low.endswith(".spec.ts") or low.endswith(".test.ts") or low.endswith(".test.js"):
        return True
    if any(f"/{s}/" in low or low.startswith(s+"/") or low.endswith(f"/{s}") for s in SKIP_FOLDERS):
        return True
    if any(low.endswith(e) for e in SKIP_EXT):
        return True
    return False

def is_dummy_secret(line):
    l = line.lower()
    return any(w in l for w in ["testing", "dummy", "example", "sample", "placeholder", "your_", "xxx", "test123"])

def get_tainted_vars(lines):
    """V4 CORE: Track variables that hold user input."""
    tainted = set()
    for line in lines:
        # Case 1: const code = req.body.code
        m = TAINT_ASSIGN_RE.search(line)
        if m:
            tainted.add(m.group(1))
        # Case 2: const { code, name } = req.body
        m2 = DESTRUCT_RE.search(line)
        if m2:
            for var in m2.group(1).split(","):
                v = var.strip().split(":")[0].strip().split("=")[0].strip()
                if v:
                    tainted.add(v)
        # Case 3: Propagation: const y = code  (if code is tainted, y becomes tainted)
        # Simple 1-level propagation
        prop = re.search(r"(?:const|let|var)?\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*([A-Za-z_$][A-Za-z0-9_$]*)", line)
        if prop and prop.group(2) in tainted:
            tainted.add(prop.group(1))
    return tainted

def is_tainted_line(line, tainted_vars):
    if re.search(TAINT_SOURCES, line, re.IGNORECASE):
        return True
    for v in tainted_vars:
        # Match variable as whole word, e.g. eval(code) or query + code
        if re.search(r"\b" + re.escape(v) + r"\b", line):
            return True
    return False

def scan_folder(folder):
    findings = []
    total_files = 0
    for root, _, files in os.walk(folder):
        for f in files:
            fp = os.path.join(root, f)
            rel = os.path.relpath(fp, folder)
            if should_skip(rel):
                continue
            total_files += 1
            try:
                with open(fp, 'r', errors='ignore') as fh:
                    content = fh.read()
            except:
                continue
            lines = content.splitlines()
            tainted_vars = get_tainted_vars(lines)
            for pat in VULN_PATTERNS:
                for i, line in enumerate(lines, 1):
                    if re.search(pat["pattern"], line, re.IGNORECASE):
                        if line.strip().startswith(("#", "//", "*", "/*")):
                            continue
                        if pat["name"] == "Hardcoded Secret" and is_dummy_secret(line):
                            continue
                        # TAINT LOGIC
                        if pat.get("needs_taint"):
                            if not is_tainted_line(line, tainted_vars):
                                continue  # Skip if not tainted - this is the fix for false positives
                        # If it is eval() but NOT tainted, it will be caught by the Low rule below, so skip Critical here
                        if pat["name"].startswith("Command Injection") and "eval" in pat["name"].lower():
                            # Already handled by needs_taint check above
                            pass
                        findings.append({
                            "file": rel, "line": i, "code": line.strip()[:200],
                            "name": pat["name"], "severity": pat["severity"],
                            "score": pat["score"], "cwe": pat["cwe"], "fix": pat["fix"],
                            "group": pat.get("group", False)
                        })
    return findings, total_files

def group_findings(findings):
    """V4: Group CSRF findings - 1 per file instead of 46."""
    grouped = []
    csrf_by_file = defaultdict(list)
    for f in findings:
        if f.get("group"):
            csrf_by_file[f["file"]].append(f)
        else:
            grouped.append(f)
    for file, items in csrf_by_file.items():
        first = items[0].copy()
        first["line"] = items[0]["line"]
        first["code"] = f"{len(items)} POST routes found in this file - first at line {items[0]['line']} (Grouped in V4)"
        first["name"] = f"Missing CSRF Protection ({len(items)} routes grouped)"
        grouped.append(first)
    return grouped

def calc_risk(findings, total):
    if not findings:
        return 0
    score = sum(f["score"] for f in findings) / max(total, 1) * 10
    return round(min(score, 10), 1)

def gen_html(findings, total, risk, target):
    sev_color = {"Critical": "#ff2d55", "High": "#ff9500", "Medium": "#ffcc00", "Low": "#34c759"}
    counts = Counter(f["severity"] for f in findings)
    crit, high, med, low = counts.get("Critical", 0), counts.get("High", 0), counts.get("Medium", 0), counts.get("Low", 0)
    max_c = max(crit, high, med, low, 1)
    def bar(v): return int(v / max_c * 100) if v else 0
    rows = ""
    for f in sorted(findings, key=lambda x: x["score"], reverse=True):
        rows += f"""
        <div class='card' style='border-left:5px solid {sev_color.get(f['severity'], '#aaa')}'>
        <b>[{f['severity']} {f['score']}] {html.escape(f['name'])}</b> <span>{f['cwe']}</span><br>
        <code>{html.escape(f['file'])}:{f['line']}</code><br>
        <pre>{html.escape(f['code'])}</pre>
        <p>🛠️ Fix: {html.escape(f['fix'])}</p>
        <button onclick="alert('PoC for {html.escape(f['name'])} - File: {html.escape(f['file'])} Line: {f['line']}')">Generate Final PoC</button>
        </div>"""
    return f"""<html><head><meta charset='utf-8'><title>ChainHawk v4 Report</title>
    <style>body{{font-family:Arial;background:#0a0a0f;color:white;padding:20px}} .card{{background:#1a1a22;padding:15px;margin:12px 0;border-radius:10px}} pre{{background:#000;padding:10px;overflow:auto}} button{{background:#ffd60a;border:none;padding:8px 12px;border-radius:6px;font-weight:bold;cursor:pointer}} code{{color:#64d2ff}} .box{{background:#1a1a22;padding:20px;border-radius:12px;margin:15px 0}} .bar{{height:22px;border-radius:6px;margin:4px 0;color:#000;font-weight:bold;padding-left:8px;line-height:22px}} .meter{{background:#222;height:22px;border-radius:10px;overflow:hidden}} .fill{{height:100%;background:linear-gradient(90deg,#34c759,#ffcc00,#ff9500,#ff2d55);width:{risk*10}%}}</style></head>
    <body><h1>🦅 ChainHawk v4.0 - Smart Taint Tracking</h1>
    <h2>Target: {html.escape(target)} | Files: {total} | Bugs: {len(findings)} | Risk: {risk}/10</h2>
    <div class='box'><h3>📊 Visual Dashboard</h3>
    <p>Risk Meter: {risk}/10</p><div class='meter'><div class='fill'></div></div><br>
    <div><b>Critical ({crit})</b><div class='bar' style='width:{bar(crit)}%;background:#ff2d55'>{crit}</div>
    <b>High ({high})</b><div class='bar' style='width:{bar(high)}%;background:#ff9500'>{high}</div>
    <b>Medium ({med})</b><div class='bar' style='width:{bar(med)}%;background:#ffcc00'>{med}</div>
    <b>Low ({low})</b><div class='bar' style='width:{bar(low)}%;background:#34c759'>{low}</div></div>
    <p>✅ V4 Fixes: Variable Tracking ON (const code = req.body.code) | CSRF Grouped | Taint Propagation</p></div>
    {rows if rows else '<h3>✅ No bugs found!</h3>'}</body></html>"""

def main():
    print(BANNER)
    print("🦅 ChainHawk v4.0 - Starting Smart Scan...")
    url = input("GitHub Repo URL: ").strip()
    if not url:
        print("URL is required!"); return
    print("[*] Downloading...")
    try:
        owner_repo = urlparse(url).path.strip("/").replace(".git", "")
        for branch in ["master", "main"]:
            zurl = f"https://github.com/{owner_repo}/archive/refs/heads/{branch}.zip"
            r = requests.get(zurl, timeout=30)
            if r.status_code == 200:
                break
        z = zipfile.ZipFile(io.BytesIO(r.content))
        z.extractall("repo_scan_v4")
        folder = "repo_scan_v4"
    except Exception as e:
        print(f"Download failed: {e}")
        folder = input("Local folder path: ").strip()
    findings, total = scan_folder(folder)
    findings = group_findings(findings)
    risk = calc_risk(findings, total)
    print(f"\n✅ Scan Complete! Files: {total} | Bugs: {len(findings)} | Risk: {risk}/10")
    for f in sorted(findings, key=lambda x: x['score'], reverse=True)[:15]:
        print(f" [{f['severity']} {f['score']}] {f['name']} - {f['file']}:{f['line']}")
    with open("chainhawk_report_v4.html", "w", encoding="utf-8") as out:
        out.write(gen_html(findings, total, risk, url))
    print("📄 Report: chainhawk_report_v4.html")

if __name__ == "__main__":
    main()
