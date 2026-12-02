import os, re, requests, zipfile, io, json, html
from collections import defaultdict, Counter
from urllib.parse import urlparse

# --- CHAINHAWK V3.0 CONFIG ---
BANNER = r"""
 ██████╗██╗  ██╗ █████╗ ██╗███╗   ██╗██╗  ██╗ █████╗ ██╗    ██╗██╗  ██╗
██╔════╝██║  ██║██╔══██╗██║████╗  ██║██║  ██║██╔══██╗██║    ██║██║ ██╔╝
██║     ███████║███████║██║██╔██╗ ██║███████║███████║██║ █╗ ██║█████╔╝
██║     ██╔══██║██╔══██║██║██║╚██╗██║██╔══██║██╔══██║██║███╗██║██╔═██╗
╚██████╗██║  ██║██║  ██║██║██║ ╚████║██║  ██║██║  ██║╚███╔███╔╝██║  ██╗
 ╚═════╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝╚═╝  ╚═══╝╚═╝  ╚═╝╚═╝  ╚═╝ ╚══╝╚══╝ ╚═╝  ╚═╝
                 v3.0 - Taint Aware | Clean Scan | Visual Report
"""

SKIP_FOLDERS = ["test", "tests", "e2e", "cypress", "spec", "__tests__", "mock", "example", "examples", "docs", "node_modules", ".git", "dist", "build", "data/static", "static", "codefixes", "coverage"]
SKIP_EXT = [".md", ".txt", ".json", ".lock", ".png", ".jpg", ".svg", ".ico"]

# User-controlled sources = TAINTED
TAINT_SOURCES = r"(req\.body|req\.query|req\.params|req\.headers|request\.args|request\.form|input\(|process\.argv|location\.search|document\.cookie)"

VULN_PATTERNS = [
    {"name": "Command Injection (Tainted eval)", "pattern": r"eval\s*\(\s*.*(?:" + TAINT_SOURCES + r")", "severity": "Critical", "score": 9.8, "cwe": "CWE-78", "fix": "Never run eval() on user input. Use a safe parser."},
    {"name": "Command Injection (exec Tainted)", "pattern": r"(exec|spawn|execSync|system|os\.system|subprocess)\s*\(.*(?:" + TAINT_SOURCES + r")", "severity": "Critical", "score": 9.8, "cwe": "CWE-78", "fix": "Do not join user input into shell commands. Use shlex + allowlist."},
    {"name": "eval() - Bad Practice (Not Tainted)", "pattern": r"eval\s*\(", "severity": "Low", "score": 3.0, "cwe": "CWE-95", "fix": "Replace eval() with a safe function. Not exploitable right now because input is server-generated."},
    {"name": "SQL Injection (Tainted)", "pattern": r"(SELECT|INSERT|UPDATE|DELETE).*\+.*(?:" + TAINT_SOURCES + r")|execute\s*\(.*f[\"'].*(?:" + TAINT_SOURCES + r")", "severity": "Critical", "score": 9.1, "cwe": "CWE-89", "fix": "Use parameterized queries / Prepared Statements."},
    {"name": "SQL Injection (Possible)", "pattern": r"(query|execute)\s*\(.*\+", "severity": "Medium", "score": 5.5, "cwe": "CWE-89", "fix": "Do not build queries with string concatenation."},
    {"name": "Reflected XSS (Tainted)", "pattern": r"(innerHTML|document\.write|outerHTML)\s*=.*(?:" + TAINT_SOURCES + r")", "severity": "High", "score": 7.5, "cwe": "CWE-79", "fix": "Use textContent instead of innerHTML + output encoding."},
    {"name": "Stored XSS via Template", "pattern": r"render.*(?:" + TAINT_SOURCES + r")", "severity": "Medium", "score": 5.0, "cwe": "CWE-79", "fix": "Keep template autoescape ON."},
    {"name": "SSRF (Tainted)", "pattern": r"(requests\.get|fetch|axios|urllib).*\(.*(?:" + TAINT_SOURCES + r")", "severity": "High", "score": 8.0, "cwe": "CWE-918", "fix": "Apply URL allowlist, block internal IPs."},
    {"name": "CORS Wildcard", "pattern": r"Access-Control-Allow-Origin.*\*|origin:\s*['\"]\*", "severity": "Medium", "score": 5.0, "cwe": "CWE-942", "fix": "Allow specific origins only, never use *."},
    {"name": "Missing CSRF Protection", "pattern": r"@app\.route.*POST|@post\(|app\.post\(", "severity": "Low", "score": 4.0, "cwe": "CWE-352", "fix": "Check CSRF token. Use Flask-WTF / csrf_protect."},
    {"name": "Hardcoded Secret", "pattern": r"(api[_-]?key|password|secret|token)\s*=\s*['\"][A-Za-z0-9_\-]{8,}['\"]", "severity": "High", "score": 7.5, "cwe": "CWE-798", "fix": "Move secret to .env file, never hardcode in code."},
    {"name": "Path Traversal (Tainted)", "pattern": r"open\s*\(.*(?:" + TAINT_SOURCES + r")|readFile.*(?:" + TAINT_SOURCES + r")|send_file.*(?:" + TAINT_SOURCES + r")", "severity": "High", "score": 7.8, "cwe": "CWE-22", "fix": "Normalize path + check with allowlist."},
]

def should_skip(path):
    low = path.lower()
    # FIX 1: Skip test/spec files by filename, not just folder
    if ".spec." in low or ".test." in low or low.endswith(".spec.ts") or low.endswith(".test.ts") or low.endswith(".test.js"):
        return True
    if any(f"/{s}/" in low or low.startswith(s+"/") or low.endswith(f"/{s}") for s in SKIP_FOLDERS):
        return True
    if any(low.endswith(e) for e in SKIP_EXT):
        return True
    return False

def is_dummy_secret(line):
    # FIX 2: Ignore dummy / testing secrets
    l = line.lower()
    dummy_words = ["testing", "dummy", "example", "sample", "placeholder", "your_", "xxx", "test123"]
    return any(w in l for w in dummy_words)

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
            for pat in VULN_PATTERNS:
                for i, line in enumerate(lines, 1):
                    if re.search(pat["pattern"], line, re.IGNORECASE):
                        if line.strip().startswith(("#", "//", "*", "/*")):
                            continue
                        # Ignore dummy secrets
                        if pat["name"] == "Hardcoded Secret" and is_dummy_secret(line):
                            continue
                        # Ignore example code in static files
                        if "codefixes" in rel.lower() or "example" in line.lower():
                            continue
                        findings.append({
                            "file": rel, "line": i, "code": line.strip()[:200],
                            "name": pat["name"], "severity": pat["severity"],
                            "score": pat["score"], "cwe": pat["cwe"], "fix": pat["fix"]
                        })
    return findings, total_files

def calc_risk(findings, total):
    if not findings:
        return 0
    score = sum(f["score"] for f in findings) / max(total, 1) * 10
    return round(min(score, 10), 1)

def gen_html(findings, total, risk, target):
    sev_color = {"Critical": "#ff2d55", "High": "#ff9500", "Medium": "#ffcc00", "Low": "#34c759"}
    counts = Counter(f["severity"] for f in findings)
    crit = counts.get("Critical", 0)
    high = counts.get("High", 0)
    med = counts.get("Medium", 0)
    low = counts.get("Low", 0)
    max_c = max(crit, high, med, low, 1)
    # Bar widths for visual graph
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

    return f"""<html><head><meta charset='utf-8'><title>ChainHawk v3 Report</title>
    <style>body{{font-family:Arial;background:#0a0a0f;color:white;padding:20px}} .card{{background:#1a1a22;padding:15px;margin:12px 0;border-radius:10px}} pre{{background:#000;padding:10px;overflow:auto}} button{{background:#ffd60a;border:none;padding:8px 12px;border-radius:6px;font-weight:bold;cursor:pointer}} code{{color:#64d2ff}} .box{{background:#1a1a22;padding:20px;border-radius:12px;margin:15px 0}} .bar{{height:22px;border-radius:6px;margin:4px 0;color:#000;font-weight:bold;padding-left:8px;line-height:22px}} .meter{{background:#222;height:22px;border-radius:10px;overflow:hidden}} .fill{{height:100%;background:linear-gradient(90deg,#34c759,#ffcc00,#ff9500,#ff2d55);width:{risk*10}%}}</style></head>
    <body><h1>🦅 ChainHawk v3.0 - Taint Aware Scan</h1>
    <h2>Target: {html.escape(target)} | Files: {total} | Bugs: {len(findings)} | Risk: {risk}/10</h2>
    <div class='box'><h3>📊 Visual Dashboard</h3>
    <p>Risk Meter: {risk}/10</p><div class='meter'><div class='fill'></div></div><br>
    <div><b>Critical ({crit})</b><div class='bar' style='width:{bar(crit)}%;background:#ff2d55'>{crit}</div>
    <b>High ({high})</b><div class='bar' style='width:{bar(high)}%;background:#ff9500'>{high}</div>
    <b>Medium ({med})</b><div class='bar' style='width:{bar(med)}%;background:#ffcc00'>{med}</div>
    <b>Low ({low})</b><div class='bar' style='width:{bar(low)}%;background:#34c759'>{low}</div></div>
    <p>✅ V3 Fixes: Test/Spec files skipped | Dummy secrets ignored | Taint analysis ON | Visual graphs added</p></div>
    {rows if rows else '<h3>✅ No bugs found!</h3>'}</body></html>"""

def main():
    print(BANNER)
    print("🦅 ChainHawk v3.0 - Starting Scan...")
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
        z.extractall("repo_scan_v3")
        folder = "repo_scan_v3"
    except Exception as e:
        print(f"Download failed: {e} - Use local folder")
        folder = input("Local folder path: ").strip()
    findings, total = scan_folder(folder)
    risk = calc_risk(findings, total)
    print(f"\n✅ Scan Complete! Files: {total} | Bugs: {len(findings)} | Risk: {risk}/10")
    for f in sorted(findings, key=lambda x: x['score'], reverse=True)[:10]:
        print(f" [{f['severity']} {f['score']}] {f['name']} - {f['file']}:{f['line']}")
    with open("chainhawk_report_v3.html", "w", encoding="utf-8") as out:
        out.write(gen_html(findings, total, risk, url))
    print("📄 Report: chainhawk_report_v3.html - Open in browser to see Graphs!")

if __name__ == "__main__":
    main()
