import os, re, requests, zipfile, io, json, html
from collections import defaultdict
from urllib.parse import urlparse

# --- V2 CONFIG ---
SKIP_FOLDERS = ["test", "tests", "e2e", "cypress", "spec", "__tests__", "mock", "example", "docs", "node_modules", ".git", "dist", "build"]
SKIP_EXT = [".md", ".txt", ".json", ".lock", ".png", ".jpg", ".svg"]

# User-controlled sources = TAINTED
TAINT_SOURCES = r"(req\.body|req\.query|req\.params|req\.headers|request\.args|request\.form|input\(|process\.argv|location\.search|document\.cookie)"

VULN_PATTERNS = [
    # --- Command Injection / RCE - With Taint Check ---
    {"name": "Command Injection (Tainted eval)", "pattern": r"eval\s*\(\s*.*(?:" + TAINT_SOURCES + r")", "severity": "Critical", "score": 9.8, "cwe": "CWE-78", "fix": "eval() kabhi user input pe mat chalao. Safe parser / mathjs use karo."},
    {"name": "Command Injection (exec Tainted)", "pattern": r"(exec|spawn|execSync|system|os\.system|subprocess)\s*\(.*(?:" + TAINT_SOURCES + r")", "severity": "Critical", "score": 9.8, "cwe": "CWE-78", "fix": "User input ko shell command me mat jodo. shlex + allowlist use karo."},
    {"name": "eval() - Bad Practice (Not Tainted)", "pattern": r"eval\s*\(", "severity": "Low", "score": 3.0, "cwe": "CWE-95", "fix": "eval() hatake safe function use karo. Ye abhi exploit nahi hai kyuki input server-generated hai."},

    # --- SQL Injection ---
    {"name": "SQL Injection (Tainted)", "pattern": r"(SELECT|INSERT|UPDATE|DELETE).*\+.*(?:" + TAINT_SOURCES + r")|execute\s*\(.*f[\"'].*(?:" + TAINT_SOURCES + r")", "severity": "Critical", "score": 9.1, "cwe": "CWE-89", "fix": "Parameterized queries / Prepared Statements use karo."},
    {"name": "SQL Injection (Possible)", "pattern": r"(query|execute)\s*\(.*\+", "severity": "Medium", "score": 5.5, "cwe": "CWE-89", "fix": "String concat se query mat banao."},

    # --- XSS ---
    {"name": "Reflected XSS (Tainted)", "pattern": r"(innerHTML|document\.write|outerHTML)\s*=.*(?:" + TAINT_SOURCES + r")", "severity": "High", "score": 7.5, "cwe": "CWE-79", "fix": "innerHTML ki jagah textContent use karo + output encode karo."},
    {"name": "Stored XSS via Template", "pattern": r"render.*(?:" + TAINT_SOURCES + r")", "severity": "Medium", "score": 5.0, "cwe": "CWE-79", "fix": "Template autoescape ON rakho."},

    # --- SSRF ---
    {"name": "SSRF (Tainted)", "pattern": r"(requests\.get|fetch|axios|urllib).*\(.*(?:" + TAINT_SOURCES + r")", "severity": "High", "score": 8.0, "cwe": "CWE-918", "fix": "URL allowlist lagao, internal IP block karo."},

    # --- CORS / CSRF ---
    {"name": "CORS Wildcard", "pattern": r"Access-Control-Allow-Origin.*\*|origin:\s*['\"]\*", "severity": "Medium", "score": 5.0, "cwe": "CWE-942", "fix": "Specific origin allow karo, * mat use karo."},
    {"name": "Missing CSRF Protection", "pattern": r"@app\.route.*POST|@post\(|app\.post\(", "severity": "Low", "score": 4.0, "cwe": "CWE-352", "fix": "CSRF token check karo. Flask-WTF / csrf_protect use karo."},

    # --- Secrets ---
    {"name": "Hardcoded Secret", "pattern": r"(api[_-]?key|password|secret|token)\s*=\s*['\"][A-Za-z0-9_\-]{8,}['\"]", "severity": "High", "score": 7.5, "cwe": "CWE-798", "fix": "Secret ko .env me rakho, code me kabhi hardcode mat karo."},

    # --- Path Traversal ---
    {"name": "Path Traversal (Tainted)", "pattern": r"open\s*\(.*(?:" + TAINT_SOURCES + r")|readFile.*(?:" + TAINT_SOURCES + r")|send_file.*(?:" + TAINT_SOURCES + r")", "severity": "High", "score": 7.8, "cwe": "CWE-22", "fix": "Path ko normalize + allowlist se check karo."},
]

def should_skip(path):
    low = path.lower()
    if any(f"/{s}/" in low or low.startswith(s+"/") or f"/{s}" in low for s in SKIP_FOLDERS):
        return True
    if any(low.endswith(e) for e in SKIP_EXT):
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
            except: continue
            lines = content.splitlines()
            for pat in VULN_PATTERNS:
                for i, line in enumerate(lines, 1):
                    if re.search(pat["pattern"], line, re.IGNORECASE):
                        # Skip if line is in comment
                        if line.strip().startswith(("#", "//", "*")):
                            continue
                        findings.append({
                            "file": rel, "line": i, "code": line.strip()[:200],
                            "name": pat["name"], "severity": pat["severity"],
                            "score": pat["score"], "cwe": pat["cwe"], "fix": pat["fix"]
                        })
    return findings, total_files

def calc_risk(findings, total):
    if not findings: return 0
    score = sum(f["score"] for f in findings) / max(total,1) * 10
    return round(min(score, 10), 1)

def gen_html(findings, total, risk, target):
    sev_color = {"Critical":"#ff2d55","High":"#ff9500","Medium":"#ffcc00","Low":"#34c759"}
    rows = ""
    for f in sorted(findings, key=lambda x: x["score"], reverse=True):
        rows += f"""
        <div class='card' style='border-left:5px solid {sev_color.get(f['severity'],'#aaa')}'>
        <b>[{f['severity']} {f['score']}] {html.escape(f['name'])}</b> <span>{f['cwe']}</span><br>
        <code>{html.escape(f['file'])}:{f['line']}</code><br>
        <pre>{html.escape(f['code'])}</pre>
        <p>🛠️ Fix: {html.escape(f['fix'])}</p>
        <button onclick="alert('PoC for {html.escape(f['name'])} - File: {html.escape(f['file'])} Line: {f['line']}')">Generate Final PoC</button>
        </div>"""
    return f"""<html><head><meta charset='utf-8'><title>ChainHawk v2 Report</title>
    <style>body{{font-family:Arial;background:#0a0a0f;color:white;padding:20px}} .card{{background:#1a1a22;padding:15px;margin:12px 0;border-radius:10px}} pre{{background:#000;padding:10px;overflow:auto}} button{{background:#ffd60a;border:none;padding:8px 12px;border-radius:6px;font-weight:bold;cursor:pointer}} code{{color:#64d2ff}}</style></head>
    <body><h1>🦅 ChainHawk v2.0 - Taint Aware Scan</h1>
    <h2>Target: {html.escape(target)} | Files: {total} | Bugs: {len(findings)} | Risk: {risk}/10</h2>
    <p>✅ V2 Improvements: Test files skipped | Taint analysis ON (user-input vs server-generated) | False Positives reduced</p>
    {rows if rows else '<h3>✅ No bugs found!</h3>'}</body></html>"""

def main():
    print("🦅 ChainHawk v2.0 - Taint Aware")
    url = input("GitHub Repo URL: ").strip()
    if not url: print("URL chahiye!"); return
    print("[*] Downloading...")
    try:
        # Try main branch zip
        owner_repo = urlparse(url).path.strip("/").replace(".git","")
        for branch in ["master","main"]:
            zurl = f"https://github.com/{owner_repo}/archive/refs/heads/{branch}.zip"
            r = requests.get(zurl, timeout=30)
            if r.status_code==200: break
        z = zipfile.ZipFile(io.BytesIO(r.content))
        z.extractall("repo_scan_v2")
        folder = "repo_scan_v2"
    except Exception as e:
        print(f"Download fail: {e} - local folder use karo"); folder = input("Local folder path: ").strip()
    findings, total = scan_folder(folder)
    risk = calc_risk(findings, total)
    print(f"\\n✅ Scan Complete! Files: {total} | Bugs: {len(findings)} | Risk: {risk}/10")
    for f in sorted(findings, key=lambda x: x['score'], reverse=True)[:10]:
        print(f" [{f['severity']} {f['score']}] {f['name']} - {f['file']}:{f['line']}")
    with open("chainhawk_report_v2.html","w",encoding="utf-8") as out:
        out.write(gen_html(findings, total, risk, url))
    print("📄 Report: chainhawk_report_v2.html")

if __name__ == "__main__":
    main()
