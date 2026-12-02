import os
import re
import subprocess
import shutil
import json
import requests
from concurrent.futures import ThreadPoolExecutor, as_completed
from collections import defaultdict, deque

# ================= CONFIG =================
GITHUB_TOKEN = ""
MAX_WORKERS = 20
CACHE_FILE = "scan_cache.json"
HEADERS = {"Authorization": f"token {GITHUB_TOKEN}", "Accept": "application/vnd.github+json"} if GITHUB_TOKEN else {}

PER_FILE_RULES = [
    ("SQL Injection", r"execute\s*\(.*\+|f['\"].*SELECT", "Critical", 9.5),
    ("Command Injection", r"os\.system|subprocess\.|os\.popen|eval\(|exec\(", "Critical", 9.8),
    ("SSRF", r"requests\.get\s*\(.*request\.|urllib.*request\.", "Critical", 9.0),
    ("Path Traversal", r"open\s*\(.*\+|send_file\s*\(.*request", "Critical", 8.5),
    ("IDOR / Broken Access", r"request\.args\.get\(['\"]id|request\.form\.get\(['\"]user_id", "High", 7.5),
    ("Hardcoded Secret", r"(password|api_key|secret|token)\s*=\s*['\"][^'\"]+['\"]", "High", 8.0),
    ("Weak Crypto", r"hashlib\.md5|hashlib\.sha1|random\.random", "High", 7.0),
    ("JWT Hardcoded Secret", r"jwt\.encode.*['\"]|SECRET_KEY\s*=\s*['\"]", "High", 8.0),
    ("SSL Verify Disabled", r"verify\s*=\s*False", "Medium", 5.0),
    ("CORS Wildcard", r"CORS.*\*", "Medium", 5.0),
    ("Debug Mode Enabled", r"DEBUG\s*=\s*True", "Medium", 4.0),
]

def print_banner():
    banner = r"""
 ██████╗██╗  ██╗ █████╗ ██╗███╗   ██╗██╗  ██╗ █████╗ ██╗    ██╗██╗  ██╗
██╔════╝██║  ██║██╔══██╗██║████╗  ██║██║  ██║██╔══██╗██║    ██║██║ ██╔╝
██║     ███████║███████║██║██╔██╗ ██║███████║███████║██║ █╗ ██║█████╔╝ 
██║     ██╔══██║██╔══██║██║██║╚██╗██║██╔══██║██╔══██║██║███╗██║██╔═██╗ 
╚██████╗██║  ██║██║  ██║██║██║ ╚████║██║  ██║██║  ██║╚███╔███╔╝██║  ██╗
 ╚═════╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝╚═╝  ╚═══╝╚═╝  ╚═╝╚═╝  ╚═╝ ╚══╝╚══╝ ╚═╝  ╚═╝
    """
    print(banner)
    print("=" * 80)
    print("  CHAINHAWK v1.0 - Hunt Bugs Across The Entire Chain")
    print("  Features: Full Repo Scan | 8-File Chain Analysis | Visual Graph | PoC | Auto Issue")
    print("  Authorized Use Only - Scan Only Your Own / Authorized Repositories")
    print("=" * 80)
    print()

def clone_repository(repo_url, folder="repo_scan"):
    if os.path.exists(folder):
        shutil.rmtree(folder)
    print(f"[+] Cloning Repository: {repo_url}")
    subprocess.run(["git", "clone", "--depth", "1", repo_url, folder], check=True, capture_output=True)
    print("[+] Clone Completed Successfully!")

def get_all_code_files(folder):
    files = []
    skip_dirs = {'.git', 'node_modules', '__pycache__', '.venv', 'venv', 'dist', 'build'}
    for root, dirs, filenames in os.walk(folder):
        dirs[:] = [d for d in dirs if d not in skip_dirs]
        for filename in filenames:
            if filename.endswith(('.py', '.js', '.ts', '.jsx', '.tsx', '.php', '.go', '.java')):
                files.append(os.path.join(root, filename))
    return files

def scan_single_file(filepath):
    bugs = []
    try:
        lines = open(filepath, errors='ignore').read().splitlines()
    except Exception:
        return bugs
    for line_number, line in enumerate(lines, 1):
        for name, pattern, severity, score in PER_FILE_RULES:
            if re.search(pattern, line, re.IGNORECASE):
                bugs.append({"bug": name, "severity": severity, "score": score, "file": filepath, "line": line_number, "code": line.strip()[:120]})
    return bugs

def main():
    print_banner()
    repo_url = input("Enter GitHub Repository URL (Your Own / Authorized): ").strip()
    parts = repo_url.rstrip("/").split("/")
    owner, repo = parts[-2], parts[-1].replace(".git", "")

    clone_repository(repo_url)
    all_files = get_all_code_files("repo_scan")
    total_files = len(all_files)
    print(f"[+] Total Files Found: {total_files}")

    cache = json.load(open(CACHE_FILE)) if os.path.exists(CACHE_FILE) else {}
    files_to_scan = []
    for filepath in all_files:
        mtime = os.path.getmtime(filepath)
        if cache.get(filepath) != mtime:
            files_to_scan.append(filepath)
            cache[filepath] = mtime
    print(f"[+] Files To Scan: {len(files_to_scan)} | Cached (Skipped): {total_files - len(files_to_scan)}\n")

    all_bugs = []
    completed = 0
    print("--- ChainHawk Is Hunting ---")
    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
        futures = {executor.submit(scan_single_file, fp): fp for fp in files_to_scan}
        for future in as_completed(futures):
            completed += 1
            percent = int((completed / max(1, len(files_to_scan))) * 100)
            bar = "█" * (percent // 5) + "-" * (20 - percent // 5)
            print(f"\r[{bar}] {percent}% | {completed}/{len(files_to_scan)} Files Scanned | Bugs Found: {len(all_bugs)}", end="")
            all_bugs.extend(future.result())
    print("\n[+] Scan Completed!")
    json.dump(cache, open(CACHE_FILE, 'w'))

    codebase = {}
    for filepath in all_files:
        try:
            codebase[filepath] = open(filepath, errors='ignore').read()
        except Exception:
            pass

    function_to_file = {}
    for path, code in codebase.items():
        for func in re.findall(r"def\s+(\w+)", code):
            function_to_file[func] = path

    graph = defaultdict(list)
    for path, code in codebase.items():
        for called in re.findall(r"(\w+)\s*\(", code):
            if called in function_to_file and function_to_file[called] != path and function_to_file[called] not in graph[path]:
                graph[path].append(function_to_file[called])

    critical_chains = []
    for start in graph:
        queue = deque([(start, [start])])
        while queue:
            node, path = queue.popleft()
            if len(path) >= 3:
                has_input = any("request" in codebase.get(p, "").lower() or "input(" in codebase.get(p, "") for p in path)
                has_sink = any(b["file"] in path and b["severity"] == "Critical" for b in all_bugs)
                if has_input and has_sink:
                    critical_chains.append(path)
                    continue
            if len(path) >= 8:
                continue
            for neighbor in graph.get(node, []):
                if neighbor not in path:
                    queue.append((neighbor, path + [neighbor]))

    unique_chains, seen = [], set()
    for chain in critical_chains:
        if tuple(chain) not in seen:
            seen.add(tuple(chain))
            unique_chains.append(chain)

    avg_score = sum(b["score"] for b in all_bugs) / len(all_bugs) if all_bugs else 0
    print()
    print("=" * 80)
    print(f"  CHAINHAWK FINAL REPORT")
    print(f"  Total Files: {total_files} | Total Bugs: {len(all_bugs)}")
    print(f"  Critical Chains: {len(unique_chains)} | Risk Score: {avg_score:.1f}/10")
    print("=" * 80)
    for chain in unique_chains[:5]:
        print("  Chain: " + " -> ".join([os.path.basename(x) for x in chain]))
    print()

    mermaid_lines = ["graph TD"]
    for src, dsts in list(graph.items())[:60]:
        src_name = os.path.basename(src).replace(".", "_").replace("-", "_")
        for dst in dsts[:3]:
            dst_name = os.path.basename(dst).replace(".", "_").replace("-", "_")
            mermaid_lines.append(f"    {src_name} --> {dst_name}")
    mermaid_code = "\n".join(mermaid_lines)

    html = f"""<html><head><title>ChainHawk - Final Report</title>
    <script src="https://cdn.jsdelivr.net/npm/mermaid@10/dist/mermaid.min.js"></script>
    <script>mermaid.initialize({{startOnLoad:true}});</script>
    <style>body{{font-family:sans-serif;padding:20px;background:#f5f5f5}} .card{{background:white;padding:18px;margin:12px 0;border-radius:10px;box-shadow:0 2px 8px #ddd}} button{{background:#000;color:#fff;padding:10px 16px;border:none;border-radius:6px;cursor:pointer;margin-right:8px}} .green{{background:#0a7a42}} pre{{background:#111;color:#0f0;padding:12px;border-radius:6px;white-space:pre-wrap}} .bar{{background:#ddd;height:20px;border-radius:10px;overflow:hidden}} .fill{{background:#e53935;height:20px;width:{int(avg_score*10)}%}} .banner{{background:#000;color:#0f0;padding:20px;border-radius:10px;font-family:monospace}}</style>
    <script>
    async function createIssue(i, owner, repo, title, body) {{
        let btn = document.getElementById('btn-'+i);
        btn.innerText = 'Creating Issue...';
        let token = prompt('Enter GitHub Token for Auto Issue:');
        if(!token) {{ btn.innerText='Auto Create GitHub Issue'; return; }}
        let res = await fetch(`https://api.github.com/repos/${{owner}}/${{repo}}/issues`, {{method:'POST', headers:{{'Authorization':'token '+token,'Accept':'application/vnd.github+json'}}, body: JSON.stringify({{title:title, body:body, labels:['security','bug']}})}});
        let data = await res.json();
        if(data.html_url) {{ window.open(data.html_url,'_blank'); btn.innerText='Issue Created'; }}
        else {{ alert('Failed: '+JSON.stringify(data)); btn.innerText='Auto Create GitHub Issue'; }}
    }}
    function generatePoC(i) {{ let d=document.getElementById('poc-'+i).innerText; let b=new Blob([d],{{type:'text/markdown'}}); let a=document.createElement('a'); a.href=URL.createObjectURL(b); a.download='ChainHawk-PoC-'+i+'.md'; a.click(); }}
    </script></head><body>
    <div class="banner">CHAINHAWK - FINAL REPORT</div>
    <h1>Scan Complete - {len(all_bugs)} Bugs Found</h1>
    <p>Repository: {repo_url} | Files: {total_files} | Critical Chains: {len(unique_chains)}</p>
    <h3>Overall Risk Score: {avg_score:.1f}/10</h3><div class='bar'><div class='fill'></div></div>
    <h2>Visual File Graph</h2><div class="mermaid">{mermaid_code}</div>
    <h2>Critical Chains (Input To Sink)</h2>
    """
    for chain in unique_chains[:10]:
        html += f"<p>{' -> '.join([os.path.basename(x) for x in chain])}</p>"
    for i, bug in enumerate(sorted(all_bugs, key=lambda x: x["score"], reverse=True)):
        poc_text = f"# ChainHawk Bug Report - {bug['bug']}\nSeverity: {bug['severity']} | Score: {bug['score']}/10\nFile: {bug['file']}:{bug['line']}\nCode: {bug['code']}\n\n## Proof of Concept\nInput reaches dangerous sink without validation. See chain in report.\n\n## Impact\nAn attacker can misuse this vulnerability to gain unauthorized access or leak data.\n\n## Recommended Fix\nValidate input, use parameterized queries, and move secrets to environment variables."
        title_js = f"[ChainHawk] {bug['bug']} in {os.path.basename(bug['file'])}:{bug['line']}".replace("'", "")
        body_js = poc_text.replace("'", "").replace("\n", "\\n")
        html += f"<div class='card'><h3>[{bug['severity']} {bug['score']}] {bug['bug']}</h3><p>{bug['file']}:{bug['line']} - <code>{bug['code']}</code></p><pre id='poc-{i}'>{poc_text}</pre><button onclick=\"generatePoC({i})\">Generate Final PoC</button><button id='btn-{i}' class='green' onclick=\"createIssue({i},'{owner}','{repo}','{title_js}','{body_js}')\">Auto Create GitHub Issue</button></div>"
    html += "</body></html>"
    open("chainhawk_report.html", "w", encoding="utf-8").write(html)
    print("[+] Report Generated: chainhawk_report.html")
    print("[+] ChainHawk Hunt Complete. Thank You.")

if __name__ == "__main__":
    main()
