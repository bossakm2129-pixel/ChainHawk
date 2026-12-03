<div align="center">

# 🦅 ChainHawk

### Hunt bugs across the entire chain.

A taint-aware static security scanner for **Python** and **JavaScript / TypeScript** that follows untrusted input **across files**, from the entry point to the dangerous sink.

![version](https://img.shields.io/badge/version-6.4-7c4dff)
![python](https://img.shields.io/badge/python-3.9%2B-3776ab)
![type](https://img.shields.io/badge/analysis-static-00b8d4)
![use](https://img.shields.io/badge/use-authorized%20testing%20only-ff2d55)

</div>

---

## Table of contents

- [Why ChainHawk?](#why-chainhawk)
- [Features](#features)
- [How it works](#how-it-works)
- [Installation](#installation)
- [Quick start](#quick-start)
- [Command-line options](#command-line-options)
- [Outputs](#outputs)
- [What it detects](#what-it-detects)
- [Chain analysis in detail](#chain-analysis-in-detail)
- [Debugging the chain engine](#debugging-the-chain-engine)
- [Use in CI](#use-in-ci)
- [Limitations](#limitations)
- [Roadmap](#roadmap)
- [Responsible use](#responsible-use)

---

## Why ChainHawk?

Most scanners flag a dangerous call on a single line. Real vulnerabilities rarely live on one line.

| Traditional scanner | ChainHawk |
|---|---|
| `execute()` found in `db.py` | `routes.py → service.py → db.py`: untrusted input flows through three files and reaches a SQL query |
| One finding per dangerous call | One finding per **data-flow chain**, with the full route and a plain-English explanation |
| Cannot tell whether the call is reachable from user input | Only reports a cross-file chain when untrusted data actually reaches the sink parameter |

ChainHawk output is a list of **leads for manual review**, not proof of exploitation.

---

## Features

| Feature | Details |
|---|---|
| **Cross-file chain analysis** | Tracks untrusted data through up to **8 files** from entry point to sink |
| **Import-aware resolution** | Follows real `import` / `require` statements, class instances, aliases, and relative imports instead of guessing by function name |
| **Python AST engine** | Python files are analysed with the standard-library `ast` module |
| **JS / TS support** | Pattern-based analysis, including Express handlers, `this.method = ...` DAOs, and multi-line destructuring |
| **Parallel scanning** | 20 workers by default, with a live colour progress bar and ETA |
| **Visual file graph** | Inline SVG chain diagrams in the HTML report, plus Mermaid export |
| **Plain-English explanations** | Every chain finding says where input enters, what it passes through, and where it lands |
| **Risk scoring** | Per-finding severity, score and confidence, plus an overall 0–10 repository risk score |
| **PoC report** | Markdown report with the chain, evidence, validation steps and recommended fix (no exploit payloads) |
| **Optional GitHub issue** | Opt-in, needs a token and explicit confirmation |
| **Safer downloads** | Shallow `git clone` first, ZIP fallback with zip-slip and size protection |
| **CI friendly** | JSON output and `--fail-on` exit codes |

---

## How it works

```mermaid
flowchart LR
    A[Repository<br/>git clone or local path] --> B[Collect files]
    B --> C[Parallel per-file scan<br/>rules + taint + Python AST]
    C --> D[Extract functions<br/>and imports]
    D --> E[Summarise which parameters<br/>reach a sink]
    E --> F[Propagate through callers<br/>up to 8 files]
    F --> G[Find entry points<br/>that pass untrusted data]
    G --> H[HTML / JSON / Mermaid / PoC]
```

1. **Per-file scan** applies rules for injection, deserialization, secrets and more, with light taint tracking.
2. **Function extraction** records every function and its parameters.
3. **Import resolution** maps names used in each file to the file that defines them.
4. **Sink summaries** record which function parameters reach a dangerous sink.
5. **Propagation** carries those summaries up through callers.
6. **Entry points** are calls where untrusted data (request data, `argv`, `input()`) is passed into a dangerous parameter.

---

## Installation

```bash
git clone [https://github.com/bossakm2129-pixel/ChainHawk.git](https://github.com/bossakm2129-pixel/ChainHawk.git)
cd ChainHawk
pip install -r requirements.txt
```

**Requirements**

- Python 3.9 or newer
- `requests` (used for the ZIP fallback and GitHub issue creation)
- `git` on your `PATH` (optional; used for shallow clones, otherwise ChainHawk falls back to a ZIP download)

`requirements.txt`:

```text
requests>=2.31.0
```

---

## Quick start

Scan a public GitHub repository:

```bash
python3 chainhawk.py --url [https://github.com/OWASP/NodeGoat](https://github.com/OWASP/NodeGoat)
```

Scan a local folder:

```bash
python3 chainhawk.py --path ./my-project
```

Generate every output:

```bash
python3 chainhawk.py --path ./my-project \
  --out report.html \
  --json results.json \
  --graph chains.mmd \
  --poc poc.md
```

Fail a CI job when High or Critical findings exist:

```bash
python3 chainhawk.py --path . --fail-on high
```

### Example output

```text
[1/3] Collecting source files...
[2/3] Scanning 31 files with 20 parallel workers...
Scanning ██████████████████████████████ 100% 31/31
[3/3] Cross-file chain analysis (61 functions; import-aware)...

[OK] Scan complete | Files: 31 | Findings: 12 | Chains: 4 | Risk: 9.9/10 (Critical)

Chains found:
  chain: app/routes/allocations.js -> app/data/allocations-dao.js
   why:  Untrusted input enters in app/routes/allocations.js (displayAllocations(), line 20)
         until it reaches a NoSQL Injection ($where) sink in app/data/allocations-dao.js
         (getByUserIdAndThreshold(), line 78).
```

---

## Command-line options

| Option | Description |
|---|---|
| `--url URL` | Public GitHub repository to scan (`https://github.com/<owner>/<repo>`, branch URLs with `/tree/<branch>` also work) |
| `--path DIR` | Local folder to scan |
| `--out FILE` | HTML report path (default `chainhawk_report.html`) |
| `--json FILE` | Write findings as JSON |
| `--graph FILE` | Write the chain file graph as a Mermaid `.mmd` file |
| `--poc [FILE]` | Write a Markdown PoC report (default `chainhawk_poc.md`) |
| `--truth FILE` | Ground-truth JSON for recall measurement |
| `--workers N` | Parallel workers (default `20`) |
| `--no-chain` | Disable cross-file chain analysis |
| `--loose-chains` | Also match calls by unique function name when imports cannot resolve them |
| `--chain-time SECONDS` | Time budget for chain analysis (default `90`) |
| `--debug` | Print chain-engine diagnostics (same as `CHAINHAWK_DEBUG=1`) |
| `--no-git` | Download a ZIP instead of using `git clone` |
| `--create-issue` | Create a GitHub issue from the results (needs `GITHUB_TOKEN`) |
| `--yes` | Skip the confirmation prompt for `--create-issue` |
| `--fail-on LEVEL` | Exit with code `1` if a finding at or above `low`, `medium`, `high` or `critical` exists |
| `--keep` | Keep the downloaded repository folder |

**Exit codes:** `0` success, `1` a `--fail-on` threshold was reached, `2` error (bad path, download failure, and so on).

**Environment variables:** `NO_COLOR=1` disables colours, `FORCE_COLOR=1` forces them, `CHAINHAWK_DEBUG=1` enables diagnostics, `GITHUB_TOKEN` is used for issue creation.

---

## Outputs

| Output | How to get it | Contents |
|---|---|---|
| Terminal summary | always | Counts by severity, top findings, chains with a one-line explanation |
| HTML report | `--out` | Dashboard, per-finding cards, confidence badges, **inline SVG chain diagrams**, fix and verification advice |
| JSON | `--json` | Machine-readable findings, including the `chain` steps and the `explain` text |
| Mermaid graph | `--graph` | File-to-file edges labelled with the CWE, ready to paste into GitHub or a Mermaid viewer |
| PoC report | `--poc` | For High and Critical findings: why it is flagged, the chain, evidence, validation steps, fix |

### Confidence levels

| Confidence | Meaning |
|---|---|
| **High** | Request data reaches the sink |
| **Medium** | Database-sourced data, a pattern with supporting context, or a chain that passes through a validator-like function |
| **Low** | Pattern only |

---

## What it detects

| Category | CWE | Languages |
|---|---|---|
| Code injection (`eval`, `exec`, `new Function`, `vm`) | CWE-95, CWE-94 | Python, JS/TS |
| Command injection | CWE-78 | Python, JS/TS |
| SQL injection | CWE-89 | Python, JS/TS |
| NoSQL injection (`$where`, operator injection) | CWE-943 | JS/TS |
| DOM XSS and Angular sanitizer bypass | CWE-79 | JS/TS |
| SSRF | CWE-918 | Python, JS/TS |
| Path traversal | CWE-22 | Python, JS/TS |
| Open redirect | CWE-601 | Python, JS/TS |
| Server-side template injection | CWE-1336 | Python, JS/TS |
| Unsafe deserialization (`pickle`, `yaml.load`, `marshal`) | CWE-502 | Python |
| XXE | CWE-611 | Python, JS/TS |
| Hardcoded secrets and private keys | CWE-798 | Python, JS/TS, `.env`, YAML, `.properties`, `.ini`, `.cfg` |
| JWT `none` algorithm | CWE-347 | Python, JS/TS |
| Weak hashing (MD5 / SHA-1) | CWE-327 | Python, JS/TS |
| Permissive CORS | CWE-942 | Python, JS/TS |
| TLS verification disabled | CWE-295 | Python, JS/TS |
| Debug mode enabled | CWE-489 | Python |
| Missing CSRF protection (grouped per file) | CWE-352 | Python, JS/TS |

Taint **sources** include `req.body/query/params/headers/cookies`, Flask `request.args/form/json/data`, `sys.argv`, `process.argv`, `input()`, and browser location/cookie APIs. Common **sanitizers** such as `int()`, `parseInt()`, `Number()`, `shlex.quote()`, `html.escape()` and `encodeURIComponent()` stop taint.

---

## Chain analysis in detail

Given these files:

```python
# routes.py
def search_view():
    term = request.args.get("q")
    return service.find_user(term)

# service.py
def find_user(name):
    return db.run_query(name)

# db.py
def run_query(name):
    cur.execute("SELECT * FROM users WHERE name = '" + name + "'")
```

ChainHawk reports one finding:

```text
Cross-file Taint Chain (3 files): SQL Injection
routes.py:3 search_view() -> service.py:2 find_user() -> db.py:2 run_query()
```

**What the resolver understands**

- Python: `import x`, `import x as y`, `from x import y as z`, relative imports, sibling-file imports, and `obj = SomeClass()` instances
- JS / TS: `require("./x")`, `const { a: b } = require(...)`, `require("./x").Class`, `import X`, `import { a as b }`, `import * as ns`, `index.ts` resolution, and `new Class()` instances
- Several entry points that reach the same sink are merged into one finding (for example `[3 entry points]`)

**Modes**

| Mode | Behaviour |
|---|---|
| Strict (default) | Only follows calls that can be resolved through imports, class instances, or the same file. Fewest false positives. |
| `--loose-chains` | Also falls back to matching a unique function name when imports cannot resolve a call. More recall, more noise. |

**Excluded from chain analysis:** frontend code (`/frontend/`, `*.component.ts`, `*.service.ts`, and similar) and build tooling (`Gruntfile`, `gulpfile`, `webpack`, `vite`, `jest`, `*.config.js`).

---

## Debugging the chain engine

```bash
python3 chainhawk.py --path . --debug
```

| Counter | What it tells you |
|---|---|
| `dangerous_functions` | Functions with a parameter that reaches a sink. `0` means no helper functions were recognised. |
| `imports_resolved` | Import bindings successfully mapped to files |
| `calls_resolved` / `calls_unresolved` | How many untrusted-data calls could be matched to a function definition |
| `callee_param_not_dangerous` | Untrusted data was passed, but the receiving parameter never reaches a sink (a correct filter) |
| `same_file_flow_ignored` | The flow stayed inside one file, so it is not a cross-file chain |
| `chain_paths_found` / `chains_found` | Raw paths versus final grouped findings |

If `calls_unresolved` is much larger than `calls_resolved`, compare with `--loose-chains`.

---

## Use in CI

```yaml
name: ChainHawk
on: [pull_request]

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - run: pip install requests
      - run: python3 chainhawk.py --path . --json chainhawk.json --fail-on high
      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: chainhawk-report
          path: |
            chainhawk_report.html
            chainhawk.json
```

---

## Limitations

ChainHawk is a fast heuristic scanner. Read its results with that in mind.

- **JS / TS is not parsed with a real AST.** Function and data-flow detection use patterns, so unusual syntax can be missed.
- **Import resolution is static.** Dynamic `require(variable)`, re-exports through barrel files, and runtime-generated names are not followed in strict mode.
- **Framework behaviour is not modelled.** For example, whether Express body parsing allows objects (relevant to NoSQL operator injection) is not checked.
- **Validators are recognised by name** (`validate`, `sanitize`, `clean`, and so on) and lower the confidence, but the code inside them is not verified.
- **False positives and false negatives are expected.** Every finding needs manual confirmation.
- **Skipped paths:** `tests`, `spec`, `docs`, `examples`, `mocks`, `scripts`, `tools`, `node_modules`, `dist`, `build`, `vendor`, virtual environments, minified files, `*.d.ts`, and files over 1.5 MB. Up to 25,000 files are scanned.
- **Only Python and JS/TS source** is analysed for code flaws (plus config files for secrets).

---

## Roadmap

These are ideas, **not implemented yet**:

- SARIF output for GitHub Code Scanning
- Baseline and ignore file (`.chainhawkignore`, inline suppressions)
- Dependency vulnerability scanning
- Diff-only scanning for pull requests
- Dockerfile and IaC checks
- More languages (Java, Go, PHP) and a real JS/TS parser

---

## Responsible use

Only scan code you own or are explicitly authorized to test. Do not run proof-of-concept tests against systems without written permission. Keep `GITHUB_TOKEN` secret, use the least privilege needed, and never commit it. Public GitHub issues are visible to everyone, so use private security advisories for real vulnerabilities.

Good practice targets for evaluating the tool are intentionally vulnerable projects such as OWASP NodeGoat, OWASP Juice Shop and similar training apps.

---
