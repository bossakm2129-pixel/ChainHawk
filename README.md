# 🦅 ChainHawk

**Hunt Bugs Across The Entire Chain.**

ChainHawk is a scalable, professional GitHub repository security scanner. Unlike traditional scanners that check one line at a time, ChainHawk tracks data flow across 3 to 8 files to find real, critical vulnerabilities.

## Why ChainHawk?

Traditional Scanner: `execute() found in db.py`

ChainHawk: `routes.py -> validator.py -> service.py -> db.py` — User input flows without validation and reaches the SQL query. **Critical Chain Vulnerability**

## Features

- **Full Repository Scan** — Supports 100+ files using Git Clone
- **Parallel Scanning** — Scans 20 files at once with a Live Progress Bar
- **Chain Analysis** — Tracks chains up to 8 files (Input to Sink)
- **Visual File Graph** — Shows how files are connected
- **Risk Score** — Calculates a 0 to 10 score for every bug
- **One-Click PoC** — Downloads a ready-to-submit PoC report
- **Auto GitHub Issue** — Creates an issue directly from the report

## Installation

```bash
git clone https://github.com/bossakm2129-pixel/ChainHawk.git
cd ChainHawk
pip install -r requirements.txt
