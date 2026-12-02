# 🦅 ChainHawk

**Hunt Bugs Across the Entire Chain.**

ChainHawk is a scalable, professional GitHub repository security scanner.
Unlike traditional scanners that inspect isolated lines, ChainHawk uses
taint-aware analysis to trace potentially unsafe data from user input toward
dangerous sinks.

## Why ChainHawk?

**Traditional scanner**

```text
execute() found in db.py
```

**ChainHawk**

```text
routes.py -> validator.py -> service.py -> db.py
User input may flow through the application and reach a SQL query.
Potential critical chain vulnerability.
```

ChainHawk helps security reviewers prioritize likely data-flow issues.
All findings should be manually verified before treating them as confirmed
vulnerabilities.

## Features

- **Repository scanning** — Scan local repositories or public GitHub repositories.
- **Taint-aware analysis** — Tracks potentially unsafe data from sources toward security-sensitive sinks.
- **Multi-file analysis** — Designed to identify data-flow paths across application modules.
- **Parallel scanning** — Scans multiple files concurrently for better performance.
- **Configurable chain depth** — Analyze data-flow paths across up to 8 files.
- **Visual file graph** — Displays relationships between files involved in a finding.
- **Risk scoring** — Produces an overall 0–10 repository risk score.
- **PoC report** — Generates a report to support manual validation and responsible disclosure.
- **Optional GitHub issue creation** — Create an issue from a report when authorized.
- **HTML and JSON reports** — Review findings in a browser or integrate with CI/CD tooling.

## Installation

```bash
git clone [https://github.com/bossakm2129-pixel/ChainHawk.git](https://github.com/bossakm2129-pixel/ChainHawk.git)
cd ChainHawk
pip install -r requirements.txt
```

## Usage

Scan a public GitHub repository:

```bash
python3 chainhawk.py --url [https://github.com/juice-shop/juice-shop](https://github.com/juice-shop/juice-shop)
```

Scan a local repository:

```bash
python3 chainhawk.py --path ./local-repo
```

Generate HTML and JSON reports:

```bash
python3 chainhawk.py \
  --url [https://github.com/owner/repo](https://github.com/owner/repo) \
  --out chainhawk_report.html \
  --json results.json
```

Fail CI when High or Critical findings are detected:

```bash
python3 chainhawk.py --path . --fail-on high
```

## Example Output

```text
[OK] Scan complete | Files: 128 | Findings: 14 | Risk: 7.8/10 (High)
   Critical: 2 | High: 5 | Medium: 4 | Low: 3
```

## Security Notes

- Scan only repositories you own or are explicitly authorized to test.
- ChainHawk performs static analysis and may produce false positives or false negatives.
- Findings are prioritized leads for manual security review, not proof of exploitation.
- Do not run proof-of-concept tests against systems without written authorization.
- Keep GitHub tokens secret; use least-privilege access and rotate credentials if exposed.

## GitHub Issue Creation

Automatic issue creation is optional and requires a GitHub personal access token
with permission to create issues in the target repository.

```bash
export GITHUB_TOKEN="your_github_token"
python3 chainhawk.py --url [https://github.com/owner/repo](https://github.com/owner/repo) --create-issue
```

Only enable this feature for repositories where you have permission to create
issues.
