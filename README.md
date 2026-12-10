# web-security-toolkit

DAST scanner for OWASP Juice Shop, a generic web log analyzer and automated Docker deployment. Findings are exported as SARIF 2.1.0 and uploaded to GitHub Code Scanning by a scheduled GitHub Actions workflow.

## Components
- vuln_scanner.py: scans a Juice Shop target and writes SARIF 2.1.0 (SQL injection, exposed /ftp/ directory, disclosed admin route, missing security headers)
- analyze_logs.sh: generic web access-log analyzer
- deploy.sh: starts the target with Docker
- .github/workflows: Security Scan workflow (runs on push and on a schedule)

## Usage
pip install -r requirements.txt
./deploy.sh
python vuln_scanner.py

## Notes
- The target (OWASP Juice Shop) is intentionally vulnerable, so the open Code Scanning alerts are expected detections, not defects in this repo.
- Only scan systems you own or are authorized to test.
- Scheduled workflows are disabled by GitHub after 60 days without repository activity; any commit re-enables them.

License: MIT
