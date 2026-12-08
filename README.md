# Automated Phishing & Threat Intelligence Triage Tool

A practical SOC automation tool (CLI + lightweight Web Dashboard + Docker image) that ingests raw `.eml` phishing emails or standalone Indicators of Compromise (IPs, domains, file hashes), validates **SPF / DKIM / DMARC** alignment, safely extracts and defangs URLs and attachment SHA-256 hashes, enriches indicators across **VirusTotal, AbuseIPDB, and URLScan.io**, and outputs recruiter- and analyst-ready **Markdown & JSON triage reports** with a calculated risk verdict.

---

## Workflow Architecture

```mermaid
flowchart LR
    Input["Raw .eml File or IOCs\n(IP / Domain / SHA-256)"] --> Parser["Safe MIME & Header Parser\nSPF / DKIM / DMARC Check\nIn-Memory Attachment Hashing"]
    Parser --> Enrich["Threat Intel Enrichment\nVirusTotal v3\nAbuseIPDB v2\nURLScan.io v1"]
    Enrich --> Score["Weighted Risk Engine\n0–100 Score + SOC Verdict"]
    Score --> Output["Triage Artifacts\nMarkdown Report + JSON\nDefanged IOCs"]
```

---

## Features

- **Email Authentication Analysis**: Parses `Authentication-Results`, `Received-SPF`, `From`, `Reply-To`, and `Return-Path` headers to flag SPF/DKIM/DMARC failures and display-name/domain spoofing.
- **Safe Artifact Handling**: Extracts URLs, IP addresses, and attachment metadata (`filename`, `content-type`, `size`, `SHA-256`) strictly in memory—never executes or writes suspicious attachments to disk.
- **Multi-Source Threat Intelligence**: Queries **VirusTotal v3**, **AbuseIPDB v2**, and **URLScan.io v1** (automatically falls back to deterministic offline demo intelligence when API keys are omitted so you can test immediately).
- **Automatic IOC Defanging**: Outputs safe IOCs (`hxxp[:]//`, `[.]`) ready to paste into SOC tickets, Jira, or Slack.
- **Dual Interface**: Run from the command line (`src/triage_cli.py`) or launch the zero-dependency web dashboard (`src/web_dashboard.py`) in Docker or locally.

---

## Repository Structure

```text
phishing-threat-intel-triage/
├── Dockerfile
├── .env.example
├── src/
│   ├── eml_parser.py           # Safe MIME parser, SPF/DKIM/DMARC & IOC extraction
│   ├── threat_intel.py         # VirusTotal, AbuseIPDB, URLScan.io API clients + demo mode
│   ├── scoring.py              # Weighted risk scoring & SOC action recommendations
│   ├── report_generator.py     # Markdown & JSON triage report renderer
│   ├── triage_cli.py           # Command-line triage runner
│   └── web_dashboard.py        # Lightweight SOC triage web UI (port 8090)
├── samples/
│   ├── 01_credential_harvesting_phish.eml
│   ├── 02_bec_invoice_fraud.eml
│   └── 03_legitimate_security_newsletter.eml
├── sample_reports/             # Pre-generated Markdown & JSON triage reports (LinkedIn Highlight)
└── tests/
    └── test_triage_tool.py     # Automated unit & end-to-end verification tests
```

---

## Quick Start

### 1. Run CLI Triage on a Sample Phishing Email (Offline Demo Mode)
```bash
python src/triage_cli.py --eml samples/01_credential_harvesting_phish.eml --demo --output-dir sample_reports
```

### 2. Run with Live Threat Intelligence API Keys
Copy `.env.example` to `.env` (or export environment variables):
```bash
export VIRUSTOTAL_API_KEY="your_vt_key"
export ABUSEIPDB_API_KEY="your_abuseipdb_key"
export URLSCAN_API_KEY="your_urlscan_key"

python src/triage_cli.py --eml samples/01_credential_harvesting_phish.eml --output-dir reports
```

### 3. Triage Standalone IOCs (IP, Domain, or File Hash)
```bash
python src/triage_cli.py --ip 185.220.101.45 --domain login-m365-verify.example --demo
```

### 4. Launch Lightweight Web Dashboard (Local or Docker)
```bash
python src/web_dashboard.py
# Or via Docker:
docker build -t phishing-triage-tool .
docker run --rm -p 8090:8090 phishing-triage-tool
```
Open `http://localhost:8090` to upload any `.eml` file and inspect the triage report interactively.

---

## Sample Triage Output (LinkedIn Highlight)

Review the pre-generated reports produced from anonymized test cases in [`sample_reports/`](sample_reports/):
- **[`01_credential_harvesting_phish_report.md`](sample_reports/01_credential_harvesting_phish_report.md)** — Verdict: `CRITICAL / MALICIOUS` (SPF/DMARC fail, credential harvesting link, `.html` smuggling attachment)
- **[`02_bec_invoice_fraud_report.md`](sample_reports/02_bec_invoice_fraud_report.md)** — Verdict: `HIGH / SUSPICIOUS` (Reply-To mismatch, lookalike vendor domain, urgent wire-transfer pretext)
- **[`03_legitimate_security_newsletter_report.md`](sample_reports/03_legitimate_security_newsletter_report.md)** — Verdict: `LOW / BENIGN` (SPF/DKIM/DMARC aligned, clean sender reputation)
