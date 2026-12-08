# SOC Phishing & Threat Intelligence Triage Report

> **Artifact:** `01_credential_harvesting_phish.eml`  
> **Generated (UTC):** `2026-11-19T08:16:04Z`  
> **Calculated Risk Score:** **`100 / 100`**  
> **SOC Verdict:** **`CRITICAL / MALICIOUS`**

---

## 1. Key Risk Findings

- SPF validation failed (`spf=fail`)
- DKIM cryptographic signature failed (`dkim=fail`)
- DMARC policy alignment failed (`dmarc=fail`)
- Reply-To domain mismatch (login-m365-verify.example != From domain micros0ft-security-alerts.example)
- Return-Path domain mismatch (login-m365-verify.example != From domain micros0ft-security-alerts.example)
- High-urgency social engineering language detected in Subject
- High-risk attachment type detected: `VerificationForm.html` (.html)
- High AbuseIPDB score (96%) for sender IP `185.220.101.45`
- VirusTotal flagged IP `185.220.101.45` (14/92 engines)
- Malicious domain reputation for `login-m365-verify.example` (VT: 18/94, URLScan malicious: True)
- Malicious domain reputation for `micros0ft-security-alerts.example` (VT: 11/94, URLScan malicious: True)
- Malicious attachment hash `3e8e6232cfde1a95...` (12 VT detections)

## 2. Email Header & Authentication Alignment

| Field | Value |
| :--- | :--- |
| **Subject** | `URGENT: Action Required - Your Office 365 Password Expires in 2 Hours` |
| **From** | `"Microsoft 365 Security Team" <security-alert@micros0ft-security-alerts.example>` |
| **Reply-To** | `harvest-desk@login-m365-verify.example` |
| **Return-Path** | `bounce@login-m365-verify.example` |
| **SPF** | `FAIL` |
| **DKIM** | `FAIL` |
| **DMARC** | `FAIL` |

### Extracted URLs (Defanged)
- `hxxps[:]//login-m365-verify[.]example/auth/sso-keep-password`

### Attachments (Hashed In-Memory)

| Filename | Content-Type | Size (bytes) | SHA-256 |
| :--- | :--- | :---: | :--- |
| `VerificationForm.html` | `text/html` | 124 | `3e8e6232cfde1a95b5e2dd22162e46d1b08a3115daee56b71295885bb8c3c99e` |

## 3. Threat Intelligence Enrichment

### IP Reputation (VirusTotal & AbuseIPDB)

| IP (Defanged) | VT Malicious | AbuseIPDB Confidence | Reports | Country |
| :--- | :---: | :---: | :---: | :---: |
| `185[.]220[.]101[.]45` | 14/92 | 96% | 412 | DE |

### Domain Reputation (VirusTotal & URLScan.io)

| Domain (Defanged) | VT Malicious | URLScan Malicious | Tags |
| :--- | :---: | :---: | :--- |
| `login-m365-verify[.]example` | 18/94 | True | phishing, microsoft-lookalike, credential-harvest |
| `micros0ft-security-alerts[.]example` | 11/94 | True | typosquatting, phishing |

### File Hash Reputation (VirusTotal)

| Filename | SHA-256 | VT Malicious | Classification |
| :--- | :--- | :---: | :--- |
| `VerificationForm.html` | `3e8e6232cfde1a95b5e2dd22162e46d1b08a3115daee56b71295885bb8c3c99e` | 12/72 | HTML.Phish.CredentialSmuggler |

## 4. Recommended SOC Analyst Actions

1. Purge matching Message-ID across all enterprise mailboxes immediately.
2. Block sender domain, Reply-To domain, and extracted URLs at Secure Email Gateway & Web Proxy.
3. Reset credentials and revoke active SSO/MFA sessions for any user who clicked embedded URLs.
4. Hunt SIEM/EDR telemetry for attachment SHA-256 execution or connections to extracted IPs.
