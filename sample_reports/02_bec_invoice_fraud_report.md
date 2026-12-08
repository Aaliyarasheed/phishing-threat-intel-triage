# SOC Phishing & Threat Intelligence Triage Report

> **Artifact:** `02_bec_invoice_fraud.eml`  
> **Generated (UTC):** `2026-11-19T11:45:19Z`  
> **Calculated Risk Score:** **`100 / 100`**  
> **SOC Verdict:** **`CRITICAL / MALICIOUS`**

---

## 1. Key Risk Findings

- SPF validation failed (`spf=softfail`)
- DMARC policy alignment failed (`dmarc=fail`)
- Reply-To domain mismatch (acmecorp-billing-pay.example != From domain corp-example.internal)
- Return-Path domain mismatch (acmecorp-billing-pay.example != From domain corp-example.internal)
- High-urgency social engineering language detected in Subject
- Moderate AbuseIPDB score (68%) for sender IP `198.51.100.77`
- VirusTotal flagged IP `198.51.100.77` (5/92 engines)
- Malicious domain reputation for `acmecorp-billing-pay.example` (VT: 4/94, URLScan malicious: True)

## 2. Email Header & Authentication Alignment

| Field | Value |
| :--- | :--- |
| **Subject** | `Urgent Wire Transfer Needed Today - Updated Vendor Banking Details` |
| **From** | `"CFO Office - Accounts Payable" <cfo.office@corp-example.internal>` |
| **Reply-To** | `billing.desk@acmecorp-billing-pay.example` |
| **Return-Path** | `mailer@acmecorp-billing-pay.example` |
| **SPF** | `SOFTFAIL` |
| **DKIM** | `NONE` |
| **DMARC** | `FAIL` |

### Extracted URLs (Defanged)
- `hxxps[:]//acmecorp-billing-pay[.]example/invoices/Q4-wire-update`

## 3. Threat Intelligence Enrichment

### IP Reputation (VirusTotal & AbuseIPDB)

| IP (Defanged) | VT Malicious | AbuseIPDB Confidence | Reports | Country |
| :--- | :---: | :---: | :---: | :---: |
| `198[.]51[.]100[.]77` | 5/92 | 68% | 39 | NL |

### Domain Reputation (VirusTotal & URLScan.io)

| Domain (Defanged) | VT Malicious | URLScan Malicious | Tags |
| :--- | :---: | :---: | :--- |
| `acmecorp-billing-pay[.]example` | 4/94 | True | bec, newly-registered-domain |

## 4. Recommended SOC Analyst Actions

1. Purge matching Message-ID across all enterprise mailboxes immediately.
2. Notify Finance/AP out-of-band to halt any wire transfer referencing this email.
3. Block `acmecorp-billing-pay[.]example` and sender IP `198[.]51[.]100[.]77` at the email gateway.
4. Enforce DMARC `p=reject` on `corp-example.internal` to prevent executive display-name spoofing.
