"""
Generates structured Markdown and JSON SOC Triage Reports with defanged IOCs.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

from eml_parser import defang_ioc


def build_report_payload(
    source_name: str,
    parsed_email: dict[str, Any] | None,
    ip_intel: list[dict[str, Any]],
    domain_intel: list[dict[str, Any]],
    hash_intel: list[dict[str, Any]],
    risk: dict[str, Any],
) -> dict[str, Any]:
    return {
        "report_metadata": {
            "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "source": source_name,
            "tool": "Automated Phishing & Threat Intel Triage Tool v1.0",
        },
        "verdict_summary": risk,
        "email_analysis": parsed_email,
        "threat_intelligence": {
            "ips": ip_intel,
            "domains": domain_intel,
            "hashes": hash_intel,
        },
    }


def render_markdown_report(payload: dict[str, Any]) -> str:
    meta = payload["report_metadata"]
    risk = payload["verdict_summary"]
    email_data = payload.get("email_analysis")
    ti = payload["threat_intelligence"]

    lines: list[str] = [
        f"# SOC Phishing & Threat Intelligence Triage Report",
        "",
        f"> **Artifact:** `{meta['source']}`  ",
        f"> **Generated (UTC):** `{meta['generated_at_utc']}`  ",
        f"> **Calculated Risk Score:** **`{risk['risk_score']} / 100`**  ",
        f"> **SOC Verdict:** **`{risk['verdict']}`**",
        "",
        "---",
        "",
        "## 1. Key Risk Findings",
        "",
    ]

    if risk["findings"]:
        for f in risk["findings"]:
            lines.append(f"- {f}")
    else:
        lines.append("- No suspicious email authentication anomalies or threat intelligence hits detected.")

    if email_data:
        auth = email_data["auth_results"]
        lines.extend(
            [
                "",
                "## 2. Email Header & Authentication Alignment",
                "",
                "| Field | Value |",
                "| :--- | :--- |",
                f"| **Subject** | `{email_data['subject']}` |",
                f"| **From** | `{email_data['from']}` |",
                f"| **Reply-To** | `{email_data['reply_to_address'] or 'N/A'}` |",
                f"| **Return-Path** | `{email_data['return_path_address'] or 'N/A'}` |",
                f"| **SPF** | `{auth.get('spf', 'none').upper()}` |",
                f"| **DKIM** | `{auth.get('dkim', 'none').upper()}` |",
                f"| **DMARC** | `{auth.get('dmarc', 'none').upper()}` |",
                "",
            ]
        )

        if email_data.get("urls"):
            lines.append("### Extracted URLs (Defanged)")
            for u in email_data["urls"]:
                lines.append(f"- `{defang_ioc(u)}`")
            lines.append("")

        if email_data.get("attachments"):
            lines.extend(
                [
                    "### Attachments (Hashed In-Memory)",
                    "",
                    "| Filename | Content-Type | Size (bytes) | SHA-256 |",
                    "| :--- | :--- | :---: | :--- |",
                ]
            )
            for a in email_data["attachments"]:
                lines.append(
                    f"| `{a['filename']}` | `{a['content_type']}` | {a['size_bytes']} | `{a['sha256']}` |"
                )
            lines.append("")

    lines.extend(["## 3. Threat Intelligence Enrichment", ""])

    if ti["ips"]:
        lines.extend(
            [
                "### IP Reputation (VirusTotal & AbuseIPDB)",
                "",
                "| IP (Defanged) | VT Malicious | AbuseIPDB Confidence | Reports | Country |",
                "| :--- | :---: | :---: | :---: | :---: |",
            ]
        )
        for ip in ti["ips"]:
            lines.append(
                f"| `{defang_ioc(ip['indicator'])}` | {ip.get('vt_malicious', 0)}/{ip.get('vt_total', 0)} "
                f"| {ip.get('abuse_confidence', 0)}% | {ip.get('abuse_reports', 0)} | {ip.get('country', 'N/A')} |"
            )
        lines.append("")

    if ti["domains"]:
        lines.extend(
            [
                "### Domain Reputation (VirusTotal & URLScan.io)",
                "",
                "| Domain (Defanged) | VT Malicious | URLScan Malicious | Tags |",
                "| :--- | :---: | :---: | :--- |",
            ]
        )
        for dom in ti["domains"]:
            tags = ", ".join(dom.get("urlscan_tags", [])) or "none"
            lines.append(
                f"| `{defang_ioc(dom['indicator'])}` | {dom.get('vt_malicious', 0)}/{dom.get('vt_total', 0)} "
                f"| {dom.get('urlscan_malicious', False)} | {tags} |"
            )
        lines.append("")

    if ti["hashes"]:
        lines.extend(
            [
                "### File Hash Reputation (VirusTotal)",
                "",
                "| Filename | SHA-256 | VT Malicious | Classification |",
                "| :--- | :--- | :---: | :--- |",
            ]
        )
        for h in ti["hashes"]:
            lines.append(
                f"| `{h.get('filename', 'N/A')}` | `{h['indicator']}` | "
                f"{h.get('vt_malicious', 0)}/{h.get('vt_total', 0)} | {h.get('classification', 'N/A')} |"
            )
        lines.append("")

    lines.extend(["## 4. Recommended SOC Analyst Actions", ""])
    for idx, act in enumerate(risk["recommended_actions"], start=1):
        lines.append(f"{idx}. {act}")
    lines.append("")

    return "\n".join(lines)


def render_json_report(payload: dict[str, Any]) -> str:
    return json.dumps(payload, indent=2)
