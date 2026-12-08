"""
Weighted SOC Risk Scoring Engine.
Combines email authentication failures, header spoofing, attachment risk,
and multi-source threat intelligence scores into a 0-100 risk score and SOC verdict.
"""

from __future__ import annotations

from typing import Any

HIGH_RISK_EXTENSIONS = {".html", ".htm", ".iso", ".lnk", ".docm", ".xlsm", ".exe", ".js", ".vbs", ".zip"}


def calculate_risk_verdict(
    parsed_email: dict[str, Any] | None,
    ip_intel: list[dict[str, Any]],
    domain_intel: list[dict[str, Any]],
    hash_intel: list[dict[str, Any]],
) -> dict[str, Any]:
    score = 0
    findings: list[str] = []

    if parsed_email:
        auth = parsed_email.get("auth_results", {})
        if auth.get("spf") in ("fail", "softfail"):
            score += 20
            findings.append(f"SPF validation failed (`spf={auth.get('spf')}`)")
        if auth.get("dkim") == "fail":
            score += 15
            findings.append("DKIM cryptographic signature failed (`dkim=fail`)")
        if auth.get("dmarc") == "fail":
            score += 20
            findings.append("DMARC policy alignment failed (`dmarc=fail`)")

        for flag in parsed_email.get("spoofing_flags", []):
            score += 12
            findings.append(flag)

        for att in parsed_email.get("attachments", []):
            if att.get("extension") in HIGH_RISK_EXTENSIONS:
                score += 18
                findings.append(f"High-risk attachment type detected: `{att['filename']}` ({att['extension']})")

    for ip in ip_intel:
        if ip.get("abuse_confidence", 0) >= 75:
            score += 25
            findings.append(f"High AbuseIPDB score ({ip['abuse_confidence']}%) for sender IP `{ip['indicator']}`")
        elif ip.get("abuse_confidence", 0) >= 35:
            score += 15
            findings.append(f"Moderate AbuseIPDB score ({ip['abuse_confidence']}%) for sender IP `{ip['indicator']}`")
        if ip.get("vt_malicious", 0) >= 3:
            score += 15
            findings.append(f"VirusTotal flagged IP `{ip['indicator']}` ({ip['vt_malicious']}/{ip.get('vt_total', 0)} engines)")

    for dom in domain_intel:
        if dom.get("vt_malicious", 0) >= 5 or dom.get("urlscan_malicious"):
            score += 25
            findings.append(
                f"Malicious domain reputation for `{dom['indicator']}` "
                f"(VT: {dom.get('vt_malicious', 0)}/{dom.get('vt_total', 0)}, URLScan malicious: {dom.get('urlscan_malicious', False)})"
            )
        elif dom.get("vt_malicious", 0) >= 1:
            score += 12
            findings.append(f"Suspicious domain detections for `{dom['indicator']}` ({dom.get('vt_malicious')} VT engines)")

    for h in hash_intel:
        if h.get("vt_malicious", 0) >= 3:
            score += 30
            findings.append(f"Malicious attachment hash `{h['indicator'][:16]}...` ({h['vt_malicious']} VT detections)")

    score = min(score, 100)

    if score >= 75:
        verdict = "CRITICAL / MALICIOUS"
        actions = [
            "Purge matching Message-ID across all enterprise mailboxes immediately.",
            "Block sender domain, Reply-To domain, and extracted URLs at Secure Email Gateway & Web Proxy.",
            "Reset credentials and revoke active SSO/MFA sessions for any user who clicked embedded URLs.",
            "Hunt SIEM/EDR telemetry for attachment SHA-256 execution or connections to extracted IPs.",
        ]
    elif score >= 40:
        verdict = "HIGH / SUSPICIOUS"
        actions = [
            "Quarantine message pending analyst review and out-of-band sender verification.",
            "Warn recipient not to reply, click links, or process financial/credential requests.",
            "Add sender domain and IP to SIEM watchlist for 30 days.",
        ]
    elif score >= 20:
        verdict = "MEDIUM / REVIEW"
        actions = [
            "Perform manual header and landing-page inspection in an isolated sandbox.",
            "Keep email in quarantine until sender identity is confirmed.",
        ]
    else:
        verdict = "LOW / BENIGN"
        actions = [
            "No malicious indicators detected across SPF/DKIM/DMARC or Threat Intelligence feeds.",
            "Close SOC alert as False Positive / Benign and release message if quarantined.",
        ]

    return {
        "risk_score": score,
        "verdict": verdict,
        "findings": findings,
        "recommended_actions": actions,
    }
