"""
Automated verification tests for the Phishing & Threat Intelligence Triage Tool.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from eml_parser import defang_ioc, parse_eml_file
from triage_cli import triage_eml


def main() -> int:
    # 1. Credential harvesting phish -> CRITICAL / MALICIOUS
    phish_path = ROOT / "samples" / "01_credential_harvesting_phish.eml"
    payload1, md1, _ = triage_eml(phish_path, demo=True)
    assert payload1["verdict_summary"]["verdict"] == "CRITICAL / MALICIOUS"
    assert payload1["verdict_summary"]["risk_score"] >= 75
    assert payload1["email_analysis"]["auth_results"]["spf"] == "fail"
    assert payload1["email_analysis"]["auth_results"]["dmarc"] == "fail"
    assert len(payload1["email_analysis"]["attachments"]) == 1
    assert "hxxps[:]//" in md1
    print(f"[PASS] Sample 01 -> {payload1['verdict_summary']['verdict']} ({payload1['verdict_summary']['risk_score']}/100)")

    # 2. BEC invoice fraud -> HIGH / SUSPICIOUS or CRITICAL
    bec_path = ROOT / "samples" / "02_bec_invoice_fraud.eml"
    payload2, _, _ = triage_eml(bec_path, demo=True)
    assert payload2["verdict_summary"]["risk_score"] >= 40
    assert any("Reply-To" in f for f in payload2["email_analysis"]["spoofing_flags"])
    print(f"[PASS] Sample 02 -> {payload2['verdict_summary']['verdict']} ({payload2['verdict_summary']['risk_score']}/100)")

    # 3. Legitimate newsletter -> LOW / BENIGN
    benign_path = ROOT / "samples" / "03_legitimate_security_newsletter.eml"
    payload3, _, _ = triage_eml(benign_path, demo=True)
    assert payload3["verdict_summary"]["verdict"] == "LOW / BENIGN"
    assert payload3["verdict_summary"]["risk_score"] == 0
    print(f"[PASS] Sample 03 -> {payload3['verdict_summary']['verdict']} ({payload3['verdict_summary']['risk_score']}/100)")

    # 4. Defang helper test
    assert defang_ioc("https://evil.example/login") == "hxxps[:]//evil[.]example/login"
    print("[PASS] IOC defanging verified")

    print("\nAll Phishing & Threat Intelligence Triage Tool tests passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
