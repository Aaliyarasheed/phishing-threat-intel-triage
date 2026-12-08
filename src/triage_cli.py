"""
CLI entry point for the Automated Phishing & Threat Intelligence Triage Tool.
Supports raw .eml analysis and direct IOC enrichment (--ip, --domain, --hash).
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parent
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from eml_parser import parse_eml_file
from report_generator import build_report_payload, render_json_report, render_markdown_report
from scoring import calculate_risk_verdict
from threat_intel import ThreatIntelClient


def triage_eml(eml_path: Path, demo: bool = False) -> tuple[dict, str, str]:
    parsed = parse_eml_file(eml_path)
    ti = ThreatIntelClient(demo_mode=demo)

    ip_intel = [ti.enrich_ip(ip) for ip in parsed.sender_ips]
    domain_intel = [ti.enrich_domain(d) for d in parsed.domains]
    hash_intel = [ti.enrich_hash(a.sha256, a.filename) for a in parsed.attachments]

    risk = calculate_risk_verdict(parsed.to_dict(), ip_intel, domain_intel, hash_intel)
    payload = build_report_payload(eml_path.name, parsed.to_dict(), ip_intel, domain_intel, hash_intel, risk)
    return payload, render_markdown_report(payload), render_json_report(payload)


def main() -> int:
    parser = argparse.ArgumentParser(description="Automated Phishing & Threat Intelligence Triage CLI")
    parser.add_argument("--eml", type=Path, help="Path to raw .eml file to triage")
    parser.add_argument("--ip", action="append", default=[], help="Suspicious IP address to enrich")
    parser.add_argument("--domain", action="append", default=[], help="Suspicious domain to enrich")
    parser.add_argument("--hash", dest="hashes", action="append", default=[], help="Suspicious SHA-256 hash to enrich")
    parser.add_argument("--demo", action="store_true", help="Force offline demo threat intelligence mode")
    parser.add_argument("--output-dir", type=Path, default=None, help="Directory to save .md and .json reports")
    args = parser.parse_args()

    if args.eml:
        payload, md_text, json_text = triage_eml(args.eml, demo=args.demo)
        stem = args.eml.stem
    elif args.ip or args.domain or args.hashes:
        ti = ThreatIntelClient(demo_mode=args.demo)
        ip_intel = [ti.enrich_ip(i) for i in args.ip]
        domain_intel = [ti.enrich_domain(d) for d in args.domain]
        hash_intel = [ti.enrich_hash(h) for h in args.hashes]
        risk = calculate_risk_verdict(None, ip_intel, domain_intel, hash_intel)
        payload = build_report_payload("standalone-iocs", None, ip_intel, domain_intel, hash_intel, risk)
        md_text = render_markdown_report(payload)
        json_text = render_json_report(payload)
        stem = "ioc_triage"
    else:
        parser.error("Provide --eml <file.eml> or at least one IOC (--ip / --domain / --hash).")
        return 2

    if args.output_dir:
        args.output_dir.mkdir(parents=True, exist_ok=True)
        md_path = args.output_dir / f"{stem}_report.md"
        json_path = args.output_dir / f"{stem}_report.json"
        md_path.write_text(md_text, encoding="utf-8")
        json_path.write_text(json_text, encoding="utf-8")
        print(f"[OK] Verdict: {payload['verdict_summary']['verdict']} (Score {payload['verdict_summary']['risk_score']}/100)")
        print(f"     Markdown report -> {md_path}")
        print(f"     JSON report     -> {json_path}")
    else:
        print(md_text)

    return 0


if __name__ == "__main__":
    sys.exit(main())
