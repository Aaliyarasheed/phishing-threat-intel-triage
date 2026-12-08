"""
Lightweight zero-dependency SOC Phishing Triage Web Dashboard (port 8090).
Allows analysts to paste raw .eml content and immediately inspect the risk score,
SPF/DKIM/DMARC status, defanged IOCs, and enrichment verdict.
"""

from __future__ import annotations

import html
import sys
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parent
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from eml_parser import parse_eml_bytes
from report_generator import build_report_payload, render_markdown_report
from scoring import calculate_risk_verdict
from threat_intel import ThreatIntelClient

PAGE_TEMPLATE = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>SOC Phishing Triage Dashboard</title>
  <style>
    body {{ font-family: system-ui, sans-serif; background: #0f172a; color: #e2e8f0; max-width: 920px; margin: 2rem auto; padding: 0 1rem; }}
    h1 {{ color: #38bdf8; }}
    textarea {{ width: 100%; height: 220px; background: #1e293b; color: #f8fafc; border: 1px solid #334155; border-radius: 8px; padding: 12px; font-family: monospace; }}
    button {{ background: #2563eb; color: #fff; border: 0; padding: 10px 20px; border-radius: 6px; font-weight: 600; cursor: pointer; margin-top: 10px; }}
    pre {{ background: #1e293b; border: 1px solid #334155; border-radius: 8px; padding: 16px; overflow-x: auto; white-space: pre-wrap; }}
    .badge {{ display: inline-block; padding: 6px 12px; border-radius: 999px; font-weight: 700; margin-bottom: 12px; background: #dc2626; color: white; }}
  </style>
</head>
<body>
  <h1>SOC Phishing &amp; Threat Intel Triage Dashboard</h1>
  <form method="POST" action="/triage">
    <label for="eml">Paste raw .eml headers &amp; body:</label><br />
    <textarea id="eml" name="eml" placeholder="From: ...&#10;Subject: ...">{prefill}</textarea><br />
    <button type="submit">Run Automated Triage</button>
  </form>
  {result_block}
</body>
</html>
"""


class TriageHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        page = PAGE_TEMPLATE.format(prefill="", result_block="")
        self._send_html(page)

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length).decode("utf-8", errors="replace")
        form = urllib.parse.parse_qs(body)
        raw_eml = form.get("eml", [""])[0]

        parsed = parse_eml_bytes(raw_eml.encode("utf-8"))
        ti = ThreatIntelClient(demo_mode=False)
        ip_intel = [ti.enrich_ip(ip) for ip in parsed.sender_ips]
        dom_intel = [ti.enrich_domain(d) for d in parsed.domains]
        hash_intel = [ti.enrich_hash(a.sha256, a.filename) for a in parsed.attachments]
        risk = calculate_risk_verdict(parsed.to_dict(), ip_intel, dom_intel, hash_intel)
        payload = build_report_payload("web-submission.eml", parsed.to_dict(), ip_intel, dom_intel, hash_intel, risk)
        md = render_markdown_report(payload)

        result_block = (
            f"<h2>Triage Output</h2>"
            f"<div class='badge'>{html.escape(risk['verdict'])} ({risk['risk_score']}/100)</div>"
            f"<pre>{html.escape(md)}</pre>"
        )
        self._send_html(PAGE_TEMPLATE.format(prefill=html.escape(raw_eml), result_block=result_block))

    def _send_html(self, content: str) -> None:
        encoded = content.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)


def main() -> None:
    server = HTTPServer(("0.0.0.0", 8090), TriageHandler)
    print("[+] Phishing Triage Dashboard running at http://localhost:8090")
    server.serve_forever()


if __name__ == "__main__":
    main()
