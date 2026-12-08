"""
Threat Intelligence API Enrichment Clients:
- VirusTotal v3 (IPs, Domains, File SHA-256 hashes)
- AbuseIPDB v2 (IP reputation & abuse confidence score)
- URLScan.io v1 (Domain / URL threat intelligence search)

Automatically supports deterministic offline --demo mode when API keys are not supplied.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

# Deterministic threat intelligence dataset for offline portfolio demonstrations & CI tests
DEMO_INTEL_DB: dict[str, dict[str, Any]] = {
    "185.220.101.45": {
        "vt_malicious": 14,
        "vt_total": 92,
        "abuse_confidence": 96,
        "abuse_reports": 412,
        "country": "DE",
        "category": "Known Phishing / Tor Exit Infrastructure",
    },
    "198.51.100.77": {
        "vt_malicious": 5,
        "vt_total": 92,
        "abuse_confidence": 68,
        "abuse_reports": 39,
        "country": "NL",
        "category": "Suspicious Bulk Mail Relay (BEC)",
    },
    "203.0.113.10": {
        "vt_malicious": 0,
        "vt_total": 92,
        "abuse_confidence": 0,
        "abuse_reports": 0,
        "country": "US",
        "category": "Verified Legitimate ESP",
    },
    "login-m365-verify.example": {
        "vt_malicious": 18,
        "vt_total": 94,
        "urlscan_malicious": True,
        "urlscan_tags": ["phishing", "microsoft-lookalike", "credential-harvest"],
    },
    "micros0ft-security-alerts.example": {
        "vt_malicious": 11,
        "vt_total": 94,
        "urlscan_malicious": True,
        "urlscan_tags": ["typosquatting", "phishing"],
    },
    "acmecorp-billing-pay.example": {
        "vt_malicious": 4,
        "vt_total": 94,
        "urlscan_malicious": True,
        "urlscan_tags": ["bec", "newly-registered-domain"],
    },
    "sec-digest.org": {
        "vt_malicious": 0,
        "vt_total": 94,
        "urlscan_malicious": False,
        "urlscan_tags": ["clean"],
    },
}


class ThreatIntelClient:
    def __init__(self, demo_mode: bool = False, timeout: int = 10) -> None:
        self.vt_key = os.getenv("VIRUSTOTAL_API_KEY", "").strip()
        self.abuse_key = os.getenv("ABUSEIPDB_API_KEY", "").strip()
        self.urlscan_key = os.getenv("URLSCAN_API_KEY", "").strip()
        self.demo_mode = demo_mode or not any([self.vt_key, self.abuse_key, self.urlscan_key])
        self.timeout = timeout

    def _http_get_json(self, url: str, headers: dict[str, str]) -> dict[str, Any]:
        req = urllib.request.Request(url, headers=headers, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            return {"error": f"HTTP {exc.code}: {exc.reason}"}
        except Exception as exc:
            return {"error": str(exc)}

    def enrich_ip(self, ip: str) -> dict[str, Any]:
        if self.demo_mode:
            hit = DEMO_INTEL_DB.get(
                ip,
                {"vt_malicious": 0, "vt_total": 92, "abuse_confidence": 5, "abuse_reports": 0, "country": "Unknown", "category": "No prior sightings"},
            )
            return {"indicator": ip, "type": "ip", "source": "demo-intel", **hit}

        result: dict[str, Any] = {"indicator": ip, "type": "ip", "source": "live-api"}
        if self.vt_key:
            vt = self._http_get_json(
                f"https://www.virustotal.com/api/v3/ip_addresses/{urllib.parse.quote(ip)}",
                {"x-apikey": self.vt_key},
            )
            stats = vt.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
            result["vt_malicious"] = stats.get("malicious", 0)
            result["vt_total"] = sum(stats.values()) if stats else 0

        if self.abuse_key:
            ab = self._http_get_json(
                f"https://api.abuseipdb.com/api/v2/check?ipAddress={urllib.parse.quote(ip)}&maxAgeInDays=90",
                {"Key": self.abuse_key, "Accept": "application/json"},
            )
            data = ab.get("data", {})
            result["abuse_confidence"] = data.get("abuseConfidenceScore", 0)
            result["abuse_reports"] = data.get("totalReports", 0)
            result["country"] = data.get("countryCode", "Unknown")
        return result

    def enrich_domain(self, domain: str) -> dict[str, Any]:
        if self.demo_mode:
            hit = DEMO_INTEL_DB.get(
                domain,
                {"vt_malicious": 0, "vt_total": 94, "urlscan_malicious": False, "urlscan_tags": []},
            )
            return {"indicator": domain, "type": "domain", "source": "demo-intel", **hit}

        result: dict[str, Any] = {"indicator": domain, "type": "domain", "source": "live-api"}
        if self.vt_key:
            vt = self._http_get_json(
                f"https://www.virustotal.com/api/v3/domains/{urllib.parse.quote(domain)}",
                {"x-apikey": self.vt_key},
            )
            stats = vt.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
            result["vt_malicious"] = stats.get("malicious", 0)
            result["vt_total"] = sum(stats.values()) if stats else 0

        if self.urlscan_key:
            us = self._http_get_json(
                f"https://urlscan.io/api/v1/search/?q=domain:{urllib.parse.quote(domain)}&size=5",
                {"API-Key": self.urlscan_key},
            )
            results_list = us.get("results", [])
            result["urlscan_malicious"] = any(
                r.get("verdicts", {}).get("overall", {}).get("malicious", False) for r in results_list
            )
        return result

    def enrich_hash(self, sha256: str, filename: str = "") -> dict[str, Any]:
        if self.demo_mode:
            suspicious_ext = filename.lower().endswith((".html", ".htm", ".iso", ".lnk", ".docm", ".exe", ".js"))
            return {
                "indicator": sha256,
                "filename": filename,
                "type": "sha256",
                "source": "demo-intel",
                "vt_malicious": 12 if suspicious_ext else 0,
                "vt_total": 72,
                "classification": "HTML.Phish.CredentialSmuggler" if filename.lower().endswith(".html") else "Clean",
            }

        result: dict[str, Any] = {"indicator": sha256, "filename": filename, "type": "sha256", "source": "live-api"}
        if self.vt_key:
            vt = self._http_get_json(
                f"https://www.virustotal.com/api/v3/files/{urllib.parse.quote(sha256)}",
                {"x-apikey": self.vt_key},
            )
            stats = vt.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
            result["vt_malicious"] = stats.get("malicious", 0)
            result["vt_total"] = sum(stats.values()) if stats else 0
        return result
