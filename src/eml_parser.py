"""
Safe .eml MIME parser, email authentication (SPF/DKIM/DMARC) inspector,
and in-memory IOC/attachment extractor.
"""

from __future__ import annotations

import email
import hashlib
import ipaddress
import re
from dataclasses import dataclass, field
from email import policy
from email.utils import parseaddr
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

URL_REGEX = re.compile(r"https?://[^\s<>\"'()]+", re.IGNORECASE)
IPV4_REGEX = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
AUTH_RESULT_REGEX = {
    "spf": re.compile(r"\bspf=(pass|fail|softfail|neutral|none|temperror|permerror)\b", re.IGNORECASE),
    "dkim": re.compile(r"\bdkim=(pass|fail|neutral|none|temperror|permerror)\b", re.IGNORECASE),
    "dmarc": re.compile(r"\bdmarc=(pass|fail|bestguesspass|none)\b", re.IGNORECASE),
}


@dataclass
class AttachmentInfo:
    filename: str
    content_type: str
    size_bytes: int
    sha256: str
    extension: str


@dataclass
class ParsedEmail:
    subject: str
    date: str
    from_raw: str
    from_address: str
    from_domain: str
    reply_to_address: str
    reply_to_domain: str
    return_path_address: str
    return_path_domain: str
    message_id: str
    auth_results: dict[str, str]
    sender_ips: list[str] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)
    domains: list[str] = field(default_factory=list)
    attachments: list[AttachmentInfo] = field(default_factory=list)
    body_excerpt: str = ""
    spoofing_flags: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "subject": self.subject,
            "date": self.date,
            "from": self.from_raw,
            "from_address": self.from_address,
            "from_domain": self.from_domain,
            "reply_to_address": self.reply_to_address,
            "reply_to_domain": self.reply_to_domain,
            "return_path_address": self.return_path_address,
            "return_path_domain": self.return_path_domain,
            "message_id": self.message_id,
            "auth_results": self.auth_results,
            "sender_ips": self.sender_ips,
            "urls": self.urls,
            "domains": self.domains,
            "attachments": [a.__dict__ for a in self.attachments],
            "spoofing_flags": self.spoofing_flags,
        }


def defang_ioc(value: str) -> str:
    """Safely defangs URLs, domains, and IPs for SOC reporting."""
    return (
        value.replace("https://", "hxxps[:]//")
        .replace("http://", "hxxp[:]//")
        .replace(".", "[.]")
    )


def _extract_domain(addr: str) -> str:
    _, email_addr = parseaddr(addr or "")
    if "@" in email_addr:
        return email_addr.split("@", 1)[1].strip().lower().strip(">")
    return ""


def _is_public_ip(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return not (ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_reserved or ip_obj.is_multicast)
    except ValueError:
        return False


def parse_eml_bytes(raw_bytes: bytes) -> ParsedEmail:
    msg = email.message_from_bytes(raw_bytes, policy=policy.default)

    from_raw = str(msg.get("From", ""))
    _, from_addr = parseaddr(from_raw)
    from_domain = _extract_domain(from_raw)

    reply_to_raw = str(msg.get("Reply-To", ""))
    _, reply_to_addr = parseaddr(reply_to_raw)
    reply_to_domain = _extract_domain(reply_to_raw)

    return_path_raw = str(msg.get("Return-Path", ""))
    _, return_path_addr = parseaddr(return_path_raw)
    return_path_domain = _extract_domain(return_path_raw)

    # Parse SPF / DKIM / DMARC from Authentication-Results & Received-SPF
    auth_header = " ".join(
        [str(h) for h in msg.get_all("Authentication-Results", [])]
        + [str(h) for h in msg.get_all("Received-SPF", [])]
    )
    auth_results: dict[str, str] = {}
    for proto, pattern in AUTH_RESULT_REGEX.items():
        m = pattern.search(auth_header)
        auth_results[proto] = m.group(1).lower() if m else "none"

    # Extract public sender IPs from Received headers
    received_headers = " ".join(str(h) for h in msg.get_all("Received", []))
    sender_ips = sorted({ip for ip in IPV4_REGEX.findall(received_headers) if _is_public_ip(ip)})

    # Extract body text, URLs, and in-memory attachment hashes safely
    body_chunks: list[str] = []
    attachments: list[AttachmentInfo] = []

    if msg.is_multipart():
        for part in msg.walk():
            disposition = str(part.get_content_disposition() or "").lower()
            filename = part.get_filename()
            if filename or disposition == "attachment":
                payload = part.get_payload(decode=True) or b""
                sha256 = hashlib.sha256(payload).hexdigest()
                ext = Path(filename or "").suffix.lower()
                attachments.append(
                    AttachmentInfo(
                        filename=filename or "unnamed_attachment",
                        content_type=part.get_content_type(),
                        size_bytes=len(payload),
                        sha256=sha256,
                        extension=ext,
                    )
                )
            elif part.get_content_type() in ("text/plain", "text/html"):
                try:
                    body_chunks.append(part.get_content())
                except Exception:
                    raw_part = part.get_payload(decode=True) or b""
                    body_chunks.append(raw_part.decode("utf-8", errors="replace"))
    else:
        try:
            body_chunks.append(msg.get_content())
        except Exception:
            raw_part = msg.get_payload(decode=True) or b""
            body_chunks.append(raw_part.decode("utf-8", errors="replace"))

    full_body = "\n".join(body_chunks)
    urls = sorted({u.rstrip(".,;)>\'\"") for u in URL_REGEX.findall(full_body)})

    domains_set = set()
    for d in (from_domain, reply_to_domain, return_path_domain):
        if d:
            domains_set.add(d)
    for u in urls:
        host = (urlparse(u).hostname or "").lower()
        if host:
            domains_set.add(host)

    # Detect sender alignment / spoofing anomalies
    spoofing_flags: list[str] = []
    if reply_to_domain and from_domain and reply_to_domain != from_domain:
        spoofing_flags.append(
            f"Reply-To domain mismatch ({reply_to_domain} != From domain {from_domain})"
        )
    if return_path_domain and from_domain and return_path_domain != from_domain:
        spoofing_flags.append(
            f"Return-Path domain mismatch ({return_path_domain} != From domain {from_domain})"
        )
    if any(k in (msg.get("Subject", "") or "").lower() for k in ("urgent", "wire transfer", "password expire", "suspended", "action required")):
        spoofing_flags.append("High-urgency social engineering language detected in Subject")

    return ParsedEmail(
        subject=str(msg.get("Subject", "(No Subject)")),
        date=str(msg.get("Date", "")),
        from_raw=from_raw,
        from_address=from_addr.lower(),
        from_domain=from_domain,
        reply_to_address=reply_to_addr.lower(),
        reply_to_domain=reply_to_domain,
        return_path_address=return_path_addr.lower(),
        return_path_domain=return_path_domain,
        message_id=str(msg.get("Message-ID", "")),
        auth_results=auth_results,
        sender_ips=sender_ips,
        urls=urls,
        domains=sorted(domains_set),
        attachments=attachments,
        body_excerpt=full_body[:400].strip(),
        spoofing_flags=spoofing_flags,
    )


def parse_eml_file(path: Path) -> ParsedEmail:
    return parse_eml_bytes(path.read_bytes())
