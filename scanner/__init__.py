"""Authorized Website Security Posture & Recon Scanner package."""

from __future__ import annotations

import ipaddress
import re
from typing import Any
from urllib.parse import urlparse

TIMEOUT_SECONDS: float = 3.0
HTTP_TIMEOUT_SECONDS: float = 5.0
PORT_TIMEOUT_SECONDS: float = 2.5
DNS_QUERY_TIMEOUT: float = 1.5
DNS_QUERY_LIFETIME: float = 3.0
NVD_TIMEOUT_SECONDS: float = 8.0
MAX_WORKERS: int = 10
USER_AGENT: str = "AuthorizedPostureScanner/1.0 (passive-defensive-audit)"

WAF_CHALLENGE_HEADERS: tuple[str, ...] = (
    "cf-mitigated",
    "x-sucuri-id",
    "x-akamai-transformed",
)

_MULTI_LABEL_TLDS = {
    "co.uk",
    "org.uk",
    "gov.uk",
    "ac.uk",
    "net.uk",
    "co.in",
    "org.in",
    "net.in",
    "gov.in",
    "ac.in",
    "com.au",
    "net.au",
    "org.au",
    "edu.au",
    "co.jp",
    "ne.jp",
    "or.jp",
    "com.br",
    "org.br",
    "net.br",
    "co.nz",
    "co.za",
    "com.sg",
    "com.mx",
    "com.cn",
    "com.tw",
    "com.hk",
}

_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$"
)


class AuthorizationRequiredError(ValueError):
    """Raised when a scan is attempted without explicit target authorization."""


class InvalidTargetError(ValueError):
    """Raised when the provided scan target URL or hostname is invalid."""


def is_ip_address(host: str) -> bool:
    """Return True when ``host`` is a valid IPv4 or IPv6 literal."""
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def is_private_or_reserved_ip(ip_str: str) -> bool:
    """Return True if ``ip_str`` is loopback, link-local, private, reserved, multicast, or unspecified."""
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False

    candidates = [ip]
    mapped = getattr(ip, "ipv4_mapped", None)
    if mapped is not None:
        candidates.append(mapped)

    return any(
        addr.is_loopback
        or addr.is_link_local
        or addr.is_private
        or addr.is_reserved
        or addr.is_multicast
        or addr.is_unspecified
        for addr in candidates
    )


def extract_apex_domain(hostname: str) -> str:
    """Best-effort extraction of the registrable domain for WHOIS and crt.sh."""
    host = hostname.lower().rstrip(".")
    if is_ip_address(host) or "." not in host:
        return host
    parts = host.split(".")
    if len(parts) <= 2:
        return host
    last_two = ".".join(parts[-2:])
    if last_two in _MULTI_LABEL_TLDS and len(parts) >= 3:
        return ".".join(parts[-3:])
    return last_two


def normalize_target(raw_target: str) -> dict[str, Any]:
    """Validate and normalize a target domain or URL into canonical components."""
    if not raw_target or not isinstance(raw_target, str):
        raise InvalidTargetError("Target cannot be empty.")

    cleaned = raw_target.strip()
    if any(ch.isspace() for ch in cleaned):
        raise InvalidTargetError("Target must not contain whitespace.")

    if "://" not in cleaned:
        candidate = f"https://{cleaned}"
        explicit_scheme = None
    else:
        candidate = cleaned
        explicit_scheme = cleaned.split("://", 1)[0].lower()

    parsed = urlparse(candidate)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise InvalidTargetError(f"Unsupported URL scheme '{scheme}'. Only http and https are allowed.")

    hostname = (parsed.hostname or "").lower().rstrip(".")
    if not hostname:
        raise InvalidTargetError("Could not extract a valid hostname from target.")

    if not is_ip_address(hostname) and not _HOSTNAME_RE.match(hostname):
        raise InvalidTargetError(f"Invalid hostname: '{hostname}'.")

    try:
        port = parsed.port
    except ValueError as exc:
        raise InvalidTargetError("Invalid port number in target.") from exc

    netloc = hostname if port is None else f"{hostname}:{port}"
    base_url = f"{scheme}://{netloc}"

    return {
        "raw": raw_target,
        "scheme": scheme,
        "explicit_scheme": explicit_scheme,
        "hostname": hostname,
        "domain": extract_apex_domain(hostname),
        "port": port,
        "base_url": base_url,
        "is_ip": is_ip_address(hostname),
    }


def detect_waf_or_rate_limit(
    status_code: int | None,
    headers: dict[str, Any] | None = None,
) -> list[str]:
    """Identify HTTP 403/429 responses and common WAF challenge headers."""
    signals: list[str] = []
    if status_code in {403, 429}:
        signals.append(f"HTTP {status_code}")

    if headers:
        lower_headers = {str(k).lower(): v for k, v in headers.items() if v is not None}
        for header_name in WAF_CHALLENGE_HEADERS:
            if header_name in lower_headers:
                signals.append(f"header {header_name}")

    return signals


__all__ = [
    "TIMEOUT_SECONDS",
    "HTTP_TIMEOUT_SECONDS",
    "PORT_TIMEOUT_SECONDS",
    "DNS_QUERY_TIMEOUT",
    "DNS_QUERY_LIFETIME",
    "NVD_TIMEOUT_SECONDS",
    "MAX_WORKERS",
    "USER_AGENT",
    "WAF_CHALLENGE_HEADERS",
    "AuthorizationRequiredError",
    "InvalidTargetError",
    "detect_waf_or_rate_limit",
    "is_ip_address",
    "is_private_or_reserved_ip",
    "extract_apex_domain",
    "normalize_target",
]
