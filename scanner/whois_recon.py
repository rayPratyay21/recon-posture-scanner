"""Passive WHOIS registration metadata and DNSSEC status collector."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError
from datetime import datetime, timezone
import socket
from typing import Any

import dns.exception
import dns.resolver
import whois

from scanner import DNS_QUERY_LIFETIME, DNS_QUERY_TIMEOUT, TIMEOUT_SECONDS
from scanner.dns_recon import create_public_resolver


def _coerce_datetime(value: Any) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, list):
        for item in value:
            dt = _coerce_datetime(item)
            if dt is not None:
                return dt
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%d"):
            try:
                return datetime.strptime(text[:19], fmt).replace(tzinfo=timezone.utc)
            except ValueError:
                continue
        try:
            parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
            return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=timezone.utc)
        except ValueError:
            return None
    return None


def _coerce_str(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, list):
        for item in value:
            if item:
                return str(item).strip()
        return None
    text = str(value).strip()
    return text or None


def _coerce_nameservers(value: Any) -> list[str]:
    if not value:
        return []
    if isinstance(value, str):
        items = [value]
    elif isinstance(value, (list, tuple, set)):
        items = list(value)
    else:
        items = [str(value)]
    return sorted({str(ns).strip().lower().rstrip(".") for ns in items if str(ns).strip()})


def _normalize_dnssec(raw_dnssec: Any, dnssec_dns_check: str | None) -> str:
    raw_text = (_coerce_str(raw_dnssec) or "").lower()
    if raw_text:
        if "unsigned" in raw_text or raw_text in {"no", "false", "disabled", "inactive"}:
            return "unsigned"
        if "signed" in raw_text or raw_text in {"yes", "true", "enabled", "active"}:
            return "signed"
    if dnssec_dns_check in {"signed", "unsigned"}:
        return dnssec_dns_check
    return "unknown"


def _check_dnssec_via_dns(domain: str, timeout: float = TIMEOUT_SECONDS) -> str:
    lifetime = min(DNS_QUERY_LIFETIME, timeout) if timeout > 0 else DNS_QUERY_LIFETIME
    query_timeout = min(DNS_QUERY_TIMEOUT, lifetime)
    resolver = create_public_resolver(timeout=query_timeout, lifetime=lifetime)
    try:
        ds_answers = resolver.resolve(domain, "DS")
        if len(ds_answers) > 0:
            return "signed"
    except dns.resolver.NoAnswer:
        return "unsigned"
    except dns.resolver.NXDOMAIN:
        return "unknown"
    except (dns.exception.Timeout, dns.resolver.NoNameservers, dns.exception.DNSException):
        return "unknown"
    return "unsigned"


def parse_whois_result(
    raw_whois: Any,
    dnssec_dns_check: str | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Normalize WHOIS dictionary/object fields into consistent posture metadata."""
    current_time = now or datetime.now(timezone.utc)
    if current_time.tzinfo is None:
        current_time = current_time.replace(tzinfo=timezone.utc)

    data = dict(raw_whois) if isinstance(raw_whois, dict) else getattr(raw_whois, "__dict__", {})

    registrar = _coerce_str(data.get("registrar"))
    creation_dt = _coerce_datetime(data.get("creation_date"))
    expiration_dt = _coerce_datetime(data.get("expiration_date"))
    nameservers = _coerce_nameservers(data.get("name_servers"))
    dnssec_status = _normalize_dnssec(data.get("dnssec"), dnssec_dns_check)

    days_until_expiration: int | None = None
    if expiration_dt is not None:
        days_until_expiration = int((expiration_dt - current_time).total_seconds() // 86400)

    domain_age_days: int | None = None
    if creation_dt is not None:
        domain_age_days = max(0, int((current_time - creation_dt).total_seconds() // 86400))

    return {
        "registrar": registrar,
        "creation_date": creation_dt.date().isoformat() if creation_dt else None,
        "expiration_date": expiration_dt.date().isoformat() if expiration_dt else None,
        "days_until_expiration": days_until_expiration,
        "domain_age_days": domain_age_days,
        "nameservers": nameservers,
        "dnssec_status": dnssec_status,
        "error": None,
    }


def _run_whois_query(domain: str, timeout: float) -> Any:
    previous_timeout = socket.getdefaulttimeout()
    socket.setdefaulttimeout(timeout)
    try:
        return whois.whois(domain)
    finally:
        socket.setdefaulttimeout(previous_timeout)


def collect_whois(domain: str, is_ip: bool = False, timeout: float = TIMEOUT_SECONDS) -> dict[str, Any]:
    """Fetch WHOIS registration details and DNSSEC status with a strict timeout."""
    if is_ip:
        return {
            "registrar": None,
            "creation_date": None,
            "expiration_date": None,
            "days_until_expiration": None,
            "domain_age_days": None,
            "nameservers": [],
            "dnssec_status": "unknown",
            "error": "Target is an IP literal; domain WHOIS lookup skipped.",
        }

    dnssec_dns_check = _check_dnssec_via_dns(domain, timeout=timeout)

    executor = ThreadPoolExecutor(max_workers=1)
    future = executor.submit(_run_whois_query, domain, timeout)
    try:
        raw = future.result(timeout=timeout)
        if not raw or (isinstance(raw, dict) and not any(raw.values())):
            return {
                "registrar": None,
                "creation_date": None,
                "expiration_date": None,
                "days_until_expiration": None,
                "domain_age_days": None,
                "nameservers": [],
                "dnssec_status": dnssec_dns_check,
                "error": "WHOIS response was empty or redacted.",
            }
        return parse_whois_result(raw, dnssec_dns_check=dnssec_dns_check)
    except FuturesTimeoutError:
        return {
            "registrar": None,
            "creation_date": None,
            "expiration_date": None,
            "days_until_expiration": None,
            "domain_age_days": None,
            "nameservers": [],
            "dnssec_status": dnssec_dns_check,
            "error": f"WHOIS lookup timed out ({timeout:g}s limit).",
        }
    except Exception as exc:  # noqa: BLE001 - handle rate limits, redacted/unsupported TLDs
        return {
            "registrar": None,
            "creation_date": None,
            "expiration_date": None,
            "days_until_expiration": None,
            "domain_age_days": None,
            "nameservers": [],
            "dnssec_status": dnssec_dns_check,
            "error": f"WHOIS unavailable or rate-limited: {exc}",
        }
    finally:
        executor.shutdown(wait=False, cancel_futures=True)
