"""Passive DNS record enumeration and crt.sh Certificate Transparency lookup."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any

import dns.exception
import dns.resolver
import requests

from scanner import (
    DNS_QUERY_LIFETIME,
    DNS_QUERY_TIMEOUT,
    HTTP_TIMEOUT_SECONDS,
    MAX_WORKERS,
    USER_AGENT,
)

RECORD_TYPES: tuple[str, ...] = ("A", "AAAA", "MX", "NS", "TXT", "CNAME")
PUBLIC_DNS_SERVERS: tuple[str, ...] = ("1.1.1.1", "8.8.8.8", "9.9.9.9")


def create_public_resolver(
    timeout: float = DNS_QUERY_TIMEOUT,
    lifetime: float = DNS_QUERY_LIFETIME,
) -> dns.resolver.Resolver:
    """Instantiate a dedicated resolver forced to public DNS resolvers from the first query."""
    resolver = dns.resolver.Resolver(configure=False)
    resolver.nameservers = list(PUBLIC_DNS_SERVERS)
    resolver.timeout = timeout
    resolver.lifetime = lifetime
    return resolver


def _extract_failed_resolvers(exc: dns.exception.DNSException) -> list[str]:
    details = getattr(exc, "kwargs", None)
    if not isinstance(details, dict):
        return []
    raw_errors = details.get("errors")
    if not isinstance(raw_errors, list):
        return []
    resolvers: list[str] = []
    for entry in raw_errors:
        if not isinstance(entry, tuple) or not entry:
            continue
        ns_label = str(entry[0])
        ns_ip = ns_label.split(":", 1)[-1].split("@", 1)[0].strip()
        if ns_ip and ns_ip not in resolvers:
            resolvers.append(ns_ip)
    return resolvers


def _query_single_record_type(
    hostname: str,
    rtype: str,
    timeout: float = DNS_QUERY_TIMEOUT,
    lifetime: float = DNS_QUERY_LIFETIME,
) -> tuple[str, list[str], str | None, str | None]:
    resolver = create_public_resolver(timeout=timeout, lifetime=lifetime)
    try:
        answers = resolver.resolve(hostname, rtype)
        values: list[str] = []
        for rdata in answers:
            text = rdata.to_text().strip()
            if rtype == "TXT":
                text = text.strip('"')
            values.append(text)
        fallback_note: str | None = None
        ans_ns = getattr(answers, "nameserver", None)
        if isinstance(ans_ns, str) and ans_ns in PUBLIC_DNS_SERVERS and ans_ns != PUBLIC_DNS_SERVERS[0]:
            idx = PUBLIC_DNS_SERVERS.index(ans_ns)
            skipped = ", ".join(PUBLIC_DNS_SERVERS[:idx])
            fallback_note = f"{rtype} (fell back past {skipped} to {ans_ns})"
        return rtype, sorted(set(values)), None, fallback_note
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
        return rtype, [], None, None
    except dns.exception.Timeout as exc:
        failed_ns = _extract_failed_resolvers(exc)
        ns_detail = f" on resolver(s) {', '.join(failed_ns)}" if failed_ns else ""
        return rtype, [], f"timed out{ns_detail} ({type(exc).__name__}: {exc})", None
    except dns.resolver.NoNameservers as exc:
        failed_ns = _extract_failed_resolvers(exc)
        ns_detail = f" (resolvers: {', '.join(failed_ns)})" if failed_ns else ""
        return rtype, [], f"all public resolvers failed{ns_detail} ({type(exc).__name__}: {exc})", None
    except dns.exception.DNSException as exc:
        return rtype, [], str(exc), None


def parse_crtsh_payload(entries: Any, domain: str) -> list[str]:
    """Extract, normalize, and deduplicate subdomains from crt.sh JSON entries."""
    if not isinstance(entries, list) or not domain:
        return []

    root = domain.lower().strip().rstrip(".")
    suffix = f".{root}"
    found: set[str] = set()

    for entry in entries:
        if not isinstance(entry, dict):
            continue
        raw_names = str(entry.get("name_value") or "")
        for line in raw_names.splitlines():
            candidate = line.strip().lower().rstrip(".")
            if candidate.startswith("*."):
                candidate = candidate[2:]
            if not candidate or "@" in candidate or " " in candidate:
                continue
            if candidate == root or candidate.endswith(suffix):
                found.add(candidate)

    return sorted(found)


def parse_crtsh_wildcards(entries: Any, domain: str) -> list[str]:
    """Extract, normalize, and deduplicate wildcard (*.) SANs from crt.sh JSON entries."""
    if not isinstance(entries, list) or not domain:
        return []

    root = domain.lower().strip().rstrip(".")
    suffix = f".{root}"
    wildcards: set[str] = set()

    for entry in entries:
        if not isinstance(entry, dict):
            continue
        raw_names = str(entry.get("name_value") or "")
        for line in raw_names.splitlines():
            candidate = line.strip().lower().rstrip(".")
            if not candidate.startswith("*.") or "@" in candidate or " " in candidate:
                continue
            base = candidate[2:]
            if base == root or base.endswith(suffix):
                wildcards.add(candidate)

    return sorted(wildcards)


def fetch_crtsh_subdomains(domain: str, timeout: float = HTTP_TIMEOUT_SECONDS) -> dict[str, Any]:
    """Query crt.sh passively for Certificate Transparency subdomains."""
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    try:
        resp = requests.get(url, headers=headers, timeout=timeout)
        if resp.status_code == 429:
            return {"subdomains": [], "wildcard_certs": [], "source": "crt.sh", "error": "crt.sh rate-limited (HTTP 429)"}
        if resp.status_code != 200:
            return {"subdomains": [], "wildcard_certs": [], "source": "crt.sh", "error": f"crt.sh returned HTTP {resp.status_code}"}
        try:
            payload = resp.json()
        except ValueError:
            return {"subdomains": [], "wildcard_certs": [], "source": "crt.sh", "error": "crt.sh returned non-JSON response"}
        return {
            "subdomains": parse_crtsh_payload(payload, domain),
            "wildcard_certs": parse_crtsh_wildcards(payload, domain),
            "source": "crt.sh",
            "error": None,
        }
    except requests.Timeout:
        return {"subdomains": [], "wildcard_certs": [], "source": "crt.sh", "error": f"crt.sh request timed out ({timeout:g}s limit)"}
    except requests.RequestException as exc:
        return {"subdomains": [], "wildcard_certs": [], "source": "crt.sh", "error": f"crt.sh request failed: {exc}"}


def collect_dns_recon(
    hostname: str,
    domain: str,
    is_ip: bool = False,
    timeout: float = DNS_QUERY_LIFETIME,
    crt_timeout: float = HTTP_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    """Collect passive DNS records for ``hostname`` and crt.sh subdomains for ``domain``."""
    if is_ip:
        return {
            "records": {rtype: [] for rtype in RECORD_TYPES},
            "subdomains": [],
            "wildcard_certs": [],
            "crtsh_available": False,
            "errors": ["Target is an IP literal; DNS and crt.sh enumeration skipped."],
        }

    query_lifetime = min(DNS_QUERY_LIFETIME, timeout) if timeout > 0 else DNS_QUERY_LIFETIME
    query_timeout = min(DNS_QUERY_TIMEOUT, query_lifetime)

    records: dict[str, list[str]] = {rtype: [] for rtype in RECORD_TYPES}
    errors: list[str] = [
        f"DNS: Using public resolvers directly ({', '.join(PUBLIC_DNS_SERVERS)}; "
        f"timeout={query_timeout:g}s, lifetime={query_lifetime:g}s)."
    ]
    fallback_notes: list[str] = []

    with ThreadPoolExecutor(max_workers=min(MAX_WORKERS, len(RECORD_TYPES) + 1)) as pool:
        futures = {
            pool.submit(_query_single_record_type, hostname, rtype, query_timeout, query_lifetime): rtype
            for rtype in RECORD_TYPES
        }
        crt_future = pool.submit(fetch_crtsh_subdomains, domain, crt_timeout)

        for future in as_completed(futures):
            rtype, values, err, fallback_note = future.result()
            records[rtype] = values
            if err:
                errors.append(f"DNS {rtype}: {err}")
            if fallback_note:
                fallback_notes.append(fallback_note)

        crt_res = crt_future.result()
        if crt_res.get("error"):
            errors.append(str(crt_res["error"]))

    if fallback_notes:
        errors.append(f"DNS fallback notice: {', '.join(sorted(fallback_notes))}.")

    return {
        "records": records,
        "subdomains": crt_res.get("subdomains", []),
        "wildcard_certs": crt_res.get("wildcard_certs", []),
        "crtsh_available": crt_res.get("error") is None,
        "errors": errors,
    }
