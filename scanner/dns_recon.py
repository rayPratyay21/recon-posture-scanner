"""Passive DNS record enumeration and crt.sh Certificate Transparency lookup."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any

import dns.exception
import dns.resolver
import requests

from scanner import MAX_WORKERS, TIMEOUT_SECONDS, USER_AGENT

RECORD_TYPES: tuple[str, ...] = ("A", "AAAA", "MX", "NS", "TXT", "CNAME")


def _query_single_record_type(hostname: str, rtype: str, timeout: float) -> tuple[str, list[str], str | None]:
    resolver = dns.resolver.Resolver()
    resolver.timeout = timeout
    resolver.lifetime = timeout
    try:
        answers = resolver.resolve(hostname, rtype)
        values: list[str] = []
        for rdata in answers:
            text = rdata.to_text().strip()
            if rtype == "TXT":
                text = text.strip('"')
            values.append(text)
        return rtype, sorted(set(values)), None
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
        return rtype, [], None
    except (dns.resolver.NoNameservers, dns.exception.Timeout) as exc:
        return rtype, [], f"{type(exc).__name__}: {exc}"
    except dns.exception.DNSException as exc:
        return rtype, [], str(exc)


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


def fetch_crtsh_subdomains(domain: str, timeout: float = TIMEOUT_SECONDS) -> dict[str, Any]:
    """Query crt.sh passively for Certificate Transparency subdomains."""
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    try:
        resp = requests.get(url, headers=headers, timeout=timeout)
        if resp.status_code == 429:
            return {"subdomains": [], "source": "crt.sh", "error": "crt.sh rate-limited (HTTP 429)"}
        if resp.status_code != 200:
            return {"subdomains": [], "source": "crt.sh", "error": f"crt.sh returned HTTP {resp.status_code}"}
        try:
            payload = resp.json()
        except ValueError:
            return {"subdomains": [], "source": "crt.sh", "error": "crt.sh returned non-JSON response"}
        return {"subdomains": parse_crtsh_payload(payload, domain), "source": "crt.sh", "error": None}
    except requests.Timeout:
        return {"subdomains": [], "source": "crt.sh", "error": "crt.sh request timed out (3s limit)"}
    except requests.RequestException as exc:
        return {"subdomains": [], "source": "crt.sh", "error": f"crt.sh request failed: {exc}"}


def collect_dns_recon(
    hostname: str,
    domain: str,
    is_ip: bool = False,
    timeout: float = TIMEOUT_SECONDS,
) -> dict[str, Any]:
    """Collect passive DNS records for ``hostname`` and crt.sh subdomains for ``domain``."""
    if is_ip:
        return {
            "records": {rtype: [] for rtype in RECORD_TYPES},
            "subdomains": [],
            "errors": ["Target is an IP literal; DNS and crt.sh enumeration skipped."],
        }

    records: dict[str, list[str]] = {rtype: [] for rtype in RECORD_TYPES}
    errors: list[str] = []

    with ThreadPoolExecutor(max_workers=min(MAX_WORKERS, len(RECORD_TYPES) + 1)) as pool:
        futures = {pool.submit(_query_single_record_type, hostname, rtype, timeout): rtype for rtype in RECORD_TYPES}
        crt_future = pool.submit(fetch_crtsh_subdomains, domain, timeout)

        for future in as_completed(futures):
            rtype, values, err = future.result()
            records[rtype] = values
            if err:
                errors.append(f"DNS {rtype}: {err}")

        crt_res = crt_future.result()
        if crt_res.get("error"):
            errors.append(str(crt_res["error"]))

    return {
        "records": records,
        "subdomains": crt_res.get("subdomains", []),
        "errors": errors,
    }
