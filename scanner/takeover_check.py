"""Passive subdomain takeover detection on previously enumerated crt.sh subdomains.

Detection only: this module performs passive DNS CNAME/address lookups and read-only
HTTP GET requests against subdomains already discovered via crt.sh. It never brute-forces
or guesses subdomains, never creates third-party accounts or claims resources, and never
executes exploitation payloads.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
import logging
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
    is_private_or_reserved_ip,
)
from scanner.dns_recon import create_public_resolver

logger = logging.getLogger(__name__)

_MAX_BODY_BYTES: int = 65_536

# Curated fingerprint database modeled on the community-maintained can-i-take-over-xyz
# reference list. Only explicit suffix matches from this table are evaluated.
_TAKEOVER_FINGERPRINTS: list[dict[str, str]] = [
    {
        "service": "GitHub Pages",
        "cname_suffix": "github.io",
        "signature": "There isn't a GitHub Pages site here",
    },
    {
        "service": "Heroku",
        "cname_suffix": "herokuapp.com",
        "signature": "no such app",
    },
    {
        "service": "AWS S3",
        "cname_suffix": "s3.amazonaws.com",
        "signature": "NoSuchBucket",
    },
    {
        "service": "Shopify",
        "cname_suffix": "myshopify.com",
        "signature": "Sorry, this shop is currently unavailable",
    },
    {
        "service": "Fastly",
        "cname_suffix": "fastly.net",
        "signature": "Fastly error: unknown domain",
    },
    {
        "service": "Tumblr",
        "cname_suffix": "tumblr.com",
        "signature": "Whatever you were looking for doesn't currently exist at this address",
    },
    {
        "service": "WordPress.com",
        "cname_suffix": "wordpress.com",
        "signature": "Do you want to register",
    },
    {
        "service": "Ghost",
        "cname_suffix": "ghost.io",
        "signature": "The thing you were looking for is no longer here",
    },
    {
        "service": "Surge.sh",
        "cname_suffix": "surge.sh",
        "signature": "project not found",
    },
    {
        "service": "Bitbucket",
        "cname_suffix": "bitbucket.io",
        "signature": "Repository not found",
    },
    {
        "service": "Pantheon",
        "cname_suffix": "pantheonsite.io",
        "signature": "404 error unknown site",
    },
    {
        "service": "Zendesk",
        "cname_suffix": "zendesk.com",
        "signature": "Help Center Closed",
    },
    {
        "service": "Webflow",
        "cname_suffix": "proxy-ssl.webflow.com",
        "signature": "The page you are looking for doesn't exist or has been moved",
    },
    {
        "service": "Readme.io",
        "cname_suffix": "readme.io",
        "signature": "Project doesnt exist... yet!",
    },
    {
        "service": "Help Scout",
        "cname_suffix": "helpscoutdocs.com",
        "signature": "No settings were found for this company",
    },
    {
        "service": "UserVoice",
        "cname_suffix": "uservoice.com",
        "signature": "This UserVoice subdomain is currently available",
    },
    {
        "service": "LaunchRock",
        "cname_suffix": "launchrock.com",
        "signature": "It looks like you may have taken a wrong turn somewhere",
    },
    {
        "service": "HatenaBlog",
        "cname_suffix": "hatenablog.com",
        "signature": "404 Blog is not found",
    },
    {
        "service": "Azure App Service",
        "cname_suffix": "azurewebsites.net",
        "signature": "404 Web Site not found",
    },
    {
        "service": "Intercom",
        "cname_suffix": "custom.intercom.help",
        "signature": "Uh oh. That page doesn't exist.",
    },
]

_TAKEOVER_FINGERPRINTS_SORTED: tuple[dict[str, str], ...] = tuple(
    sorted(_TAKEOVER_FINGERPRINTS, key=lambda item: len(item["cname_suffix"]), reverse=True)
)


def match_takeover_fingerprint(cname_target: str) -> dict[str, str] | None:
    """Return the curated takeover fingerprint matching ``cname_target``, or None."""
    normalized = str(cname_target or "").strip().lower().rstrip(".")
    if not normalized:
        return None
    for entry in _TAKEOVER_FINGERPRINTS_SORTED:
        suffix = entry["cname_suffix"].lower().rstrip(".")
        if normalized == suffix or normalized.endswith(f".{suffix}"):
            return entry
    return None


def _did_enumeration_fail(
    dns_errors: list[str] | None,
    enumeration_failed: bool | None = None,
) -> bool:
    if enumeration_failed is True:
        return True
    if enumeration_failed is False:
        return False
    for err in dns_errors or []:
        lower = str(err or "").lower()
        if "crt.sh" in lower and "skipped" not in lower:
            return True
        if "enumeration failed" in lower:
            return True
    return False


def _normalize_subdomains(subdomains: list[str] | None) -> list[str]:
    unique: set[str] = set()
    for raw in subdomains or []:
        candidate = str(raw or "").strip().lower().rstrip(".")
        if candidate.startswith("*."):
            candidate = candidate[2:]
        if not candidate or any(ch.isspace() for ch in candidate) or "/" in candidate or "@" in candidate:
            continue
        unique.add(candidate)
    return sorted(unique)


def _resolve_cname(resolver: dns.resolver.Resolver, subdomain: str) -> str | None:
    try:
        answers = resolver.resolve(subdomain, "CNAME")
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
        return None
    for rdata in answers:
        target = rdata.to_text().strip().lower().rstrip(".")
        if target:
            return target
    return None


def _resolve_target_nxdomain_or_ips(
    resolver: dns.resolver.Resolver,
    cname_target: str,
) -> tuple[bool, list[str]]:
    resolved_ips: list[str] = []
    try:
        a_answers = resolver.resolve(cname_target, "A")
        for rdata in a_answers:
            ip = rdata.to_text().strip()
            if ip:
                resolved_ips.append(ip)
        return False, resolved_ips
    except dns.resolver.NXDOMAIN:
        return True, []
    except dns.resolver.NoAnswer:
        pass

    try:
        aaaa_answers = resolver.resolve(cname_target, "AAAA")
        for rdata in aaaa_answers:
            ip = rdata.to_text().strip()
            if ip:
                resolved_ips.append(ip)
        return False, resolved_ips
    except dns.resolver.NXDOMAIN:
        return True, []
    except dns.resolver.NoAnswer:
        return False, []


def _read_bounded_body(resp: Any, max_bytes: int = _MAX_BODY_BYTES) -> str:
    iter_fn = getattr(resp, "iter_content", None)
    if callable(iter_fn):
        chunks: list[bytes] = []
        read_len = 0
        for chunk in iter_fn(chunk_size=8192):
            if not chunk:
                continue
            if isinstance(chunk, str):
                chunk = chunk.encode("utf-8", errors="replace")
            rem = max_bytes - read_len
            if rem <= 0:
                break
            chunks.append(chunk[:rem])
            read_len += len(chunks[-1])
        close_fn = getattr(resp, "close", None)
        if callable(close_fn):
            close_fn()
        if chunks:
            encoding = getattr(resp, "encoding", None) or "utf-8"
            return b"".join(chunks).decode(encoding, errors="replace")

    raw_text = getattr(resp, "text", None)
    if isinstance(raw_text, str):
        return raw_text[:max_bytes]
    return ""


def _fetch_subdomain_http(subdomain: str, timeout: float) -> tuple[int | None, str, str]:
    headers = {"User-Agent": USER_AGENT}
    https_url = f"https://{subdomain}/"
    try:
        resp = requests.get(
            https_url,
            headers=headers,
            timeout=timeout,
            allow_redirects=False,
            stream=True,
            verify=True,
        )
        body = _read_bounded_body(resp)
        status = getattr(resp, "status_code", None)
        final_url = str(getattr(resp, "url", None) or https_url)
        return status, final_url, body
    except (requests.exceptions.SSLError, requests.exceptions.ConnectionError):
        # Unclaimed SaaS endpoints often lack a valid custom-domain TLS certificate or port 443;
        # fall back to plain HTTP with redirects disabled to avoid redirect loops or SSRF.
        http_url = f"http://{subdomain}/"
        resp = requests.get(
            http_url,
            headers=headers,
            timeout=timeout,
            allow_redirects=False,
            stream=True,
        )
        body = _read_bounded_body(resp)
        status = getattr(resp, "status_code", None)
        final_url = str(getattr(resp, "url", None) or http_url)
        return status, final_url, body


def _check_single_subdomain(
    subdomain: str,
    *,
    dns_timeout: float,
    dns_lifetime: float,
    http_timeout: float,
    allow_private: bool,
) -> dict[str, Any]:
    """Evaluate a single subdomain for two-signal dangling CNAME takeover indicators."""
    try:
        resolver = create_public_resolver(timeout=dns_timeout, lifetime=dns_lifetime)
        cname_target = _resolve_cname(resolver, subdomain)
        if not cname_target:
            return {"subdomain": subdomain, "status": "no_cname", "candidate": None, "error": None}

        fingerprint = match_takeover_fingerprint(cname_target)
        if fingerprint is None:
            return {
                "subdomain": subdomain,
                "status": "unmatched_cname",
                "candidate": None,
                "error": None,
            }

        nxdomain, resolved_ips = _resolve_target_nxdomain_or_ips(resolver, cname_target)
        if nxdomain:
            return {
                "subdomain": subdomain,
                "status": "candidate",
                "candidate": {
                    "subdomain": subdomain,
                    "cname": cname_target,
                    "service": fingerprint["service"],
                    "cname_suffix": fingerprint["cname_suffix"],
                    "signature": fingerprint["signature"],
                    "signal": "nxdomain",
                    "nxdomain": True,
                    "http_status": None,
                    "matched_url": None,
                },
                "error": None,
            }

        if not allow_private:
            for ip in resolved_ips:
                if is_private_or_reserved_ip(ip):
                    return {
                        "subdomain": subdomain,
                        "status": "error",
                        "candidate": None,
                        "error": (
                            f"Takeover check skipped HTTP probe for {subdomain}: "
                            f"CNAME {cname_target} resolved to private/reserved IP {ip}."
                        ),
                    }

        http_status, final_url, body = _fetch_subdomain_http(subdomain, timeout=http_timeout)
        signature = fingerprint["signature"]
        if signature and signature.lower() in body.lower():
            return {
                "subdomain": subdomain,
                "status": "candidate",
                "candidate": {
                    "subdomain": subdomain,
                    "cname": cname_target,
                    "service": fingerprint["service"],
                    "cname_suffix": fingerprint["cname_suffix"],
                    "signature": signature,
                    "signal": "http_fingerprint",
                    "nxdomain": False,
                    "http_status": http_status,
                    "matched_url": final_url,
                },
                "error": None,
            }

        return {"subdomain": subdomain, "status": "ok", "candidate": None, "error": None}
    except Exception as exc:  # noqa: BLE001 - isolate per-subdomain DNS/HTTP timeouts and errors
        logger.warning("Subdomain takeover check failed for %s: %s: %s", subdomain, type(exc).__name__, exc)
        return {
            "subdomain": subdomain,
            "status": "error",
            "candidate": None,
            "error": f"Takeover check for {subdomain} failed: {type(exc).__name__}: {exc}",
        }


def check_subdomain_takeovers(
    subdomains: list[str] | None,
    dns_errors: list[str] | None = None,
    *,
    is_ip: bool = False,
    skip_takeover_check: bool = False,
    enumeration_failed: bool | None = None,
    dns_timeout: float = DNS_QUERY_TIMEOUT,
    dns_lifetime: float = DNS_QUERY_LIFETIME,
    http_timeout: float = HTTP_TIMEOUT_SECONDS,
    allow_private: bool = False,
    max_workers: int = MAX_WORKERS,
) -> dict[str, Any]:
    """Passively inspect discovered crt.sh subdomains for dangling CNAME takeover signals."""
    if skip_takeover_check:
        return {
            "takeover_check_status": "skipped",
            "checked_count": 0,
            "candidates": [],
            "notes": [],
            "errors": [],
        }

    if is_ip:
        return {
            "takeover_check_status": "skipped_no_subdomains",
            "checked_count": 0,
            "candidates": [],
            "notes": [],
            "errors": [],
        }

    clean_subdomains = _normalize_subdomains(subdomains)
    if not clean_subdomains:
        if _did_enumeration_fail(dns_errors, enumeration_failed=enumeration_failed):
            return {
                "takeover_check_status": "skipped_enumeration_failed",
                "checked_count": 0,
                "candidates": [],
                "notes": [
                    "Subdomain takeover check skipped: crt.sh subdomain enumeration failed, "
                    "so 0 takeover candidates does not indicate a clean posture."
                ],
                "errors": [],
            }
        return {
            "takeover_check_status": "skipped_no_subdomains",
            "checked_count": 0,
            "candidates": [],
            "notes": [],
            "errors": [],
        }

    bounded_workers = max(1, min(int(max_workers), MAX_WORKERS, len(clean_subdomains)))
    candidates: list[dict[str, Any]] = []
    errors: list[str] = []
    notes: list[str] = []
    failed_count = 0

    with ThreadPoolExecutor(max_workers=bounded_workers) as pool:
        futures = {
            pool.submit(
                _check_single_subdomain,
                sub,
                dns_timeout=dns_timeout,
                dns_lifetime=dns_lifetime,
                http_timeout=http_timeout,
                allow_private=allow_private,
            ): sub
            for sub in clean_subdomains
        }
        for future in as_completed(futures):
            sub = futures[future]
            try:
                outcome = future.result()
            except Exception as exc:  # noqa: BLE001
                failed_count += 1
                errors.append(f"Takeover check for {sub} failed: {type(exc).__name__}: {exc}")
                continue

            if outcome.get("error"):
                failed_count += 1
                errors.append(str(outcome["error"]))
            elif outcome.get("candidate") is not None:
                candidates.append(outcome["candidate"])

    candidates.sort(key=lambda item: item["subdomain"])
    errors.sort()

    total_checked = len(clean_subdomains)
    if failed_count == 0:
        status = "ok"
    elif failed_count < total_checked:
        status = "partial"
        notes.append(
            f"Subdomain takeover check: {failed_count} of {total_checked} subdomain(s) "
            "failed or timed out; remaining subdomains were still evaluated."
        )
    else:
        status = "unavailable"
        notes.append(
            "Subdomain takeover check unavailable: all subdomain CNAME/HTTP probes failed or timed out."
        )

    return {
        "takeover_check_status": status,
        "checked_count": total_checked,
        "candidates": candidates,
        "notes": notes,
        "errors": errors,
    }
