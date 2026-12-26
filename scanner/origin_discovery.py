"""Passive origin-exposure discovery for CDN/WAF-fronted targets.

Strictly passive & opt-in: this module performs DNS lookups and third-party
index queries only. It never connects to, probes, or passes candidate origin
IPs to active/HTTP/TLS/port/CVE modules.

SecurityTrails DNS History API reference:
https://docs.securitytrails.com/reference/dns-history-by-record-type
- Endpoint: GET https://api.securitytrails.com/v1/history/{hostname}/dns/a
- Auth header: APIKEY: <SECURITYTRAILS_API_KEY> (Accept: application/json)
- Response shape: {"endpoint": str, "type": "a/ipv4", "pages": int,
  "records": [{"first_seen": "YYYY-MM-DD", "last_seen": "YYYY-MM-DD" | null,
  "organizations": [str], "values": [{"ip": str, "ip_count": int}]}]}
- Free tier limits: ~50 requests/month and per-second throttling; exceeding
  quota or rate limits returns HTTP 429 Too Many Requests.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
import ipaddress
import json
import logging
import os
from pathlib import Path
import re
from typing import Any
from urllib.parse import quote

import dns.exception
import dns.resolver
import dns.reversename
import requests

from scanner import (
    DNS_QUERY_LIFETIME,
    DNS_QUERY_TIMEOUT,
    HTTP_TIMEOUT_SECONDS,
    MAX_WORKERS,
    extract_apex_domain,
    is_ip_address,
    is_private_or_reserved_ip,
)
from scanner.caa_check import build_caa_lookup_chain
from scanner.db import get_cached_origin_source, set_cached_origin_source
from scanner.dns_recon import create_public_resolver

logger = logging.getLogger(__name__)

ORIGIN_USER_AGENT: str = "recon-posture-scanner"

CLOUDFLARE_IPV4_URL: str = "https://www.cloudflare.com/ips-v4"
CLOUDFLARE_IPV6_URL: str = "https://www.cloudflare.com/ips-v6"
CLOUDFLARE_CACHE_KEY: str = "__cloudflare__"
CLOUDFLARE_SNAPSHOT_PATH: Path = Path(__file__).resolve().parent / "data" / "cloudflare_ips_snapshot.json"
CLOUDFLARE_SNAPSHOT_DATE: str = "2026-12-26"

_FALLBACK_CLOUDFLARE_IPV4: tuple[str, ...] = (
    "173.245.48.0/20",
    "103.21.244.0/22",
    "103.22.200.0/22",
    "103.31.4.0/22",
    "141.101.64.0/18",
    "108.162.192.0/18",
    "190.93.240.0/20",
    "188.114.96.0/20",
    "197.234.240.0/22",
    "198.41.128.0/17",
    "162.158.0.0/15",
    "104.16.0.0/13",
    "104.24.0.0/14",
    "172.64.0.0/13",
    "131.0.72.0/22",
)
_FALLBACK_CLOUDFLARE_IPV6: tuple[str, ...] = (
    "2400:cb00::/32",
    "2606:4700::/32",
    "2803:f800::/32",
    "2405:b500::/32",
    "2405:8100::/32",
    "2a06:98c0::/29",
    "2c0f:f248::/32",
)

COMMON_UNPROXIED_SUBDOMAINS: tuple[str, ...] = (
    "direct",
    "origin",
    "mail",
    "smtp",
    "ftp",
    "cpanel",
    "webmail",
    "dev",
    "staging",
    "api",
)

HOSTED_MAIL_PROVIDER_SUFFIXES: tuple[str, ...] = (
    "google.com",
    "googlemail.com",
    "smtp.goog",
    "gmail.com",
    "protection.outlook.com",
    "outlook.com",
    "hotmail.com",
    "zoho.com",
    "zoho.eu",
    "zoho.in",
    "zohomail.com",
    "protonmail.ch",
    "proton.ch",
    "messagingengine.com",
    "fastmail.com",
    "mimecast.com",
    "pphosted.com",
    "proofpoint.com",
    "barracudanetworks.com",
    "amazonses.com",
    "sendgrid.net",
    "mailgun.org",
    "emailsrvr.com",
    "migadu.com",
    "yandex.net",
    "yandex.ru",
    "yahoodns.net",
    "icloud.com",
    "mx.cloudflare.net",
    "secureserver.net",
)

SECURITYTRAILS_HISTORY_URL: str = "https://api.securitytrails.com/v1/history/{hostname}/dns/a"
ORIGIN_LOOKUP_CACHE_TTL_HOURS: float = 24.0
ORIGIN_HISTORY_CACHE_TTL_HOURS: float = 7.0 * 24.0
MAX_ORIGIN_DISCOVERY_TOTAL_DEDUCTION: int = 10

UNVERIFIED_CANDIDATE_CAVEAT: str = (
    "unverified candidate. Shared hosting and reused IPs can produce false matches."
)
ORIGIN_REMEDIATION_TEXT: str = (
    "Firewall the origin server to accept traffic only from the CDN's published IP ranges, "
    "enable authenticated origin pulls, remove unproxied DNS records for web hosts, place mail "
    "and auxiliary services on separate IPs, and replace the origin IP if it was exposed."
)

_SPF_IP_MECH_RE = re.compile(r"^[+\-~?]?(ip[46]):(.+)$", re.IGNORECASE)


def _resolve_apex(target: str) -> str:
    clean = str(target or "").strip().lower().rstrip(".")
    stripped = clean.strip("[]")
    if not stripped or is_ip_address(stripped):
        return stripped
    chain = build_caa_lookup_chain(clean)
    if chain:
        return chain[-1]
    return extract_apex_domain(clean)


def _collect_origin_secrets(*explicit_values: str | None) -> list[str]:
    secrets: list[str] = []
    for candidate in (
        *explicit_values,
        os.environ.get("SECURITYTRAILS_API_KEY"),
        os.environ.get("GEMINI_API_KEY"),
        os.environ.get("POSTURE_API_KEY"),
        os.environ.get("NVD_API_KEY"),
        os.environ.get("HIBP_API_KEY"),
        os.environ.get("GITHUB_TOKEN"),
    ):
        val = (candidate or "").strip()
        if val and val not in secrets:
            secrets.append(val)
    return secrets


def _scrub_secrets(text: str, secrets: list[str]) -> str:
    cleaned = str(text or "")
    for secret in secrets:
        if secret and secret in cleaned:
            cleaned = cleaned.replace(secret, "[REDACTED]")
    return cleaned


def _detect_cdn_providers(tech_stack: list[dict[str, Any]] | None) -> list[str]:
    names: list[str] = []
    for item in tech_stack or []:
        if not isinstance(item, dict):
            continue
        cat = str(item.get("category") or "").strip().upper()
        if cat in {"CDN/WAF", "WAF", "CDN"}:
            name = str(item.get("name") or "").strip()
            if name and name not in names:
                names.append(name)
    return names


def _load_bundled_cloudflare_snapshot() -> tuple[list[str], list[str], str]:
    try:
        raw = json.loads(CLOUDFLARE_SNAPSHOT_PATH.read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            v4 = [str(c).strip() for c in (raw.get("ipv4") or []) if str(c or "").strip()]
            v6 = [str(c).strip() for c in (raw.get("ipv6") or []) if str(c or "").strip()]
            snap_date = str(raw.get("snapshot_date") or CLOUDFLARE_SNAPSHOT_DATE)
            if v4 or v6:
                return v4, v6, snap_date
    except (OSError, ValueError, TypeError):
        pass
    return list(_FALLBACK_CLOUDFLARE_IPV4), list(_FALLBACK_CLOUDFLARE_IPV6), CLOUDFLARE_SNAPSHOT_DATE


def _parse_cidr_lines(text: str) -> list[str]:
    cidrs: list[str] = []
    for raw_line in str(text or "").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            net = ipaddress.ip_network(line, strict=False)
            cidrs.append(str(net))
        except ValueError:
            continue
    return cidrs


def _compile_networks(cidr_list: list[str]) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for cidr in cidr_list:
        try:
            nets.append(ipaddress.ip_network(cidr, strict=False))
        except ValueError:
            continue
    return nets


def _fetch_cloudflare_ranges(
    *,
    timeout: float,
    db_path: str | None,
    use_cache: bool,
    secrets: list[str],
) -> tuple[dict[str, Any], list[ipaddress.IPv4Network | ipaddress.IPv6Network]]:
    """Load Cloudflare CIDR ranges from 24h cache, live HTTPS endpoints, or bundled snapshot."""
    if use_cache:
        cached = get_cached_origin_source(
            CLOUDFLARE_CACHE_KEY,
            "cdn_ranges",
            ttl_hours=ORIGIN_LOOKUP_CACHE_TTL_HOURS,
            db_path=db_path,
        )
        if isinstance(cached, dict) and cached.get("status") in {"ok", "fallback_snapshot"}:
            v4 = list(cached.get("ipv4") or [])
            v6 = list(cached.get("ipv6") or [])
            nets = _compile_networks([*v4, *v6])
            if nets:
                return (
                    {
                        "status": str(cached["status"]),
                        "provider": "Cloudflare",
                        "from_cache": True,
                        "snapshot_date": cached.get("snapshot_date"),
                        "v4_count": len(v4),
                        "v6_count": len(v6),
                        "error": cached.get("error"),
                    },
                    nets,
                )

    headers = {"User-Agent": ORIGIN_USER_AGENT, "Accept": "text/plain"}
    try:
        resp_v4 = requests.get(CLOUDFLARE_IPV4_URL, headers=headers, timeout=timeout)
        resp_v6 = requests.get(CLOUDFLARE_IPV6_URL, headers=headers, timeout=timeout)
        if resp_v4.status_code != 200 or resp_v6.status_code != 200:
            raise RuntimeError(
                f"Cloudflare IP list returned HTTP {resp_v4.status_code}/{resp_v6.status_code}"
            )
        v4 = _parse_cidr_lines(getattr(resp_v4, "text", ""))
        v6 = _parse_cidr_lines(getattr(resp_v6, "text", ""))
        if not v4:
            raise ValueError("Cloudflare IPv4 CIDR list was empty")
        nets = _compile_networks([*v4, *v6])
        if use_cache:
            set_cached_origin_source(
                CLOUDFLARE_CACHE_KEY,
                "cdn_ranges",
                {
                    "status": "ok",
                    "ipv4": v4,
                    "ipv6": v6,
                    "snapshot_date": None,
                    "error": None,
                },
                db_path=db_path,
            )
        return (
            {
                "status": "ok",
                "provider": "Cloudflare",
                "from_cache": False,
                "snapshot_date": None,
                "v4_count": len(v4),
                "v6_count": len(v6),
                "error": None,
            },
            nets,
        )
    except Exception as exc:  # noqa: BLE001
        safe_err = _scrub_secrets(f"{type(exc).__name__}: {exc}", secrets)
        logger.warning("Cloudflare CIDR fetch failed; falling back to snapshot: %s", safe_err)
        v4, v6, snap_date = _load_bundled_cloudflare_snapshot()
        nets = _compile_networks([*v4, *v6])
        return (
            {
                "status": "fallback_snapshot",
                "provider": "Cloudflare",
                "from_cache": False,
                "snapshot_date": snap_date,
                "v4_count": len(v4),
                "v6_count": len(v6),
                "error": f"Live Cloudflare range fetch failed ({safe_err}); used bundled snapshot ({snap_date}).",
            },
            nets,
        )


def _ip_in_networks(
    ip_str: str,
    networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network],
) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return any(addr.version == net.version and addr in net for net in networks)


def _normalize_public_ip(
    raw_ip: Any,
    cdn_networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network],
) -> tuple[str | None, bool, bool]:
    """Return ``(canonical_ip_or_none, dropped_private, dropped_cdn)``."""
    text = str(raw_ip or "").strip().strip("[]")
    if "%" in text:
        text = text.split("%", 1)[0]
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        return None, False, False

    canonical = str(addr)
    if is_private_or_reserved_ip(canonical):
        return None, True, False
    if _ip_in_networks(canonical, cdn_networks):
        return None, False, True
    return canonical, False, False


def _resolve_a_and_aaaa(
    hostname: str,
    *,
    dns_timeout: float,
    dns_lifetime: float,
) -> tuple[list[str], bool]:
    """Resolve A and AAAA records via DNS only; return ``(raw_ips, any_dns_error)``."""
    ips: list[str] = []
    had_error = False
    for rtype in ("A", "AAAA"):
        resolver = create_public_resolver(timeout=dns_timeout, lifetime=dns_lifetime)
        try:
            answers = resolver.resolve(hostname, rtype)
            for rdata in answers:
                addr_text = getattr(rdata, "address", None) or rdata.to_text()
                cleaned = str(addr_text).strip()
                if cleaned and cleaned not in ips:
                    ips.append(cleaned)
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
            continue
        except (dns.exception.DNSException, Exception):  # noqa: BLE001
            had_error = True
    return ips, had_error


def _resolve_ptr_name(
    ip_str: str,
    *,
    dns_timeout: float,
    dns_lifetime: float,
) -> str | None:
    """Resolve PTR reverse DNS record through DNS only (never touches the IP)."""
    try:
        rev_name = dns.reversename.from_address(ip_str)
    except Exception:  # noqa: BLE001
        return None

    resolver = create_public_resolver(timeout=dns_timeout, lifetime=dns_lifetime)
    try:
        answers = resolver.resolve(rev_name, "PTR")
        for rdata in answers:
            target = str(getattr(rdata, "target", None) or rdata.to_text()).strip().rstrip(".")
            if target:
                return target
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.exception.DNSException, Exception):  # noqa: BLE001
        return None
    return None


def _is_hosted_mail_host(hostname: str) -> bool:
    clean = str(hostname or "").strip().lower().rstrip(".")
    if not clean:
        return False
    return any(clean == suffix or clean.endswith(f".{suffix}") for suffix in HOSTED_MAIL_PROVIDER_SUFFIXES)


def _extract_mx_hosts(
    email_auth_result: dict[str, Any] | None,
    dns_result: dict[str, Any] | None,
) -> list[str]:
    raw_mx = list((email_auth_result or {}).get("mx_records") or [])
    if not raw_mx:
        raw_mx = list(((dns_result or {}).get("records") or {}).get("MX") or [])

    hosts: list[str] = []
    for entry in raw_mx:
        tokens = str(entry or "").strip().split()
        if not tokens:
            continue
        exchange = tokens[-1].strip().lower().rstrip(".")
        if not exchange or exchange == ".":
            continue
        if exchange not in hosts:
            hosts.append(exchange)
    return hosts


def _extract_spf_ips(
    email_auth_result: dict[str, Any] | None,
    dns_result: dict[str, Any] | None,
) -> list[str]:
    spf_obj = (email_auth_result or {}).get("spf") or {}
    spf_records = list(spf_obj.get("records") or [])
    if not spf_records and spf_obj.get("record"):
        spf_records = [str(spf_obj["record"])]
    if not spf_records:
        raw_txt = list(((dns_result or {}).get("records") or {}).get("TXT") or [])
        spf_records = [t for t in raw_txt if str(t or "").strip().lower().startswith("v=spf1")]

    ips: list[str] = []
    for rec in spf_records:
        for token in str(rec or "").split():
            match = _SPF_IP_MECH_RE.match(token.strip())
            if not match:
                continue
            raw_val = match.group(2).strip()
            try:
                net = ipaddress.ip_network(raw_val, strict=False)
            except ValueError:
                continue
            if net.num_addresses == 1:
                ip_str = str(net.network_address)
                if ip_str not in ips:
                    ips.append(ip_str)
    return ips


def _collect_unproxied_dns(
    apex: str,
    dns_result: dict[str, Any] | None,
    *,
    dns_timeout: float,
    dns_lifetime: float,
    db_path: str | None,
    use_cache: bool,
) -> tuple[dict[str, Any], list[tuple[str, str]]]:
    """Source A: resolve A/AAAA for discovered subdomains and common apex prefixes."""
    if use_cache:
        cached = get_cached_origin_source(
            apex,
            "unproxied_dns",
            ttl_hours=ORIGIN_LOOKUP_CACHE_TTL_HOURS,
            db_path=db_path,
        )
        if isinstance(cached, dict) and cached.get("status") == "ok":
            pairs = [
                (str(item["hostname"]), str(item["ip"]))
                for item in (cached.get("raw_hits") or [])
                if isinstance(item, dict) and item.get("hostname") and item.get("ip")
            ]
            return (
                {
                    "status": "ok",
                    "hosts_checked": int(cached.get("hosts_checked") or 0),
                    "from_cache": True,
                    "dropped_private_count": int(cached.get("dropped_private_count") or 0),
                    "error": None,
                },
                pairs,
            )

    candidate_hosts: list[str] = []
    seen_hosts: set[str] = set()
    for prefix in COMMON_UNPROXIED_SUBDOMAINS:
        host = f"{prefix}.{apex}"
        if host not in seen_hosts:
            seen_hosts.add(host)
            candidate_hosts.append(host)

    for sub in (dns_result or {}).get("subdomains") or []:
        clean_sub = str(sub or "").strip().lower().rstrip(".")
        if clean_sub and clean_sub not in seen_hosts and not is_ip_address(clean_sub):
            seen_hosts.add(clean_sub)
            candidate_hosts.append(clean_sub)

    raw_hits: list[dict[str, str]] = []
    dropped_private = 0
    error_count = 0

    try:
        with ThreadPoolExecutor(max_workers=min(MAX_WORKERS, max(1, len(candidate_hosts)))) as pool:
            futures = {
                pool.submit(
                    _resolve_a_and_aaaa,
                    host,
                    dns_timeout=dns_timeout,
                    dns_lifetime=dns_lifetime,
                ): host
                for host in candidate_hosts
            }
            for fut in as_completed(futures):
                host = futures[fut]
                try:
                    ips, had_err = fut.result()
                except Exception:  # noqa: BLE001
                    error_count += 1
                    continue
                if had_err:
                    error_count += 1
                for raw_ip in ips:
                    canonical, is_priv, _ = _normalize_public_ip(raw_ip, [])
                    if is_priv:
                        dropped_private += 1
                    elif canonical:
                        raw_hits.append({"hostname": host, "ip": canonical})
    except Exception as exc:  # noqa: BLE001
        return (
            {
                "status": "unavailable",
                "hosts_checked": len(candidate_hosts),
                "from_cache": False,
                "dropped_private_count": dropped_private,
                "error": f"Unproxied DNS lookup failed: {type(exc).__name__}: {exc}",
            },
            [],
        )

    if candidate_hosts and error_count == len(candidate_hosts) and not raw_hits:
        return (
            {
                "status": "unavailable",
                "hosts_checked": len(candidate_hosts),
                "from_cache": False,
                "dropped_private_count": dropped_private,
                "error": "Unproxied DNS lookups timed out or failed for all candidate names.",
            },
            [],
        )

    if use_cache:
        set_cached_origin_source(
            apex,
            "unproxied_dns",
            {
                "status": "ok",
                "hosts_checked": len(candidate_hosts),
                "raw_hits": raw_hits,
                "dropped_private_count": dropped_private,
            },
            db_path=db_path,
        )

    pairs = [(item["hostname"], item["ip"]) for item in raw_hits]
    return (
        {
            "status": "ok",
            "hosts_checked": len(candidate_hosts),
            "from_cache": False,
            "dropped_private_count": dropped_private,
            "error": None,
        },
        pairs,
    )


def _collect_mail_infra(
    apex: str,
    email_auth_result: dict[str, Any] | None,
    dns_result: dict[str, Any] | None,
    *,
    dns_timeout: float,
    dns_lifetime: float,
    db_path: str | None,
    use_cache: bool,
) -> tuple[dict[str, Any], list[tuple[str, str]]]:
    """Source B: resolve MX A/AAAA (ignoring hosted mail providers) and extract SPF ip4/ip6."""
    if use_cache:
        cached = get_cached_origin_source(
            apex,
            "mail_infra",
            ttl_hours=ORIGIN_LOOKUP_CACHE_TTL_HOURS,
            db_path=db_path,
        )
        if isinstance(cached, dict) and cached.get("status") == "ok":
            pairs = [
                (str(item["hostname"]), str(item["ip"]))
                for item in (cached.get("raw_hits") or [])
                if isinstance(item, dict) and item.get("hostname") and item.get("ip")
            ]
            return (
                {
                    "status": "ok",
                    "mx_hosts_checked": list(cached.get("mx_hosts_checked") or []),
                    "ignored_hosted_mx": list(cached.get("ignored_hosted_mx") or []),
                    "from_cache": True,
                    "dropped_private_count": int(cached.get("dropped_private_count") or 0),
                    "error": None,
                },
                pairs,
            )

    mx_hosts = _extract_mx_hosts(email_auth_result, dns_result)
    ignored_hosted_mx: list[str] = []
    custom_mx_hosts: list[str] = []
    for host in mx_hosts:
        if _is_hosted_mail_host(host):
            ignored_hosted_mx.append(host)
        else:
            custom_mx_hosts.append(host)

    raw_hits: list[dict[str, str]] = []
    dropped_private = 0
    mx_error_count = 0

    for spf_ip in _extract_spf_ips(email_auth_result, dns_result):
        canonical, is_priv, _ = _normalize_public_ip(spf_ip, [])
        if is_priv:
            dropped_private += 1
        elif canonical:
            raw_hits.append({"hostname": f"spf:{apex}", "ip": canonical})

    if custom_mx_hosts:
        try:
            with ThreadPoolExecutor(max_workers=min(MAX_WORKERS, len(custom_mx_hosts))) as pool:
                futures = {
                    pool.submit(
                        _resolve_a_and_aaaa,
                        mx_host,
                        dns_timeout=dns_timeout,
                        dns_lifetime=dns_lifetime,
                    ): mx_host
                    for mx_host in custom_mx_hosts
                }
                for fut in as_completed(futures):
                    mx_host = futures[fut]
                    try:
                        ips, had_err = fut.result()
                    except Exception:  # noqa: BLE001
                        mx_error_count += 1
                        continue
                    if had_err:
                        mx_error_count += 1
                    for raw_ip in ips:
                        canonical, is_priv, _ = _normalize_public_ip(raw_ip, [])
                        if is_priv:
                            dropped_private += 1
                        elif canonical:
                            raw_hits.append({"hostname": mx_host, "ip": canonical})
        except Exception as exc:  # noqa: BLE001
            return (
                {
                    "status": "unavailable",
                    "mx_hosts_checked": custom_mx_hosts,
                    "ignored_hosted_mx": ignored_hosted_mx,
                    "from_cache": False,
                    "dropped_private_count": dropped_private,
                    "error": f"Mail infrastructure DNS lookup failed: {type(exc).__name__}: {exc}",
                },
                [(item["hostname"], item["ip"]) for item in raw_hits],
            )

    if custom_mx_hosts and mx_error_count == len(custom_mx_hosts) and not raw_hits:
        return (
            {
                "status": "unavailable",
                "mx_hosts_checked": custom_mx_hosts,
                "ignored_hosted_mx": ignored_hosted_mx,
                "from_cache": False,
                "dropped_private_count": dropped_private,
                "error": "MX host A/AAAA lookups failed or timed out.",
            },
            [],
        )

    if use_cache:
        set_cached_origin_source(
            apex,
            "mail_infra",
            {
                "status": "ok",
                "mx_hosts_checked": custom_mx_hosts,
                "ignored_hosted_mx": ignored_hosted_mx,
                "raw_hits": raw_hits,
                "dropped_private_count": dropped_private,
            },
            db_path=db_path,
        )

    pairs = [(item["hostname"], item["ip"]) for item in raw_hits]
    return (
        {
            "status": "ok",
            "mx_hosts_checked": custom_mx_hosts,
            "ignored_hosted_mx": ignored_hosted_mx,
            "from_cache": False,
            "dropped_private_count": dropped_private,
            "error": None,
        },
        pairs,
    )


def _collect_historical_dns(
    apex: str,
    *,
    api_key: str,
    timeout: float,
    db_path: str | None,
    use_cache: bool,
    secrets: list[str],
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Source D: SecurityTrails /v1/history/{hostname}/dns/a lookup."""
    if not api_key:
        return (
            {
                "status": "skipped_no_key",
                "from_cache": False,
                "dropped_private_count": 0,
                "error": None,
            },
            [],
        )

    if use_cache:
        cached = get_cached_origin_source(
            apex,
            "historical_dns",
            ttl_hours=ORIGIN_HISTORY_CACHE_TTL_HOURS,
            db_path=db_path,
        )
        if isinstance(cached, dict) and cached.get("status") == "ok":
            return (
                {
                    "status": "ok",
                    "from_cache": True,
                    "dropped_private_count": int(cached.get("dropped_private_count") or 0),
                    "error": None,
                },
                list(cached.get("raw_records") or []),
            )

    url = SECURITYTRAILS_HISTORY_URL.format(hostname=quote(apex, safe=""))
    headers = {
        "APIKEY": api_key,
        "Accept": "application/json",
        "User-Agent": ORIGIN_USER_AGENT,
    }

    try:
        resp = requests.get(url, headers=headers, timeout=timeout)
        if resp.status_code == 429:
            return (
                {
                    "status": "rate_limited",
                    "from_cache": False,
                    "dropped_private_count": 0,
                    "error": "SecurityTrails DNS history rate limited (HTTP 429).",
                },
                [],
            )
        if resp.status_code != 200:
            raise RuntimeError(f"SecurityTrails returned HTTP {resp.status_code}")

        payload = resp.json()
        if not isinstance(payload, dict):
            raise ValueError("SecurityTrails response was not a JSON object")

        records = payload.get("records") or []
        if not isinstance(records, list):
            raise ValueError("SecurityTrails response records was not a list")

        raw_records: list[dict[str, Any]] = []
        dropped_private = 0
        for rec in records:
            if not isinstance(rec, dict):
                continue
            first_seen = str(rec.get("first_seen")).strip() if rec.get("first_seen") else None
            last_seen = str(rec.get("last_seen")).strip() if rec.get("last_seen") else None
            values = rec.get("values") or []
            if not isinstance(values, list):
                continue
            for val in values:
                if not isinstance(val, dict):
                    continue
                canonical, is_priv, _ = _normalize_public_ip(val.get("ip"), [])
                if is_priv:
                    dropped_private += 1
                elif canonical:
                    raw_records.append(
                        {
                            "hostname": apex,
                            "ip": canonical,
                            "first_seen": first_seen,
                            "last_seen": last_seen,
                        }
                    )

        if use_cache:
            set_cached_origin_source(
                apex,
                "historical_dns",
                {
                    "status": "ok",
                    "raw_records": raw_records,
                    "dropped_private_count": dropped_private,
                },
                db_path=db_path,
            )
        return (
            {
                "status": "ok",
                "from_cache": False,
                "dropped_private_count": dropped_private,
                "error": None,
            },
            raw_records,
        )
    except Exception as exc:  # noqa: BLE001
        safe_err = _scrub_secrets(f"{type(exc).__name__}: {exc}", secrets)
        logger.warning("SecurityTrails historical DNS failed for %s: %s", apex, safe_err)
        return (
            {
                "status": "unavailable",
                "from_cache": False,
                "dropped_private_count": 0,
                "error": f"SecurityTrails historical DNS unavailable: {safe_err}",
            },
            [],
        )


def _lookup_ptr_for_candidates(
    apex: str,
    candidate_ips: list[str],
    *,
    dns_timeout: float,
    dns_lifetime: float,
    db_path: str | None,
    use_cache: bool,
) -> dict[str, str | None]:
    if not candidate_ips:
        return {}

    cached_ptrs: dict[str, str | None] = {}
    if use_cache:
        cached = get_cached_origin_source(
            apex,
            "ptr_names",
            ttl_hours=ORIGIN_LOOKUP_CACHE_TTL_HOURS,
            db_path=db_path,
        )
        if isinstance(cached, dict) and isinstance(cached.get("ptrs"), dict):
            cached_ptrs = {str(k): v for k, v in cached["ptrs"].items()}

    missing = [ip for ip in candidate_ips if ip not in cached_ptrs]
    if missing:
        with ThreadPoolExecutor(max_workers=min(MAX_WORKERS, len(missing))) as pool:
            futures = {
                pool.submit(
                    _resolve_ptr_name,
                    ip,
                    dns_timeout=dns_timeout,
                    dns_lifetime=dns_lifetime,
                ): ip
                for ip in missing
            }
            for fut in as_completed(futures):
                ip = futures[fut]
                try:
                    cached_ptrs[ip] = fut.result()
                except Exception:  # noqa: BLE001
                    cached_ptrs[ip] = None

        if use_cache:
            set_cached_origin_source(
                apex,
                "ptr_names",
                {"ptrs": cached_ptrs},
                db_path=db_path,
            )

    return {ip: cached_ptrs.get(ip) for ip in candidate_ips}


def _merge_dates(existing_first: str | None, existing_last: str | None, new_first: str | None, new_last: str | None) -> tuple[str | None, str | None]:
    first_vals = [d for d in (existing_first, new_first) if d]
    merged_first = min(first_vals) if first_vals else None
    last_vals = [d for d in (existing_last, new_last) if d]
    merged_last = max(last_vals) if last_vals else None
    return merged_first, merged_last


def _disabled_result(
    status: str,
    *,
    domain: str = "",
    apex_domain: str = "",
    cdn_provider: str | None = None,
    notes: list[str] | None = None,
) -> dict[str, Any]:
    return {
        "origin_discovery_status": status,
        "domain": domain,
        "apex_domain": apex_domain,
        "cdn_provider": cdn_provider,
        "dropped_private_count": 0,
        "sources": {
            "unproxied_dns": {"status": status},
            "mail_infra": {"status": status},
            "cdn_ranges": {"status": status, "provider": cdn_provider},
            "historical_dns": {"status": status},
        },
        "candidates": [],
        "caveat": UNVERIFIED_CANDIDATE_CAVEAT,
        "notes": notes or [],
        "errors": [],
    }


def collect_origin_discovery(
    hostname: str,
    apex_domain: str | None = None,
    is_ip: bool = False,
    tech_stack: list[dict[str, Any]] | None = None,
    dns_result: dict[str, Any] | None = None,
    email_auth_result: dict[str, Any] | None = None,
    origin_discovery: bool = True,
    timeout: float = HTTP_TIMEOUT_SECONDS,
    dns_timeout: float = DNS_QUERY_TIMEOUT,
    dns_lifetime: float = DNS_QUERY_LIFETIME,
    db_path: str | None = None,
    use_cache: bool = True,
) -> dict[str, Any]:
    """Run passive origin-exposure discovery for CDN-fronted domains (never connects to IPs)."""
    clean_host = str(hostname or "").strip().lower().rstrip(".")
    ip_check = clean_host.strip("[]")
    is_ip_target = bool(is_ip or is_ip_address(ip_check))
    apex = ip_check if is_ip_target else _resolve_apex(apex_domain or clean_host)
    resolved_db = str(db_path) if db_path is not None else None

    if not origin_discovery:
        return _disabled_result(
            "not_run",
            domain=clean_host,
            apex_domain=apex,
        )

    if is_ip_target:
        return _disabled_result(
            "skipped_ip",
            domain=ip_check,
            apex_domain=ip_check,
            notes=["Origin exposure discovery skipped: target is an IP literal."],
        )

    cdn_providers = _detect_cdn_providers(tech_stack)
    if not cdn_providers:
        return _disabled_result(
            "not_applicable",
            domain=clean_host,
            apex_domain=apex,
            notes=["Origin exposure discovery not applicable: no CDN/WAF detected."],
        )

    is_cloudflare = any(name.lower() == "cloudflare" for name in cdn_providers)
    if not is_cloudflare:
        provider_label = cdn_providers[0]
        return _disabled_result(
            "cdn_ranges_unavailable",
            domain=clean_host,
            apex_domain=apex,
            cdn_provider=provider_label,
            notes=[
                f"Origin exposure discovery skipped range filtering: CDN '{provider_label}' "
                "IP ranges are unavailable (only Cloudflare ranges are supported)."
            ],
        )

    st_api_key = (os.environ.get("SECURITYTRAILS_API_KEY") or "").strip()
    secrets = _collect_origin_secrets(st_api_key)

    cdn_meta, cdn_networks = _fetch_cloudflare_ranges(
        timeout=timeout,
        db_path=resolved_db,
        use_cache=use_cache,
        secrets=secrets,
    )
    src_a_meta, src_a_pairs = _collect_unproxied_dns(
        apex,
        dns_result,
        dns_timeout=dns_timeout,
        dns_lifetime=dns_lifetime,
        db_path=resolved_db,
        use_cache=use_cache,
    )
    src_b_meta, src_b_pairs = _collect_mail_infra(
        apex,
        email_auth_result,
        dns_result,
        dns_timeout=dns_timeout,
        dns_lifetime=dns_lifetime,
        db_path=resolved_db,
        use_cache=use_cache,
    )
    src_d_meta, src_d_records = _collect_historical_dns(
        apex,
        api_key=st_api_key,
        timeout=timeout,
        db_path=resolved_db,
        use_cache=use_cache,
        secrets=secrets,
    )

    dropped_private_total = (
        int(src_a_meta.get("dropped_private_count") or 0)
        + int(src_b_meta.get("dropped_private_count") or 0)
        + int(src_d_meta.get("dropped_private_count") or 0)
    )

    by_ip: dict[str, dict[str, Any]] = {}

    def _add_hit(
        raw_ip: str,
        source_name: str,
        hit_host: str,
        first_seen: str | None = None,
        last_seen: str | None = None,
    ) -> None:
        nonlocal dropped_private_total
        canonical, is_priv, is_cdn = _normalize_public_ip(raw_ip, cdn_networks)
        if is_priv:
            dropped_private_total += 1
            return
        if is_cdn or canonical is None:
            return
        entry = by_ip.setdefault(
            canonical,
            {
                "ip": canonical,
                "sources": set(),
                "hostnames": set(),
                "first_seen": None,
                "last_seen": None,
                "has_historical": False,
            },
        )
        entry["sources"].add(source_name)
        if hit_host:
            entry["hostnames"].add(hit_host)
        if source_name == "historical_dns":
            entry["has_historical"] = True
            entry["first_seen"], entry["last_seen"] = _merge_dates(
                entry["first_seen"],
                entry["last_seen"],
                first_seen,
                last_seen,
            )

    for host, ip_val in src_a_pairs:
        _add_hit(ip_val, "unproxied_dns", host)
    for host, ip_val in src_b_pairs:
        _add_hit(ip_val, "mail_infra", host)
    for rec in src_d_records:
        _add_hit(
            rec["ip"],
            "historical_dns",
            rec.get("hostname") or apex,
            first_seen=rec.get("first_seen"),
            last_seen=rec.get("last_seen"),
        )

    candidate_ips = sorted(by_ip.keys())
    ptr_map = _lookup_ptr_for_candidates(
        apex,
        candidate_ips,
        dns_timeout=dns_timeout,
        dns_lifetime=dns_lifetime,
        db_path=resolved_db,
        use_cache=use_cache,
    )

    candidates: list[dict[str, Any]] = []
    for ip_val in candidate_ips:
        raw = by_ip[ip_val]
        sources_list = sorted(raw["sources"])
        confidence = "corroborated" if len(sources_list) >= 2 else "single_source"
        candidates.append(
            {
                "ip": ip_val,
                "confidence": confidence,
                "sources": sources_list,
                "hostnames": sorted(raw["hostnames"]),
                "first_seen": raw["first_seen"],
                "last_seen": raw["last_seen"],
                "ptr": ptr_map.get(ip_val),
                "verified": False,
            }
        )

    candidates.sort(key=lambda c: (0 if c["confidence"] == "corroborated" else 1, c["ip"]))

    notes: list[str] = []
    errors: list[str] = []
    if dropped_private_total > 0:
        notes.append(
            f"Origin exposure discovery dropped {dropped_private_total} private, loopback, "
            "link-local, or reserved IP address(es)."
        )
    if cdn_meta.get("error"):
        notes.append(str(cdn_meta["error"]))
    for src_meta in (src_a_meta, src_b_meta, src_d_meta):
        if src_meta.get("error"):
            errors.append(str(src_meta["error"]))

    all_src_statuses = [
        src_a_meta["status"],
        src_b_meta["status"],
        cdn_meta["status"],
        src_d_meta["status"],
    ]
    if all(st == "ok" for st in all_src_statuses):
        overall_status = "ok"
    elif any(st == "ok" for st in (src_a_meta["status"], src_b_meta["status"], src_d_meta["status"])):
        overall_status = "partial"
    else:
        overall_status = "unavailable"

    return {
        "origin_discovery_status": overall_status,
        "domain": clean_host,
        "apex_domain": apex,
        "cdn_provider": "Cloudflare",
        "dropped_private_count": dropped_private_total,
        "sources": {
            "unproxied_dns": {k: v for k, v in src_a_meta.items() if k != "dropped_private_count"},
            "mail_infra": {k: v for k, v in src_b_meta.items() if k != "dropped_private_count"},
            "cdn_ranges": cdn_meta,
            "historical_dns": {k: v for k, v in src_d_meta.items() if k != "dropped_private_count"},
        },
        "candidates": candidates,
        "caveat": UNVERIFIED_CANDIDATE_CAVEAT,
        "notes": notes,
        "errors": errors,
    }


def evaluate_origin_exposure_findings(origin_result: dict[str, Any] | None) -> list[dict[str, Any]]:
    """Derive deterministic origin-exposure findings from ``collect_origin_discovery`` output."""
    if not origin_result or not isinstance(origin_result, dict):
        return []

    overall_status = str(origin_result.get("origin_discovery_status") or "").strip().lower()
    if overall_status in {"", "not_run", "skipped", "skipped_ip"}:
        return []

    apex = str(origin_result.get("apex_domain") or origin_result.get("domain") or "target domain")
    if overall_status == "not_applicable":
        return [
            {
                "rule_id": "ORIGIN_NOT_APPLICABLE",
                "category": "Origin Exposure",
                "severity": "Info",
                "points_deducted": 0,
                "title": "Origin exposure discovery not applicable (no CDN/WAF detected)",
                "evidence": (
                    f"No CDN or WAF was fingerprinted for {apex}; origin exposure discovery "
                    "applies only to CDN-fronted targets."
                ),
                "remediation": "No origin-hiding action required when no CDN/WAF proxy is used.",
            }
        ]

    findings: list[dict[str, Any]] = []
    sources_meta = origin_result.get("sources") or {}

    if overall_status != "cdn_ranges_unavailable":
        candidates = [c for c in (origin_result.get("candidates") or []) if isinstance(c, dict)]
        for cand in candidates:
            ip = str(cand.get("ip") or "").strip()
            if not ip:
                continue
            src_list = [str(s) for s in (cand.get("sources") or []) if s]
            hostnames = [str(h) for h in (cand.get("hostnames") or []) if h]
            confidence = str(cand.get("confidence") or "single_source").strip().lower()
            first_seen = cand.get("first_seen")
            last_seen = cand.get("last_seen")
            ptr = cand.get("ptr")

            if confidence == "corroborated" or len(src_list) >= 2:
                rule_id = "ORIGIN_IP_EXPOSED"
                severity = "Medium"
                points = 5
                title = f"Possible origin IP exposure (corroborated): {ip}"
            elif src_list == ["historical_dns"]:
                rule_id = "ORIGIN_IP_HISTORICAL"
                severity = "Low"
                points = 2
                title = f"Possible historical origin IP in DNS history: {ip}"
            else:
                rule_id = "ORIGIN_IP_POSSIBLE"
                severity = "Low"
                points = 2
                title = f"Possible non-CDN origin IP candidate: {ip}"

            hosts_text = ", ".join(hostnames) if hostnames else apex
            src_text = ", ".join(src_list) if src_list else "unknown"
            seen_text = (
                f"first_seen={first_seen or 'unknown'}, last_seen={last_seen or 'present/unknown'}"
                if (first_seen or last_seen or "historical_dns" in src_list)
                else "first_seen/last_seen=N/A (current DNS)"
            )
            ptr_text = f"; PTR={ptr}" if ptr else ""

            findings.append(
                {
                    "rule_id": rule_id,
                    "category": "Origin Exposure",
                    "severity": severity,
                    "points_deducted": points,
                    "title": title,
                    "evidence": (
                        f"Candidate IP {ip} observed for hostname(s) [{hosts_text}] via source(s) "
                        f"[{src_text}] ({seen_text}{ptr_text}). "
                        f"Note: {UNVERIFIED_CANDIDATE_CAVEAT}"
                    ),
                    "remediation": ORIGIN_REMEDIATION_TEXT,
                }
            )

    incomplete_parts: list[str] = []
    for key, label in (
        ("unproxied_dns", "Unproxied DNS"),
        ("mail_infra", "Mail infrastructure"),
        ("cdn_ranges", "CDN range filter"),
        ("historical_dns", "Historical DNS"),
    ):
        meta = sources_meta.get(key)
        st = str((meta or {}).get("status") or "").strip().lower() if isinstance(meta, dict) else ""
        if st in {
            "skipped_no_key",
            "skipped",
            "rate_limited",
            "unavailable",
            "cdn_ranges_unavailable",
            "fallback_snapshot",
        }:
            incomplete_parts.append(f"{label}: {st}")

    if incomplete_parts:
        findings.append(
            {
                "rule_id": "ORIGIN_DISCOVERY_INCOMPLETE",
                "category": "Origin Exposure",
                "severity": "Info",
                "points_deducted": 0,
                "title": "Origin exposure discovery incomplete",
                "evidence": (
                    f"One or more origin discovery sources were skipped or unavailable for {apex} "
                    f"({'; '.join(incomplete_parts)})."
                ),
                "remediation": (
                    "Configure optional SECURITYTRAILS_API_KEY in .env for DNS history and retry when "
                    "upstream services are available; note that CDN range filtering applies to Cloudflare."
                ),
            }
        )

    return findings
