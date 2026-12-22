"""Passive HSTS preload-list membership and Strict-Transport-Security header check.

This module inspects the target's already-fetched Strict-Transport-Security
header and checks public HSTS preload status via hstspreload.org. It never
makes extra requests to the target host and caches list lookups on disk for
24 hours in the scratch area.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import json
import logging
import os
from pathlib import Path
import re
import tempfile
from typing import Any
from urllib.parse import quote

import requests

from scanner import HTTP_TIMEOUT_SECONDS, USER_AGENT, is_ip_address

logger = logging.getLogger(__name__)

HSTS_PRELOAD_API_URL: str = "https://hstspreload.org/api/v2/status"
HSTS_PRELOAD_MIN_MAX_AGE: int = 31_536_000  # 1 year in seconds
HSTS_SHORT_MAX_AGE_THRESHOLD: int = 300
HSTS_PRELOAD_CACHE_TTL_SECONDS: int = 24 * 60 * 60
DEFAULT_CACHE_DIR: Path = Path(tempfile.gettempdir()) / "recon_posture_scanner" / "hsts_preload"


def _resolve_cache_dir(cache_dir: str | Path | None = None) -> Path:
    if cache_dir is not None:
        return Path(cache_dir)
    env_dir = (os.environ.get("HSTS_PRELOAD_CACHE_DIR") or "").strip()
    if env_dir:
        return Path(env_dir)
    return DEFAULT_CACHE_DIR


def _cache_file_path(domain: str, cache_dir: str | Path | None = None) -> Path:
    clean = str(domain or "").strip().lower().rstrip(".")
    safe_prefix = re.sub(r"[^a-z0-9._-]", "_", clean)[:80] or "domain"
    digest = hashlib.sha256(clean.encode("utf-8")).hexdigest()[:16]
    return _resolve_cache_dir(cache_dir) / f"{safe_prefix}_{digest}.json"


def get_cached_hsts_preload(
    domain: str,
    *,
    ttl_seconds: int = HSTS_PRELOAD_CACHE_TTL_SECONDS,
    cache_dir: str | Path | None = None,
) -> dict[str, Any] | None:
    """Return cached hstspreload.org lookup metadata for ``domain`` if within ``ttl_seconds``."""
    clean = str(domain or "").strip().lower().rstrip(".")
    if not clean:
        return None
    path = _cache_file_path(clean, cache_dir=cache_dir)
    try:
        raw_text = path.read_text(encoding="utf-8")
        payload = json.loads(raw_text)
    except (OSError, ValueError, TypeError):
        return None

    if not isinstance(payload, dict) or payload.get("domain") != clean:
        return None

    fetched_at = payload.get("fetched_at")
    if not isinstance(fetched_at, str) or not fetched_at:
        return None

    try:
        fetched_dt = datetime.fromisoformat(fetched_at)
        if fetched_dt.tzinfo is None:
            fetched_dt = fetched_dt.replace(tzinfo=timezone.utc)
        if datetime.now(timezone.utc) - fetched_dt > timedelta(seconds=ttl_seconds):
            return None
    except ValueError:
        return None

    status = payload.get("status")
    if status not in {"preloaded", "pending", "not_preloaded"}:
        return None
    return payload


def set_cached_hsts_preload(
    domain: str,
    *,
    list_status: str,
    raw_api_status: str | None,
    cache_dir: str | Path | None = None,
) -> None:
    """Persist a successful hstspreload.org list lookup result to the scratch cache."""
    clean = str(domain or "").strip().lower().rstrip(".")
    if not clean:
        return
    path = _cache_file_path(clean, cache_dir=cache_dir)
    record = {
        "domain": clean,
        "status": list_status,
        "raw_api_status": raw_api_status,
        "fetched_at": datetime.now(timezone.utc).isoformat(),
    }
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(record), encoding="utf-8")
    except OSError as exc:
        logger.warning("Failed to write HSTS preload cache file %s: %s", path, exc)


def extract_hsts_header_value(http_tls_result: dict[str, Any] | None) -> str | None:
    """Extract the Strict-Transport-Security header value from an ``http_tls`` dict."""
    if not isinstance(http_tls_result, dict):
        return None
    for container_key in ("headers", "security_headers_raw", "security_headers"):
        mapping = http_tls_result.get(container_key)
        if not isinstance(mapping, dict):
            continue
        for k, v in mapping.items():
            if str(k).strip().lower() == "strict-transport-security" and v is not None:
                text = str(v).strip()
                if text:
                    return text
    return None


def parse_hsts_header(header_value: str | None) -> dict[str, Any]:
    """Parse ``Strict-Transport-Security`` directives against preload requirements."""
    if header_value is None or not str(header_value).strip():
        return {
            "present": False,
            "raw": None,
            "max_age": None,
            "max_age_valid": False,
            "include_subdomains": False,
            "preload": False,
            "meets_requirements": False,
            "missing_directives": ["Strict-Transport-Security header"],
        }

    raw = str(header_value).strip()
    max_age: int | None = None
    include_subdomains = False
    preload = False

    for segment in raw.split(";"):
        token = segment.strip()
        if not token:
            continue
        if "=" in token:
            name, val = token.split("=", 1)
            norm_name = name.strip().lower()
            norm_val = val.strip().strip('"').strip("'")
            if norm_name == "max-age" and norm_val.isdigit():
                max_age = int(norm_val)
        else:
            norm_name = token.lower()
            if norm_name == "includesubdomains":
                include_subdomains = True
            elif norm_name == "preload":
                preload = True

    max_age_valid = max_age is not None and max_age >= HSTS_PRELOAD_MIN_MAX_AGE
    missing: list[str] = []
    if not max_age_valid:
        missing.append(f"max-age={HSTS_PRELOAD_MIN_MAX_AGE}")
    if not include_subdomains:
        missing.append("includeSubDomains")
    if not preload:
        missing.append("preload")

    return {
        "present": True,
        "raw": raw,
        "max_age": max_age,
        "max_age_valid": max_age_valid,
        "include_subdomains": include_subdomains,
        "preload": preload,
        "meets_requirements": bool(max_age_valid and include_subdomains and preload),
        "missing_directives": missing,
    }


def format_preload_status_label(list_status: str | None) -> str:
    """Format internal ``list_status`` into human-facing display label."""
    norm = str(list_status or "").strip().lower()
    if norm == "preloaded":
        return "preloaded"
    if norm == "pending":
        return "pending"
    if norm in {"not_preloaded", "not preloaded"}:
        return "not preloaded"
    return "unknown"


def _extract_api_error(payload: dict[str, Any]) -> str | None:
    err = payload.get("error")
    if isinstance(err, str) and err.strip():
        return err.strip()
    if err and not isinstance(err, str):
        return str(err)

    errs = payload.get("errors")
    if isinstance(errs, list) and errs:
        parts = [str(item).strip() for item in errs if item is not None and str(item).strip()]
        if parts:
            return "; ".join(parts)
    elif isinstance(errs, str) and errs.strip():
        return errs.strip()

    return None


def _map_api_status(raw_status: Any) -> str | None:
    norm = str(raw_status or "").strip().lower()
    if norm == "preloaded":
        return "preloaded"
    if norm == "pending":
        return "pending"
    if norm in {"not_preloaded", "unknown"}:
        return "not_preloaded"
    return None


def evaluate_hsts_preload_findings(hsts_result: dict[str, Any] | None) -> list[dict[str, Any]]:
    """Derive deterministic HSTS preload findings from a ``collect_hsts_preload`` result."""
    if not hsts_result or not isinstance(hsts_result, dict):
        return []

    collector_status = str(hsts_result.get("hsts_preload_status") or "").strip().lower()
    if collector_status in {"", "skipped", "skipped_ip"}:
        return []

    domain = str(hsts_result.get("domain") or "target domain")
    header_present = bool(hsts_result.get("header_present"))
    header_raw = hsts_result.get("header_value")
    max_age = hsts_result.get("max_age")
    include_subdomains = bool(hsts_result.get("include_subdomains"))
    preload = bool(hsts_result.get("preload"))
    list_status = str(hsts_result.get("list_status") or "unknown").strip().lower()
    raw_api_status = hsts_result.get("raw_api_status") or list_status
    api_error = hsts_result.get("api_error")

    header_quote = f'"{header_raw}"' if header_raw else "missing"
    findings: list[dict[str, Any]] = []

    if header_present and max_age is not None and int(max_age) < HSTS_SHORT_MAX_AGE_THRESHOLD:
        findings.append(
            {
                "rule_id": "HSTS_SHORT_MAX_AGE",
                "category": "TLS & Transport",
                "severity": "Medium",
                "points_deducted": 5,
                "title": f"HSTS max-age is too short ({int(max_age)}s < {HSTS_SHORT_MAX_AGE_THRESHOLD}s)",
                "evidence": (
                    f"Strict-Transport-Security header {header_quote} specifies max-age={int(max_age)} "
                    f"(under {HSTS_SHORT_MAX_AGE_THRESHOLD} seconds); hstspreload.org status: {raw_api_status}."
                ),
                "remediation": (
                    f"Increase max-age in Strict-Transport-Security from {int(max_age)} to at least "
                    f"{HSTS_PRELOAD_MIN_MAX_AGE} (1 year), and include 'includeSubDomains; preload' "
                    f"if submitting {domain} at hstspreload.org."
                ),
            }
        )

    if collector_status == "unavailable":
        detail = f" ({api_error})" if api_error else ""
        findings.append(
            {
                "rule_id": "HSTS_PRELOAD_UNKNOWN",
                "category": "TLS & Transport",
                "severity": "Info",
                "points_deducted": 0,
                "title": "HSTS preload list status could not be determined",
                "evidence": (
                    f"Strict-Transport-Security header: {header_quote}; "
                    f"hstspreload.org lookup status: unknown{detail}."
                ),
                "remediation": (
                    f"Retry checking {domain} at https://hstspreload.org/?domain={domain} later or "
                    "verify preload eligibility manually."
                ),
            }
        )
        return findings

    if list_status == "pending":
        findings.append(
            {
                "rule_id": "HSTS_PRELOAD_PENDING",
                "category": "TLS & Transport",
                "severity": "Info",
                "points_deducted": 0,
                "title": "Domain HSTS preload submission is pending",
                "evidence": (
                    f"Strict-Transport-Security header: {header_quote}; "
                    f"hstspreload.org status: {raw_api_status} (submitted, not yet included in browser lists)."
                ),
                "remediation": (
                    f"Keep 'max-age>={HSTS_PRELOAD_MIN_MAX_AGE}; includeSubDomains; preload' active on "
                    f"{domain} while preload inclusion completes."
                ),
            }
        )
        return findings

    if list_status == "not_preloaded":
        # Suppress HSTS_NOT_PRELOAD_READY when the header is missing entirely so we do not
        # double-count with TLS_MISSING_HSTS.
        if header_present:
            missing_parts: list[str] = []
            if max_age is None or int(max_age) < HSTS_PRELOAD_MIN_MAX_AGE:
                missing_parts.append(f"max-age={HSTS_PRELOAD_MIN_MAX_AGE}")
            if not include_subdomains:
                missing_parts.append("includeSubDomains")
            if not preload:
                missing_parts.append("preload")

            if missing_parts:
                directive_fix = "; ".join(missing_parts)
                findings.append(
                    {
                        "rule_id": "HSTS_NOT_PRELOAD_READY",
                        "category": "TLS & Transport",
                        "severity": "Low",
                        "points_deducted": 3,
                        "title": "HSTS header does not meet preload requirements",
                        "evidence": (
                            f"Strict-Transport-Security header {header_quote} is missing preload requirements "
                            f"({', '.join(missing_parts)}); hstspreload.org status: {raw_api_status}."
                        ),
                        "remediation": (
                            f"Add {directive_fix} to the header, then submit {domain} at hstspreload.org."
                        ),
                    }
                )

    return findings


def _build_hsts_result(
    *,
    hsts_preload_status: str,
    domain: str,
    list_status: str,
    raw_api_status: str | None,
    api_error: str | None,
    from_cache: bool,
    parsed_header: dict[str, Any],
    notes: list[str] | None = None,
    errors: list[str] | None = None,
) -> dict[str, Any]:
    """Assemble a uniform HSTS preload collector result dictionary."""
    return {
        "hsts_preload_status": hsts_preload_status,
        "domain": domain,
        "list_status": list_status,
        "raw_api_status": raw_api_status,
        "api_error": api_error,
        "from_cache": from_cache,
        "header_present": parsed_header["present"],
        "header_value": parsed_header["raw"],
        "max_age": parsed_header["max_age"],
        "max_age_valid": parsed_header["max_age_valid"],
        "include_subdomains": parsed_header["include_subdomains"],
        "preload": parsed_header["preload"],
        "meets_requirements": parsed_header["meets_requirements"],
        "missing_directives": parsed_header["missing_directives"],
        "notes": notes or [],
        "errors": errors or [],
    }


def collect_hsts_preload(
    domain: str,
    http_tls_result: dict[str, Any] | None = None,
    *,
    is_ip: bool = False,
    timeout: float = HTTP_TIMEOUT_SECONDS,
    skip_hsts_preload: bool = False,
    use_cache: bool = True,
    cache_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Check HSTS preload-list membership via hstspreload.org and validate the HSTS header."""
    clean_domain = str(domain or "").strip().lower().rstrip(".")
    ip_candidate = clean_domain.strip("[]")
    is_ip_target = bool(is_ip or is_ip_address(ip_candidate))

    header_value = extract_hsts_header_value(http_tls_result)
    parsed_header = parse_hsts_header(header_value)

    if skip_hsts_preload:
        return _build_hsts_result(
            hsts_preload_status="skipped",
            domain=clean_domain,
            list_status="unknown",
            raw_api_status=None,
            api_error=None,
            from_cache=False,
            parsed_header=parsed_header,
        )

    if is_ip_target or not clean_domain:
        return _build_hsts_result(
            hsts_preload_status="skipped_ip",
            domain=ip_candidate or clean_domain,
            list_status="unknown",
            raw_api_status=None,
            api_error=None,
            from_cache=False,
            parsed_header=parsed_header,
            notes=["Target is an IP literal; HSTS preload list lookup skipped."],
        )

    if use_cache:
        cached = get_cached_hsts_preload(clean_domain, cache_dir=cache_dir)
        if cached is not None:
            return _build_hsts_result(
                hsts_preload_status="ok",
                domain=clean_domain,
                list_status=cached["status"],
                raw_api_status=cached.get("raw_api_status") or cached["status"],
                api_error=None,
                from_cache=True,
                parsed_header=parsed_header,
            )

    url = f"{HSTS_PRELOAD_API_URL}?domain={quote(clean_domain, safe='')}"
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    req_timeout = timeout if timeout > 0 else HTTP_TIMEOUT_SECONDS
    notes: list[str] = []

    def _unavailable(
        err_msg: str,
        raw_status: str | None = "unknown",
    ) -> dict[str, Any]:
        notes.append(f"HSTS preload: {err_msg}")
        return _build_hsts_result(
            hsts_preload_status="unavailable",
            domain=clean_domain,
            list_status="unknown",
            raw_api_status=raw_status,
            api_error=err_msg,
            from_cache=False,
            parsed_header=parsed_header,
            notes=notes,
        )

    try:
        resp = requests.get(url, headers=headers, timeout=req_timeout)
        if resp.status_code != 200:
            return _unavailable(f"hstspreload.org returned HTTP {resp.status_code}")
        try:
            payload = resp.json()
        except ValueError:
            return _unavailable("hstspreload.org returned non-JSON response")
    except requests.Timeout:
        return _unavailable(f"hstspreload.org request timed out ({req_timeout:g}s limit)")
    except requests.RequestException as exc:
        return _unavailable(f"hstspreload.org request failed: {exc}")

    if not isinstance(payload, dict):
        return _unavailable("hstspreload.org returned unexpected JSON payload")

    api_error = _extract_api_error(payload)
    raw_api_status = payload.get("status")
    mapped_status = _map_api_status(raw_api_status)

    if api_error or mapped_status is None:
        raw_label = str(raw_api_status) if raw_api_status is not None else "unknown"
        return _unavailable(
            api_error or f"unexpected status '{raw_api_status}'",
            raw_status=raw_label,
        )

    raw_status_str = str(raw_api_status).strip().lower()
    if use_cache:
        set_cached_hsts_preload(
            clean_domain,
            list_status=mapped_status,
            raw_api_status=raw_status_str,
            cache_dir=cache_dir,
        )

    return _build_hsts_result(
        hsts_preload_status="ok",
        domain=clean_domain,
        list_status=mapped_status,
        raw_api_status=raw_status_str,
        api_error=None,
        from_cache=False,
        parsed_header=parsed_header,
        notes=notes,
    )
