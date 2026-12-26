"""Passive breach and leak exposure collector (HIBP & GitHub Code Search).

Strictly passive: queries public third-party indexes using the target's
registrable (apex) domain and never contacts the target host, never downloads
or displays matched file contents, never requests GitHub text-match snippets,
and never stores or displays HIBP email aliases.
"""

from __future__ import annotations

from datetime import date, datetime, timezone
from email.utils import parsedate_to_datetime
import logging
import os
from pathlib import Path
import time
from typing import Any
from urllib.parse import quote

import requests

from scanner import HTTP_TIMEOUT_SECONDS, extract_apex_domain, is_ip_address
from scanner.caa_check import build_caa_lookup_chain
from scanner.db import get_cached_breach_source, set_cached_breach_source

logger = logging.getLogger(__name__)

BREACH_LEAK_USER_AGENT: str = "recon-posture-scanner"
HIBP_BREACHES_URL: str = "https://haveibeenpwned.com/api/v3/breaches"
HIBP_DOMAIN_URL: str = "https://haveibeenpwned.com/api/v3/breacheddomain"
GITHUB_CODE_SEARCH_URL: str = "https://api.github.com/search/code"

GITHUB_INDICATOR_TERMS: tuple[str, ...] = (
    "password",
    "api_key",
    "secret",
    "filename:.env",
)
GITHUB_MIN_QUERY_INTERVAL_SECONDS: float = 7.0
MAX_RETRY_AFTER_SECONDS: float = 10.0

HIBP_CACHE_TTL_HOURS: float = 24.0
GITHUB_CACHE_TTL_HOURS: float = 6.0
RECENT_BREACH_YEARS: int = 3
MAX_BREACH_LEAK_TOTAL_DEDUCTION: int = 15

HIBP_ATTRIBUTION: str = "Source: Have I Been Pwned (CC BY 4.0)"

_REMEDIATION_TEXT: str = (
    "Rotate any exposed credentials or API keys immediately, remove secrets from repository "
    "history, enable automated secret scanning, and force a password reset for affected accounts "
    "where a breach is confirmed."
)


def resolve_registrable_domain(domain: str) -> str:
    """Resolve the registrable (apex) domain reusing caa_check's public-suffix helper."""
    clean = str(domain or "").strip().lower().rstrip(".")
    stripped = clean.strip("[]")
    if not stripped or is_ip_address(stripped):
        return stripped
    chain = build_caa_lookup_chain(clean)
    if chain:
        return chain[-1]
    return extract_apex_domain(clean)


def _collect_breach_secrets(*explicit_values: str | None) -> list[str]:
    secrets: list[str] = []
    for candidate in (
        *explicit_values,
        os.environ.get("HIBP_API_KEY"),
        os.environ.get("GITHUB_TOKEN"),
        os.environ.get("GEMINI_API_KEY"),
        os.environ.get("POSTURE_API_KEY"),
        os.environ.get("NVD_API_KEY"),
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


def _parse_retry_after(headers: Any) -> float | None:
    """Return Retry-After delay in seconds when <= MAX_RETRY_AFTER_SECONDS, else None."""
    if not headers or not hasattr(headers, "items"):
        return None
    raw_val: Any = None
    for k, v in headers.items():
        if str(k).strip().lower() == "retry-after":
            raw_val = v
            break
    if raw_val is None:
        return None

    text = str(raw_val).strip()
    if not text:
        return None

    try:
        seconds = float(text)
        if 0.0 <= seconds <= MAX_RETRY_AFTER_SECONDS:
            return seconds
        return None
    except ValueError:
        pass

    try:
        dt = parsedate_to_datetime(text)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        delta = (dt - datetime.now(timezone.utc)).total_seconds()
        if 0.0 <= delta <= MAX_RETRY_AFTER_SECONDS:
            return delta
    except (TypeError, ValueError):
        return None
    return None


def _get_with_single_retry_after(
    url: str,
    *,
    headers: dict[str, str],
    timeout: float,
    params: dict[str, str] | None = None,
) -> requests.Response:
    """Execute GET and honour Retry-After once on HTTP 429 when <= 10 seconds."""
    kwargs: dict[str, Any] = {"headers": headers, "timeout": timeout}
    if params is not None:
        kwargs["params"] = params

    resp = requests.get(url, **kwargs)
    if resp.status_code == 429:
        retry_delay = _parse_retry_after(getattr(resp, "headers", None))
        if retry_delay is not None:
            if retry_delay > 0:
                time.sleep(retry_delay)
            resp = requests.get(url, **kwargs)
    return resp


def _query_hibp_catalogue(
    apex: str,
    *,
    timeout: float,
    db_path: str | None,
    use_cache: bool,
    secrets: list[str],
) -> dict[str, Any]:
    """Source A: HIBP public breach catalogue for ``apex`` (no API key required)."""
    if use_cache:
        cached = get_cached_breach_source(
            apex,
            "hibp_catalogue",
            ttl_hours=HIBP_CACHE_TTL_HOURS,
            db_path=db_path,
        )
        if isinstance(cached, dict) and cached.get("status") == "ok":
            return {
                "status": "ok",
                "breaches": list(cached.get("breaches") or []),
                "from_cache": True,
                "error": None,
            }

    url = f"{HIBP_BREACHES_URL}?domain={quote(apex, safe='')}"
    headers = {
        "User-Agent": BREACH_LEAK_USER_AGENT,
        "Accept": "application/json",
    }

    try:
        resp = _get_with_single_retry_after(url, headers=headers, timeout=timeout)
        if resp.status_code == 429:
            return {
                "status": "rate_limited",
                "breaches": [],
                "from_cache": False,
                "error": "HIBP breach catalogue rate limited (HTTP 429).",
            }
        if resp.status_code == 404:
            breaches: list[dict[str, Any]] = []
        elif resp.status_code != 200:
            raise RuntimeError(f"HIBP breach catalogue returned HTTP {resp.status_code}")
        else:
            payload = resp.json()
            if not isinstance(payload, list):
                raise ValueError("HIBP breach catalogue response was not a JSON list")
            breaches = []
            for entry in payload:
                if not isinstance(entry, dict):
                    continue
                raw_classes = entry.get("DataClasses")
                data_classes = (
                    [str(c).strip() for c in raw_classes if str(c or "").strip()]
                    if isinstance(raw_classes, list)
                    else []
                )
                try:
                    pwn_count = int(entry.get("PwnCount") or 0)
                except (TypeError, ValueError):
                    pwn_count = 0
                breaches.append(
                    {
                        "Name": str(entry.get("Name") or "").strip(),
                        "BreachDate": str(entry.get("BreachDate") or "").strip(),
                        "PwnCount": pwn_count,
                        "DataClasses": data_classes,
                        "IsVerified": bool(entry.get("IsVerified", False)),
                    }
                )

        if use_cache:
            set_cached_breach_source(
                apex,
                "hibp_catalogue",
                {"status": "ok", "breaches": breaches},
                db_path=db_path,
            )
        return {
            "status": "ok",
            "breaches": breaches,
            "from_cache": False,
            "error": None,
        }
    except Exception as exc:  # noqa: BLE001
        safe_err = _scrub_secrets(f"{type(exc).__name__}: {exc}", secrets)
        logger.warning("HIBP breach catalogue lookup failed for %s: %s", apex, safe_err)
        return {
            "status": "unavailable",
            "breaches": [],
            "from_cache": False,
            "error": f"HIBP breach catalogue unavailable: {safe_err}",
        }


def _query_hibp_domain(
    apex: str,
    *,
    api_key: str,
    timeout: float,
    db_path: str | None,
    use_cache: bool,
    secrets: list[str],
) -> dict[str, Any]:
    """Source B: HIBP breacheddomain search (requires HIBP_API_KEY); discards aliases."""
    if not api_key:
        return {
            "status": "skipped_no_key",
            "alias_count": 0,
            "breach_names": [],
            "from_cache": False,
            "error": None,
        }

    if use_cache:
        cached = get_cached_breach_source(
            apex,
            "hibp_domain",
            ttl_hours=HIBP_CACHE_TTL_HOURS,
            db_path=db_path,
        )
        if isinstance(cached, dict) and cached.get("status") == "ok":
            return {
                "status": "ok",
                "alias_count": int(cached.get("alias_count") or 0),
                "breach_names": list(cached.get("breach_names") or []),
                "from_cache": True,
                "error": None,
            }

    url = f"{HIBP_DOMAIN_URL}/{quote(apex, safe='')}"
    headers = {
        "hibp-api-key": api_key,
        "User-Agent": BREACH_LEAK_USER_AGENT,
        "Accept": "application/json",
    }

    try:
        resp = _get_with_single_retry_after(url, headers=headers, timeout=timeout)
        if resp.status_code == 429:
            return {
                "status": "rate_limited",
                "alias_count": 0,
                "breach_names": [],
                "from_cache": False,
                "error": "HIBP domain search rate limited (HTTP 429).",
            }
        if resp.status_code == 403:
            return {
                "status": "not_verified",
                "alias_count": 0,
                "breach_names": [],
                "from_cache": False,
                "error": None,
            }
        if resp.status_code == 404:
            alias_count = 0
            breach_names: list[str] = []
        elif resp.status_code != 200:
            raise RuntimeError(f"HIBP domain search returned HTTP {resp.status_code}")
        else:
            payload = resp.json()
            if not isinstance(payload, dict):
                raise ValueError("HIBP domain search response was not a JSON object")
            # Record ONLY count and unique breach names; discard alias keys immediately.
            alias_count = len(payload)
            breach_set: set[str] = set()
            for breach_list in payload.values():
                if isinstance(breach_list, list):
                    for name in breach_list:
                        clean_name = str(name or "").strip()
                        if clean_name:
                            breach_set.add(clean_name)
            breach_names = sorted(breach_set)
            del payload

        if use_cache:
            set_cached_breach_source(
                apex,
                "hibp_domain",
                {
                    "status": "ok",
                    "alias_count": alias_count,
                    "breach_names": breach_names,
                },
                db_path=db_path,
            )
        return {
            "status": "ok",
            "alias_count": alias_count,
            "breach_names": breach_names,
            "from_cache": False,
            "error": None,
        }
    except Exception as exc:  # noqa: BLE001
        safe_err = _scrub_secrets(f"{type(exc).__name__}: {exc}", secrets)
        logger.warning("HIBP domain search failed for %s: %s", apex, safe_err)
        return {
            "status": "unavailable",
            "alias_count": 0,
            "breach_names": [],
            "from_cache": False,
            "error": f"HIBP domain search unavailable: {safe_err}",
        }


def _query_github_code_search(
    apex: str,
    *,
    github_token: str,
    timeout: float,
    db_path: str | None,
    use_cache: bool,
    min_interval: float,
    secrets: list[str],
) -> dict[str, Any]:
    """Source C: GitHub code search (requires GITHUB_TOKEN); metadata only, >=7s spacing."""
    if not github_token:
        return {
            "status": "skipped_no_token",
            "queries_run": 0,
            "total_hits": 0,
            "candidates": [],
            "from_cache": False,
            "error": None,
        }

    if use_cache:
        cached = get_cached_breach_source(
            apex,
            "github_code",
            ttl_hours=GITHUB_CACHE_TTL_HOURS,
            db_path=db_path,
        )
        if isinstance(cached, dict) and cached.get("status") == "ok":
            cached_candidates = list(cached.get("candidates") or [])
            return {
                "status": "ok",
                "queries_run": int(cached.get("queries_run") or 0),
                "total_hits": int(cached.get("total_hits") or len(cached_candidates)),
                "candidates": cached_candidates,
                "from_cache": True,
                "error": None,
            }

    headers = {
        "Authorization": f"Bearer {github_token}",
        # Explicitly never request text-match snippets.
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": BREACH_LEAK_USER_AGENT,
    }

    seen_candidates: set[tuple[str, str, str]] = set()
    candidates: list[dict[str, str]] = []
    queries_run = 0
    last_request_at: float | None = None
    rate_limited = False
    error_msg: str | None = None

    for term in GITHUB_INDICATOR_TERMS:
        if last_request_at is not None and min_interval > 0:
            elapsed = time.monotonic() - last_request_at
            if elapsed < min_interval:
                time.sleep(min_interval - elapsed)

        query = f'"{apex}" {term}'
        try:
            last_request_at = time.monotonic()
            queries_run += 1
            resp = requests.get(
                GITHUB_CODE_SEARCH_URL,
                params={"q": query},
                headers=headers,
                timeout=timeout,
            )

            if resp.status_code in {403, 429}:
                retry_delay = _parse_retry_after(getattr(resp, "headers", None))
                if retry_delay is not None:
                    if retry_delay > 0:
                        time.sleep(retry_delay)
                    last_request_at = time.monotonic()
                    resp = requests.get(
                        GITHUB_CODE_SEARCH_URL,
                        params={"q": query},
                        headers=headers,
                        timeout=timeout,
                    )

            if resp.status_code in {403, 429}:
                rate_limited = True
                error_msg = f"GitHub code search rate limited (HTTP {resp.status_code})."
                break

            if resp.status_code != 200:
                raise RuntimeError(f"GitHub code search returned HTTP {resp.status_code}")

            payload = resp.json()
            if not isinstance(payload, dict):
                raise ValueError("GitHub code search response was not a JSON object")

            items = payload.get("items") or []
            if not isinstance(items, list):
                raise ValueError("GitHub code search items was not a list")

            for item in items:
                if not isinstance(item, dict):
                    continue
                repo_obj = item.get("repository")
                repo_full = (
                    str(repo_obj.get("full_name") or "").strip()
                    if isinstance(repo_obj, dict)
                    else ""
                )
                file_path = str(item.get("path") or "").strip()
                html_url = str(item.get("html_url") or "").strip()
                if not (repo_full or file_path or html_url):
                    continue
                dedupe_key = (repo_full, file_path, html_url)
                if dedupe_key in seen_candidates:
                    continue
                seen_candidates.add(dedupe_key)
                candidates.append(
                    {
                        "repository": repo_full,
                        "path": file_path,
                        "html_url": html_url,
                    }
                )
        except Exception as exc:  # noqa: BLE001
            safe_err = _scrub_secrets(f"{type(exc).__name__}: {exc}", secrets)
            logger.warning("GitHub code search failed for %s (%s): %s", apex, term, safe_err)
            error_msg = f"GitHub code search unavailable: {safe_err}"
            break

    if rate_limited:
        status = "rate_limited"
    elif error_msg is not None:
        status = "unavailable"
    else:
        status = "ok"
        if use_cache:
            set_cached_breach_source(
                apex,
                "github_code",
                {
                    "status": "ok",
                    "queries_run": queries_run,
                    "total_hits": len(candidates),
                    "candidates": candidates,
                },
                db_path=db_path,
            )

    return {
        "status": status,
        "queries_run": queries_run,
        "total_hits": len(candidates),
        "candidates": candidates,
        "from_cache": False,
        "error": error_msg,
    }


def collect_breach_leak(
    domain: str,
    is_ip: bool = False,
    timeout: float = HTTP_TIMEOUT_SECONDS,
    skip_breach_check: bool = False,
    db_path: str | None = None,
    use_cache: bool = True,
    github_min_interval: float = GITHUB_MIN_QUERY_INTERVAL_SECONDS,
) -> dict[str, Any]:
    """Run passive breach and leak exposure checks (HIBP catalogue, HIBP domain, GitHub code search)."""
    clean_target = str(domain or "").strip().lower().rstrip(".")
    ip_check_target = clean_target.strip("[]")
    is_ip_target = bool(is_ip or is_ip_address(ip_check_target))
    apex = ip_check_target if is_ip_target else resolve_registrable_domain(clean_target)
    resolved_db = str(db_path) if db_path is not None else None

    if skip_breach_check:
        return {
            "breach_leak_status": "skipped",
            "domain": clean_target,
            "apex_domain": apex,
            "attribution": HIBP_ATTRIBUTION,
            "hibp_catalogue": {
                "status": "skipped",
                "breaches": [],
                "from_cache": False,
                "error": None,
            },
            "hibp_domain": {
                "status": "skipped",
                "alias_count": 0,
                "breach_names": [],
                "from_cache": False,
                "error": None,
            },
            "github_code": {
                "status": "skipped",
                "queries_run": 0,
                "total_hits": 0,
                "candidates": [],
                "from_cache": False,
                "error": None,
            },
            "notes": [],
            "errors": [],
        }

    if is_ip_target:
        note = "Breach & leak check skipped: target is an IP literal."
        return {
            "breach_leak_status": "skipped_ip",
            "domain": ip_check_target,
            "apex_domain": ip_check_target,
            "attribution": HIBP_ATTRIBUTION,
            "hibp_catalogue": {
                "status": "skipped_ip",
                "breaches": [],
                "from_cache": False,
                "error": None,
            },
            "hibp_domain": {
                "status": "skipped_ip",
                "alias_count": 0,
                "breach_names": [],
                "from_cache": False,
                "error": None,
            },
            "github_code": {
                "status": "skipped_ip",
                "queries_run": 0,
                "total_hits": 0,
                "candidates": [],
                "from_cache": False,
                "error": None,
            },
            "notes": [note],
            "errors": [],
        }

    hibp_api_key = (os.environ.get("HIBP_API_KEY") or "").strip()
    github_token = (os.environ.get("GITHUB_TOKEN") or "").strip()
    secrets = _collect_breach_secrets(hibp_api_key, github_token)

    hibp_catalogue = _query_hibp_catalogue(
        apex,
        timeout=timeout,
        db_path=resolved_db,
        use_cache=use_cache,
        secrets=secrets,
    )
    hibp_domain = _query_hibp_domain(
        apex,
        api_key=hibp_api_key,
        timeout=timeout,
        db_path=resolved_db,
        use_cache=use_cache,
        secrets=secrets,
    )
    github_code = _query_github_code_search(
        apex,
        github_token=github_token,
        timeout=timeout,
        db_path=resolved_db,
        use_cache=use_cache,
        min_interval=github_min_interval,
        secrets=secrets,
    )

    notes: list[str] = []
    errors: list[str] = []

    if hibp_domain["status"] == "not_verified":
        notes.append(
            f"HIBP domain search: '{apex}' is not verified for this HIBP API key (HTTP 403)."
        )
    for src in (hibp_catalogue, hibp_domain, github_code):
        if src.get("error"):
            errors.append(str(src["error"]))

    statuses = [
        hibp_catalogue["status"],
        hibp_domain["status"],
        github_code["status"],
    ]
    if all(st == "ok" for st in statuses):
        overall_status = "ok"
    elif any(st == "ok" for st in statuses):
        overall_status = "partial"
    elif all(st in {"unavailable", "rate_limited", "skipped_no_key", "skipped_no_token"} for st in statuses):
        if hibp_catalogue["status"] == "rate_limited":
            overall_status = "rate_limited"
        else:
            overall_status = "unavailable"
    else:
        overall_status = "partial"

    return {
        "breach_leak_status": overall_status,
        "domain": clean_target,
        "apex_domain": apex,
        "attribution": HIBP_ATTRIBUTION,
        "hibp_catalogue": hibp_catalogue,
        "hibp_domain": hibp_domain,
        "github_code": github_code,
        "notes": notes,
        "errors": errors,
    }


def _parse_breach_date(raw_date: Any) -> date | None:
    text = str(raw_date or "").strip()
    if not text:
        return None
    try:
        return date.fromisoformat(text[:10])
    except ValueError:
        return None


def _three_years_ago(reference: date) -> date:
    try:
        return reference.replace(year=reference.year - RECENT_BREACH_YEARS)
    except ValueError:
        # Handle Feb 29 on leap years.
        return reference.replace(year=reference.year - RECENT_BREACH_YEARS, day=28)


def evaluate_breach_leak_findings(
    breach_result: dict[str, Any] | None,
    *,
    today: date | None = None,
) -> list[dict[str, Any]]:
    """Derive deterministic breach & leak exposure findings within a -15 point module cap."""
    if not breach_result or not isinstance(breach_result, dict):
        return []

    overall_status = str(breach_result.get("breach_leak_status") or "").strip().lower()
    if overall_status in {"", "skipped", "skipped_ip"}:
        return []

    apex = str(breach_result.get("apex_domain") or breach_result.get("domain") or "target domain")
    ref_date = today or datetime.now(timezone.utc).date()
    cutoff_date = _three_years_ago(ref_date)

    hibp_cat = breach_result.get("hibp_catalogue") or {}
    hibp_dom = breach_result.get("hibp_domain") or {}
    gh_code = breach_result.get("github_code") or {}

    findings: list[dict[str, Any]] = []

    # Source A: HIBP breach catalogue
    breaches = hibp_cat.get("breaches") or []
    recent_breaches: list[dict[str, Any]] = []
    old_breaches: list[dict[str, Any]] = []
    for entry in breaches:
        if not isinstance(entry, dict):
            continue
        parsed_date = _parse_breach_date(entry.get("BreachDate"))
        if parsed_date is not None and parsed_date >= cutoff_date:
            recent_breaches.append(entry)
        else:
            old_breaches.append(entry)

    def _format_breach_item(entry: dict[str, Any]) -> str:
        name = str(entry.get("Name") or "Unknown")
        bdate = str(entry.get("BreachDate") or "unknown date")
        dclasses = entry.get("DataClasses") or []
        dc_text = ", ".join(str(c) for c in dclasses) if dclasses else "unspecified data classes"
        return f"{name} ({bdate}; data classes: {dc_text})"

    if recent_breaches:
        summary = "; ".join(_format_breach_item(item) for item in recent_breaches)
        findings.append(
            {
                "rule_id": "BREACH_DOMAIN_RECENT",
                "category": "Breach & Leak Exposure",
                "severity": "Medium",
                "points_deducted": 5,
                "title": f"Possible exposure in recent HIBP domain breach ({len(recent_breaches)} breach(es))",
                "evidence": (
                    f"HIBP breach catalogue lists {len(recent_breaches)} breach(es) within the last "
                    f"{RECENT_BREACH_YEARS} years for {apex}: {summary}. "
                    "This check is a passive heuristic indicating possible exposure and should be "
                    f"verified by a human. {HIBP_ATTRIBUTION}."
                ),
                "remediation": _REMEDIATION_TEXT,
            }
        )

    if old_breaches:
        summary = "; ".join(_format_breach_item(item) for item in old_breaches)
        findings.append(
            {
                "rule_id": "BREACH_DOMAIN_OLD",
                "category": "Breach & Leak Exposure",
                "severity": "Low",
                "points_deducted": 2,
                "title": f"Possible exposure in historical HIBP domain breach ({len(old_breaches)} breach(es))",
                "evidence": (
                    f"HIBP breach catalogue lists {len(old_breaches)} breach(es) older than "
                    f"{RECENT_BREACH_YEARS} years for {apex}: {summary}. "
                    "This check is a passive heuristic indicating possible exposure and should be "
                    f"verified by a human. {HIBP_ATTRIBUTION}."
                ),
                "remediation": _REMEDIATION_TEXT,
            }
        )

    # Source B: HIBP domain search (alias count + breach names only)
    alias_count = int(hibp_dom.get("alias_count") or 0)
    dom_breach_names = [str(n) for n in (hibp_dom.get("breach_names") or []) if str(n or "").strip()]
    if alias_count > 0:
        breaches_label = ", ".join(dom_breach_names) if dom_breach_names else "unspecified breaches"
        findings.append(
            {
                "rule_id": "BREACH_ACCOUNTS_EXPOSED",
                "category": "Breach & Leak Exposure",
                "severity": "Medium",
                "points_deducted": 5,
                "title": f"Possible exposure of {alias_count} domain account alias(es) in HIBP",
                "evidence": (
                    f"HIBP domain search reported {alias_count} affected alias(es) for {apex} "
                    f"across breach(es): {breaches_label}. Alias addresses are not stored or displayed. "
                    "This check is a passive heuristic indicating possible exposure and should be "
                    f"verified by a human. {HIBP_ATTRIBUTION}."
                ),
                "remediation": _REMEDIATION_TEXT,
            }
        )

    # Source C: GitHub code search
    candidates = [c for c in (gh_code.get("candidates") or []) if isinstance(c, dict)]
    hit_count = max(int(gh_code.get("total_hits") or 0), len(candidates))
    if hit_count > 0 and candidates:
        preview = ", ".join(
            f"{c.get('repository', '')}/{c.get('path', '')}".strip("/")
            for c in candidates[:5]
        )
        findings.append(
            {
                "rule_id": "LEAK_CODE_SEARCH_CANDIDATES",
                "category": "Breach & Leak Exposure",
                "severity": "Low",
                "points_deducted": 3,
                "title": f"Possible secret exposure in public GitHub code search ({hit_count} hit(s))",
                "evidence": (
                    f"GitHub code search returned {hit_count} candidate hit(s) matching {apex} "
                    f"and credential terms (showing up to 5): {preview}. "
                    "This check is a passive heuristic indicating possible exposure and should be "
                    "verified by a human."
                ),
                "remediation": _REMEDIATION_TEXT,
            }
        )

    # Incomplete source check
    incomplete_reasons: list[str] = []
    source_labels = (
        ("HIBP breach catalogue", str(hibp_cat.get("status") or "unknown").strip().lower()),
        ("HIBP domain search", str(hibp_dom.get("status") or "unknown").strip().lower()),
        ("GitHub code search", str(gh_code.get("status") or "unknown").strip().lower()),
    )
    for label, st in source_labels:
        if st == "not_verified" or st.startswith("skipped") or st in {"unavailable", "rate_limited"}:
            incomplete_reasons.append(f"{label}: {st}")

    if incomplete_reasons:
        findings.append(
            {
                "rule_id": "BREACH_CHECK_INCOMPLETE",
                "category": "Breach & Leak Exposure",
                "severity": "Info",
                "points_deducted": 0,
                "title": "Breach & leak exposure check incomplete",
                "evidence": (
                    "One or more passive breach/leak sources could not be fully evaluated for "
                    f"{apex} ({'; '.join(incomplete_reasons)}). "
                    "This check is a passive heuristic and should be verified by a human."
                ),
                "remediation": (
                    "Configure optional HIBP_API_KEY (for verified domains) and GITHUB_TOKEN in .env "
                    "and re-run when rate limits clear for complete coverage."
                ),
            }
        )

    return findings
