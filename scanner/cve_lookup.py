"""Passive CVE/NVD cross-referencing for detected technology stack entries."""

from __future__ import annotations

from collections import deque
import logging
import os
import re
import threading
import time
from typing import Any

import requests

from scanner import NVD_TIMEOUT_SECONDS, USER_AGENT
from scanner.db import get_cached_cves, set_cached_cves

logger = logging.getLogger(__name__)

NVD_API_URL: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_PUBLIC_RATE_LIMIT: int = 5
NVD_API_KEY_RATE_LIMIT: int = 50
NVD_RATE_WINDOW_SECONDS: float = 30.0
CVE_CACHE_TTL_DAYS: int = 7
MAX_CVES_PER_TECH: int = 5
NVD_USER_AGENT: str = f"{USER_AGENT} (nvd-cpe-lookup)"

# Explicit mapping from scanner.tech_fingerprint names to verified NVD CPE 2.3 (vendor, product) pairs.
# Cloud/SaaS CDN entries without versioned CPE software packages are intentionally omitted.
_CPE_PRODUCT_MAP: dict[str, tuple[str, str]] = {
    "Nginx": ("nginx", "nginx"),
    "Apache": ("apache", "http_server"),
    "Microsoft IIS": ("microsoft", "internet_information_services"),
    "LiteSpeed": ("litespeedtech", "litespeed_web_server"),
    "Caddy": ("caddyserver", "caddy"),
    "OpenResty": ("openresty", "openresty"),
    "Envoy": ("envoyproxy", "envoy"),
    "Gunicorn": ("gunicorn", "gunicorn"),
    "Uvicorn": ("encode", "uvicorn"),
    "PHP": ("php", "php"),
    "ASP.NET": ("microsoft", "asp.net"),
    "Express": ("expressjs", "express"),
    "Next.js": ("vercel", "next.js"),
    "Nuxt.js": ("nuxt", "nuxt"),
    "Laravel": ("laravel", "laravel"),
    "WordPress": ("wordpress", "wordpress"),
    "Drupal": ("drupal", "drupal"),
    "Joomla": ("joomla", "joomla\\!"),
    "Ghost": ("ghost", "ghost"),
    "Hugo": ("gohugo", "hugo"),
    "Angular": ("angular", "angular"),
    "AngularJS": ("angularjs", "angular.js"),
    "React": ("facebook", "react"),
    "Vue.js": ("vuejs", "vue"),
    "jQuery": ("jquery", "jquery"),
    "Bootstrap": ("getbootstrap", "bootstrap"),
    "Tailwind CSS": ("tailwindcss", "tailwindcss"),
}
_CPE_PRODUCT_MAP_LOWER: dict[str, tuple[str, str]] = {
    name.lower(): pair for name, pair in _CPE_PRODUCT_MAP.items()
}

_VERSION_SPLIT_RE = re.compile(r"^v?(\d+(?:\.\d+)*)(.*)$", re.IGNORECASE)
_PRERELEASE_TOKEN_RE = re.compile(r"(\d+|[a-zA-Z]+)")
_PRERELEASE_WORDS = {"a", "alpha", "b", "beta", "dev", "pre", "preview", "rc"}
_POSTRELEASE_WORDS = {"p", "pl", "post", "rev", "sp"}
_CPE_SPLIT_RE = re.compile(r"(?<!\\):")


class NvdRateLimiter:
    """Thread-safe rolling-window throttle enforcing NVD API request rate limits."""

    def __init__(
        self,
        max_requests: int = NVD_PUBLIC_RATE_LIMIT,
        window_seconds: float = NVD_RATE_WINDOW_SECONDS,
    ) -> None:
        self.max_requests = max(1, int(max_requests))
        self.window_seconds = max(0.0, float(window_seconds))
        self._timestamps: deque[float] = deque()
        self._lock = threading.Lock()

    def acquire(self) -> None:
        """Block until a request slot is available inside the rolling rate window."""
        while True:
            sleep_for = 0.0
            with self._lock:
                now = time.monotonic()
                cutoff = now - self.window_seconds
                while self._timestamps and self._timestamps[0] <= cutoff:
                    self._timestamps.popleft()
                if len(self._timestamps) < self.max_requests:
                    self._timestamps.append(now)
                    return
                sleep_for = (self._timestamps[0] + self.window_seconds) - now
            if sleep_for > 0:
                time.sleep(sleep_for)
            else:
                time.sleep(0.01)


def resolve_cpe_product(tech_name: str) -> tuple[str, str] | None:
    """Look up an explicit NVD CPE ``(vendor, product)`` pair without guessing."""
    cleaned = str(tech_name or "").strip()
    if not cleaned:
        return None
    if cleaned in _CPE_PRODUCT_MAP:
        return _CPE_PRODUCT_MAP[cleaned]
    return _CPE_PRODUCT_MAP_LOWER.get(cleaned.lower())


def build_cpe_name(vendor: str, product: str, version: str) -> str:
    """Construct a CPE 2.3 application string for NVD ``virtualMatchString`` queries."""
    clean_ver = str(version).strip()
    return f"cpe:2.3:a:{vendor}:{product}:{clean_ver}:*:*:*:*:*:*:*"


def _parse_version(version_str: str | None) -> tuple[tuple[int, ...], int, tuple[tuple[int, Any], ...]] | None:
    if not version_str:
        return None
    text = str(version_str).strip()
    if not text or text in {"*", "-"}:
        return None
    text = text.split("+", 1)[0].strip()
    match = _VERSION_SPLIT_RE.match(text)
    if not match:
        return None

    nums = [int(part) for part in match.group(1).split(".")]
    while len(nums) > 1 and nums[-1] == 0:
        nums.pop()

    raw_suffix = match.group(2).strip()
    if not raw_suffix:
        return tuple(nums), 1, ()

    has_dash = raw_suffix.startswith("-")
    stripped_suffix = raw_suffix.lstrip("-_.")
    if not stripped_suffix:
        return tuple(nums), 1, ()

    tokens: list[tuple[int, Any]] = []
    first_word = ""
    for tok in _PRERELEASE_TOKEN_RE.findall(stripped_suffix):
        if tok.isdigit():
            tokens.append((0, int(tok)))
        else:
            lower = tok.lower()
            if not first_word:
                first_word = lower
            tokens.append((1, lower))

    if first_word in _PRERELEASE_WORDS:
        stage = 0
    elif first_word in _POSTRELEASE_WORDS:
        stage = 2
    elif has_dash:
        stage = 0
    else:
        stage = 2
    return tuple(nums), stage, tuple(tokens)


def compare_versions(v1: str, v2: str) -> int | None:
    """Compare two version strings numerically; return -1, 0, 1, or None if unparseable."""
    p1 = _parse_version(v1)
    p2 = _parse_version(v2)
    if p1 is None or p2 is None:
        return None

    n1, s1, t1 = p1
    n2, s2, t2 = p2
    max_len = max(len(n1), len(n2))
    padded1 = n1 + (0,) * (max_len - len(n1))
    padded2 = n2 + (0,) * (max_len - len(n2))

    if padded1 < padded2:
        return -1
    if padded1 > padded2:
        return 1
    if s1 < s2:
        return -1
    if s1 > s2:
        return 1
    if t1 < t2:
        return -1
    if t1 > t2:
        return 1
    return 0


def _extract_cpe_version_for_product(criteria: str, vendor: str, product: str) -> str | None:
    parts = _CPE_SPLIT_RE.split(criteria or "")
    if len(parts) < 6 or parts[0] != "cpe" or parts[1] != "2.3":
        return None
    crit_vendor = parts[3].replace("\\", "").lower()
    crit_product = parts[4].replace("\\", "").lower()
    if crit_vendor != vendor.replace("\\", "").lower():
        return None
    if crit_product != product.replace("\\", "").lower():
        return None
    return parts[5]


def _cpe_match_covers_version(
    cpe_match: dict[str, Any],
    vendor: str,
    product: str,
    detected_version: str,
) -> bool:
    if cpe_match.get("vulnerable") is False:
        return False

    criteria = str(cpe_match.get("criteria") or "")
    cpe_version = _extract_cpe_version_for_product(criteria, vendor, product)
    if cpe_version is None:
        return False

    start_inc = cpe_match.get("versionStartIncluding")
    start_exc = cpe_match.get("versionStartExcluding")
    end_inc = cpe_match.get("versionEndIncluding")
    end_exc = cpe_match.get("versionEndExcluding")
    has_bounds = any(bound is not None for bound in (start_inc, start_exc, end_inc, end_exc))

    if has_bounds:
        if start_inc is not None:
            cmp_val = compare_versions(detected_version, str(start_inc))
            if cmp_val is None or cmp_val < 0:
                return False
        if start_exc is not None:
            cmp_val = compare_versions(detected_version, str(start_exc))
            if cmp_val is None or cmp_val <= 0:
                return False
        if end_inc is not None:
            cmp_val = compare_versions(detected_version, str(end_inc))
            if cmp_val is None or cmp_val > 0:
                return False
        if end_exc is not None:
            cmp_val = compare_versions(detected_version, str(end_exc))
            if cmp_val is None or cmp_val >= 0:
                return False
        return True

    if cpe_version == "*":
        return True
    if cpe_version in {"-", ""}:
        return False

    cmp_exact = compare_versions(detected_version, cpe_version)
    return cmp_exact == 0


def is_version_in_cve_configurations(
    cve_obj: dict[str, Any],
    vendor: str,
    product: str,
    detected_version: str,
) -> bool:
    """Confirm ``detected_version`` lies within a vulnerable CPE range in ``cve_obj['configurations']``."""
    configs = cve_obj.get("configurations") or []
    if isinstance(configs, dict):
        configs = [configs]

    for config in configs:
        if not isinstance(config, dict):
            continue
        nodes = config.get("nodes") or []
        for node in nodes:
            if not isinstance(node, dict):
                continue
            if node.get("negate") is True:
                continue
            for cpe_match in node.get("cpeMatch") or []:
                if not isinstance(cpe_match, dict):
                    continue
                if _cpe_match_covers_version(cpe_match, vendor, product, detected_version):
                    return True
    return False


def extract_cvss_score(cve_obj: dict[str, Any]) -> tuple[float | None, str | None]:
    """Extract highest-priority CVSS baseScore and baseSeverity from an NVD CVE object."""
    metrics = cve_obj.get("metrics") or {}
    for metric_key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"):
        entries = metrics.get(metric_key) or []
        if not isinstance(entries, list) or not entries:
            continue
        primary = next(
            (e for e in entries if isinstance(e, dict) and str(e.get("type", "")).lower() == "primary"),
            entries[0],
        )
        if not isinstance(primary, dict):
            continue
        cvss_data = primary.get("cvssData") or {}
        raw_score = cvss_data.get("baseScore")
        severity = cvss_data.get("baseSeverity") or primary.get("baseSeverity")
        try:
            score = float(raw_score) if raw_score is not None else None
        except (TypeError, ValueError):
            score = None
        return score, str(severity) if severity else None
    return None, None


def extract_cve_description(cve_obj: dict[str, Any]) -> str:
    """Extract a bounded English description from an NVD CVE object."""
    descriptions = cve_obj.get("descriptions") or []
    for item in descriptions:
        if isinstance(item, dict) and str(item.get("lang", "")).lower() == "en":
            text = " ".join(str(item.get("value") or "").split())
            return text[:240]
    for item in descriptions:
        if isinstance(item, dict) and item.get("value"):
            return " ".join(str(item["value"]).split())[:240]
    return ""


def _query_nvd_for_cpe(
    cpe_name: str,
    vendor: str,
    product: str,
    detected_version: str,
    tech_name: str,
    timeout: float,
    api_key: str | None,
    limiter: NvdRateLimiter,
) -> list[dict[str, Any]]:
    limiter.acquire()
    headers = {
        "User-Agent": NVD_USER_AGENT,
        "Accept": "application/json",
    }
    if api_key:
        headers["apiKey"] = api_key

    resp = requests.get(
        NVD_API_URL,
        params={"virtualMatchString": cpe_name, "resultsPerPage": 100},
        headers=headers,
        timeout=timeout,
    )
    if resp.status_code != 200:
        raise RuntimeError(f"NVD API returned HTTP {resp.status_code}")

    payload = resp.json()
    if not isinstance(payload, dict):
        raise ValueError("NVD API response was not a JSON object")

    vulnerabilities = payload.get("vulnerabilities")
    if not isinstance(vulnerabilities, list):
        raise ValueError("NVD API response missing vulnerabilities list")

    matched_by_id: dict[str, dict[str, Any]] = {}
    for entry in vulnerabilities:
        if not isinstance(entry, dict):
            continue
        cve_obj = entry.get("cve")
        if not isinstance(cve_obj, dict):
            continue
        cve_id = str(cve_obj.get("id") or "").strip()
        if not cve_id:
            continue
        if not is_version_in_cve_configurations(cve_obj, vendor, product, detected_version):
            continue

        cvss_score, cvss_severity = extract_cvss_score(cve_obj)
        candidate = {
            "cve_id": cve_id,
            "cvss_score": cvss_score,
            "cvss_severity": cvss_severity,
            "description": extract_cve_description(cve_obj),
            "nvd_url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
            "cpe": cpe_name,
            "tech_name": tech_name,
            "tech_version": detected_version,
            "vendor": vendor,
            "product": product,
        }
        existing = matched_by_id.get(cve_id)
        if existing is None or (cvss_score or 0.0) > (existing.get("cvss_score") or 0.0):
            matched_by_id[cve_id] = candidate

    sorted_cves = sorted(
        matched_by_id.values(),
        key=lambda item: (-(item.get("cvss_score") or 0.0), item["cve_id"]),
    )
    return sorted_cves


def lookup_cves_for_tech_stack(
    tech_stack: list[dict[str, Any]] | None,
    timeout: float = NVD_TIMEOUT_SECONDS,
    db_path: str | None = None,
    use_cache: bool = True,
    skip_cve: bool = False,
    rate_limiter: NvdRateLimiter | None = None,
) -> dict[str, Any]:
    """Cross-reference detected technologies with versions against the NVD CVE API v2.0."""
    if skip_cve:
        return {
            "cve_lookup_status": "skipped",
            "matches": [],
            "notes": [],
            "errors": [],
        }

    api_key = (os.environ.get("NVD_API_KEY") or "").strip() or None
    rate_limit = NVD_API_KEY_RATE_LIMIT if api_key else NVD_PUBLIC_RATE_LIMIT
    limiter = rate_limiter or NvdRateLimiter(max_requests=rate_limit, window_seconds=NVD_RATE_WINDOW_SECONDS)

    matches: list[dict[str, Any]] = []
    notes: list[str] = []
    errors: list[str] = []
    seen_targets: set[tuple[str, str, str]] = set()
    seen_missing_version: set[str] = set()

    attempted_requests = 0
    successful_requests = 0
    failed_requests = 0

    for item in tech_stack or []:
        if not isinstance(item, dict):
            continue
        tech_name = str(item.get("name") or "").strip()
        if not tech_name:
            continue

        cpe_pair = resolve_cpe_product(tech_name)
        if cpe_pair is None:
            logger.debug("Skipping unmapped technology for CVE lookup: %s", tech_name)
            continue

        vendor, product = cpe_pair
        raw_version = item.get("version")
        version = str(raw_version).strip() if raw_version is not None else ""
        if not version or _parse_version(version) is None or ":" in version or any(ch.isspace() for ch in version):
            if tech_name not in seen_missing_version:
                seen_missing_version.add(tech_name)
                notes.append(
                    f"CVE lookup: {tech_name} — version not detected, cannot cross-reference CVEs."
                )
            continue

        dedupe_key = (vendor, product, version)
        if dedupe_key in seen_targets:
            continue
        seen_targets.add(dedupe_key)

        cpe_name = build_cpe_name(vendor, product, version)
        try:
            cached_cves: list[dict[str, Any]] | None = None
            if use_cache:
                cached_cves = get_cached_cves(
                    vendor,
                    product,
                    version,
                    ttl_days=CVE_CACHE_TTL_DAYS,
                    db_path=db_path,
                )

            if cached_cves is not None:
                matched_cves = cached_cves
                from_cache = True
            else:
                attempted_requests += 1
                matched_cves = _query_nvd_for_cpe(
                    cpe_name=cpe_name,
                    vendor=vendor,
                    product=product,
                    detected_version=version,
                    tech_name=tech_name,
                    timeout=timeout,
                    api_key=api_key,
                    limiter=limiter,
                )
                successful_requests += 1
                from_cache = False
                if use_cache:
                    set_cached_cves(vendor, product, version, matched_cves, db_path=db_path)

            sorted_cves = sorted(
                matched_cves,
                key=lambda c: (-(c.get("cvss_score") or 0.0), str(c.get("cve_id") or "")),
            )
            top_cves = sorted_cves[:MAX_CVES_PER_TECH]
            if top_cves:
                matches.append(
                    {
                        "tech_name": tech_name,
                        "version": version,
                        "vendor": vendor,
                        "product": product,
                        "cpe": cpe_name,
                        "total_matched": len(sorted_cves),
                        "from_cache": from_cache,
                        "cves": top_cves,
                    }
                )
        except Exception as exc:  # noqa: BLE001 - isolate per-item lookup errors
            failed_requests += 1
            safe_err = f"{type(exc).__name__}"
            if isinstance(exc, (RuntimeError, ValueError)):
                safe_err = str(exc)
            if api_key and api_key in safe_err:
                safe_err = safe_err.replace(api_key, "[REDACTED]")
            logger.warning("CVE lookup failed for %s %s: %s", tech_name, version, safe_err)
            errors.append(f"CVE lookup for {tech_name} {version} failed: {safe_err}")

    if attempted_requests > 0 and successful_requests == 0:
        status = "unavailable"
        notes.append(
            "CVE lookup unavailable: NVD API could not be reached; scan continued without CVE cross-referencing."
        )
    elif failed_requests > 0:
        status = "partial"
    else:
        status = "ok"

    return {
        "cve_lookup_status": status,
        "matches": matches,
        "notes": notes,
        "errors": errors,
    }
