"""Read-only passive posture checks: robots.txt, security.txt, sensitive paths, mixed content, cookies."""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urljoin

import requests

from scanner import HTTP_TIMEOUT_SECONDS, USER_AGENT, detect_waf_or_rate_limit

_SESSION_COOKIE_RE = re.compile(
    r"(?:sess|session|sid|auth|token|jwt|phpsessid|jsessionid|asp\.net_sessionid|connect\.sid|laravel_session|_rails_session)",
    re.IGNORECASE,
)
_CSRF_COOKIE_RE = re.compile(r"(?:csrf|xsrf)", re.IGNORECASE)
_MIXED_CONTENT_RE = re.compile(
    r"<(script|img|link|iframe|video|audio)\b[^>]+?\b(?:src|href)\s*=\s*[\"'](http://[^\"'>\s]+)[\"']",
    re.IGNORECASE,
)
_ENV_LINE_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,60}\s*=", re.MULTILINE)
_GIT_HEAD_RE = re.compile(r"^(?:ref:\s+refs/heads/\S+|[0-9a-f]{40})\s*$", re.IGNORECASE)

SENSITIVE_PATH_TARGETS: tuple[str, ...] = ("/.env", "/.git/HEAD")


def parse_set_cookie_header(raw_header: str) -> dict[str, Any] | None:
    """Parse cookie metadata and security attributes without storing the cookie value."""
    if not raw_header or "=" not in raw_header:
        return None
    parts = [part.strip() for part in raw_header.split(";") if part.strip()]
    if not parts or "=" not in parts[0]:
        return None

    name = parts[0].split("=", 1)[0].strip()
    if not name:
        return None

    secure = False
    httponly = False
    samesite: str | None = None

    for attr in parts[1:]:
        lower = attr.lower()
        if lower == "secure":
            secure = True
        elif lower == "httponly":
            httponly = True
        elif lower.startswith("samesite="):
            samesite = attr.split("=", 1)[1].strip() or None

    is_session = bool(_SESSION_COOKIE_RE.search(name)) and not bool(_CSRF_COOKIE_RE.search(name))
    return {
        "name": name,
        "secure": secure,
        "httponly": httponly,
        "samesite": samesite,
        "is_session_cookie": is_session,
    }


def parse_cookies(set_cookie_headers: list[str] | None) -> list[dict[str, Any]]:
    """Parse a list of Set-Cookie header strings into normalized cookie summaries."""
    parsed: list[dict[str, Any]] = []
    for raw in set_cookie_headers or []:
        item = parse_set_cookie_header(raw)
        if item is not None:
            parsed.append(item)
    return parsed


def detect_mixed_content(html: str, page_is_https: bool) -> list[dict[str, str]]:
    """Identify insecure http:// subresource references on an HTTPS page."""
    if not page_is_https or not html:
        return []

    findings: list[dict[str, str]] = []
    seen: set[str] = set()
    for match in _MIXED_CONTENT_RE.finditer(html):
        tag = match.group(1).lower()
        url = match.group(2)
        if url in seen:
            continue
        seen.add(url)
        findings.append({"tag": tag, "url": url})
        if len(findings) >= 25:
            break
    return findings


def verify_sensitive_signature(
    path: str,
    status_code: int,
    content_type: str,
    snippet: str,
) -> tuple[bool, str | None]:
    """Validate whether a bounded HTTP response genuinely matches a sensitive file."""
    if status_code != 200:
        return False, None

    ct_lower = (content_type or "").lower()
    if "text/html" in ct_lower or "<html" in snippet.lower() or "<!doctype" in snippet.lower():
        return False, None

    if path == "/.git/HEAD":
        if _GIT_HEAD_RE.match(snippet.strip()):
            return True, "Git HEAD reference signature (ref: refs/heads/...)"
        return False, None

    if path == "/.env":
        if _ENV_LINE_RE.search(snippet):
            return True, "Environment variable assignment signature (KEY=...)"
        return False, None

    return False, None


def _safe_fetch_bounded(
    url: str,
    verify_ssl: bool,
    timeout: float,
    max_bytes: int = 8192,
) -> tuple[int | None, str, dict[str, str], str, str | None]:
    headers = {"User-Agent": USER_AGENT}
    try:
        resp = requests.get(url, headers=headers, timeout=timeout, allow_redirects=False, stream=True, verify=verify_ssl)
        status = resp.status_code
        resp_headers = dict(resp.headers)
        ct = resp.headers.get("Content-Type", "")
        chunks: list[bytes] = []
        read_len = 0
        for chunk in resp.iter_content(chunk_size=1024):
            if not chunk:
                continue
            rem = max_bytes - read_len
            if rem <= 0:
                break
            chunks.append(chunk[:rem])
            read_len += len(chunks[-1])
        resp.close()
        text = b"".join(chunks).decode(resp.encoding or "utf-8", errors="replace")
        return status, ct, resp_headers, text, None
    except requests.RequestException as exc:
        return None, "", {}, "", str(exc)


def _check_exposed_path(base_url: str, path: str, verify_ssl: bool, timeout: float) -> dict[str, Any]:
    url = urljoin(base_url.rstrip("/") + "/", path.lstrip("/"))
    headers = {"User-Agent": USER_AGENT}
    waf_signals: list[str] = []
    try:
        head_resp = requests.head(url, headers=headers, timeout=timeout, allow_redirects=False, verify=verify_ssl)
        status = head_resp.status_code
        waf_signals.extend(detect_waf_or_rate_limit(status, dict(head_resp.headers)))
        if status not in {200, 405}:
            return {
                "path": path,
                "status_code": status,
                "exposed": False,
                "signature_matched": None,
                "waf_signals": list(dict.fromkeys(waf_signals)),
            }
    except requests.RequestException as exc:
        return {
            "path": path,
            "status_code": None,
            "exposed": False,
            "signature_matched": None,
            "error": str(exc),
            "waf_signals": [],
        }

    get_status, content_type, get_headers, snippet, err = _safe_fetch_bounded(
        url,
        verify_ssl=verify_ssl,
        timeout=timeout,
        max_bytes=512,
    )
    waf_signals.extend(detect_waf_or_rate_limit(get_status, get_headers))
    unique_waf_signals = list(dict.fromkeys(waf_signals))

    if err or get_status is None:
        return {
            "path": path,
            "status_code": get_status,
            "exposed": False,
            "signature_matched": None,
            "error": err,
            "waf_signals": unique_waf_signals,
        }

    if get_status in {403, 429}:
        return {
            "path": path,
            "status_code": get_status,
            "exposed": False,
            "signature_matched": None,
            "waf_signals": unique_waf_signals,
        }

    exposed, sig = verify_sensitive_signature(path, get_status, content_type, snippet)
    return {
        "path": path,
        "status_code": get_status,
        "exposed": exposed,
        "signature_matched": sig,
        "waf_signals": unique_waf_signals,
    }


def run_passive_checks(
    base_url: str,
    http_tls_result: dict[str, Any],
    timeout: float = HTTP_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    """Run read-only posture checks on the target using safe bounded requests."""
    final_url = str(http_tls_result.get("final_url") or base_url)
    verify_ssl = http_tls_result.get("cert_status") == "valid"
    reachable = bool(http_tls_result.get("reachable", False))

    cookies = parse_cookies(http_tls_result.get("set_cookies") or [])
    page_is_https = final_url.lower().startswith("https://")
    mixed_content = detect_mixed_content(http_tls_result.get("html_snippet") or "", page_is_https=page_is_https)

    if not reachable:
        return {
            "robots_txt": {"present": False, "status_code": None, "disallow_count": 0},
            "security_txt": {"present": False, "status_code": None, "url": None},
            "exposed_paths": [],
            "mixed_content": mixed_content,
            "cookies": cookies,
            "waf_detected": False,
            "waf_signals": [],
            "notes": [],
        }

    waf_signals: list[str] = []
    affected_paths: list[str] = []

    robots_url = urljoin(final_url, "/robots.txt")
    r_status, _, r_headers, r_text, _ = _safe_fetch_bounded(robots_url, verify_ssl=verify_ssl, timeout=timeout)
    r_waf = detect_waf_or_rate_limit(r_status, r_headers)
    if r_waf:
        waf_signals.extend(r_waf)
        affected_paths.append("/robots.txt")
    robots_present = r_status == 200 and "<html" not in r_text.lower()
    disallow_count = sum(1 for line in r_text.splitlines() if line.strip().lower().startswith("disallow:")) if robots_present else 0

    sec_present = False
    sec_status: int | None = None
    sec_url_found: str | None = None
    for sec_path in ("/.well-known/security.txt", "/security.txt"):
        candidate = urljoin(final_url, sec_path)
        s_status, s_ct, s_headers, s_text, _ = _safe_fetch_bounded(candidate, verify_ssl=verify_ssl, timeout=timeout)
        sec_status = s_status
        s_waf = detect_waf_or_rate_limit(s_status, s_headers)
        if s_waf:
            waf_signals.extend(s_waf)
            affected_paths.append(sec_path)
        if s_status == 200 and "text/html" not in s_ct.lower() and "contact:" in s_text.lower():
            sec_present = True
            sec_url_found = sec_path
            break

    exposed_paths = [
        _check_exposed_path(final_url, path, verify_ssl=verify_ssl, timeout=timeout)
        for path in SENSITIVE_PATH_TARGETS
    ]
    for item in exposed_paths:
        item_waf = item.get("waf_signals") or []
        if item_waf:
            waf_signals.extend(item_waf)
            affected_paths.append(str(item.get("path")))

    unique_signals = list(dict.fromkeys(waf_signals))
    unique_paths = list(dict.fromkeys(affected_paths))
    notes: list[str] = []
    if unique_signals:
        paths_text = f" on {', '.join(unique_paths)}" if unique_paths else ""
        notes.append(
            f"Passive checks: Detected {', '.join(unique_signals)}{paths_text}; "
            "responses may come from a WAF/CDN rather than the origin server."
        )

    return {
        "robots_txt": {
            "present": robots_present,
            "status_code": r_status,
            "disallow_count": disallow_count,
        },
        "security_txt": {
            "present": sec_present,
            "status_code": sec_status,
            "path": sec_url_found,
        },
        "exposed_paths": exposed_paths,
        "mixed_content": mixed_content,
        "cookies": cookies,
        "waf_detected": bool(unique_signals),
        "waf_signals": unique_signals,
        "notes": notes,
    }
