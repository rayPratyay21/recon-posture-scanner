"""Passive technology stack fingerprinting from HTTP headers, cookies, and HTML."""

from __future__ import annotations

import re
from typing import Any

_SERVER_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("Nginx", re.compile(r"\bnginx(?:/([\d.]+))?", re.IGNORECASE)),
    ("Apache", re.compile(r"\bapache(?:/([\d.]+))?", re.IGNORECASE)),
    ("Microsoft IIS", re.compile(r"\bmicrosoft-iis(?:/([\d.]+))?", re.IGNORECASE)),
    ("LiteSpeed", re.compile(r"\blitespeed(?:/([\d.]+))?", re.IGNORECASE)),
    ("Caddy", re.compile(r"\bcaddy(?:/([\d.]+))?", re.IGNORECASE)),
    ("OpenResty", re.compile(r"\bopenresty(?:/([\d.]+))?", re.IGNORECASE)),
    ("Envoy", re.compile(r"\benvoy\b", re.IGNORECASE)),
    ("Gunicorn", re.compile(r"\bgunicorn(?:/([\d.]+))?", re.IGNORECASE)),
    ("Uvicorn", re.compile(r"\buvicorn(?:/([\d.]+))?", re.IGNORECASE)),
]

_BACKEND_HEADER_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("PHP", re.compile(r"\bphp(?:/([\d.]+))?", re.IGNORECASE)),
    ("ASP.NET", re.compile(r"\basp\.net(?:\s+([\d.]+))?", re.IGNORECASE)),
    ("Express", re.compile(r"\bexpress\b", re.IGNORECASE)),
    ("Next.js", re.compile(r"\bnext\.js(?:\s+([\d.]+))?", re.IGNORECASE)),
]

_GENERATOR_RE = re.compile(
    r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)["\']|'
    r'<meta[^>]+content=["\']([^"\']+)["\'][^>]+name=["\']generator["\']',
    re.IGNORECASE,
)


def _add_tech(
    detected: dict[tuple[str, str], dict[str, Any]],
    name: str,
    category: str,
    version: str | None,
    evidence: str,
) -> None:
    key = (category, name)
    existing = detected.get(key)
    if existing is None:
        detected[key] = {
            "name": name,
            "category": category,
            "version": version or None,
            "evidence": evidence,
        }
    elif version and not existing.get("version"):
        existing["version"] = version
        existing["evidence"] = evidence


def _detect_from_headers(
    headers: dict[str, str],
    detected: dict[tuple[str, str], dict[str, Any]],
) -> None:
    server = headers.get("server", "")
    if server:
        for name, pattern in _SERVER_PATTERNS:
            match = pattern.search(server)
            if match:
                version = match.group(1) if match.lastindex else None
                _add_tech(detected, name, "Web Server", version, f"Server header: {server}")

        lower_srv = server.lower()
        if "cloudflare" in lower_srv:
            _add_tech(detected, "Cloudflare", "CDN/WAF", None, f"Server header: {server}")
        if "vercel" in lower_srv:
            _add_tech(detected, "Vercel", "CDN/WAF", None, f"Server header: {server}")
        if "netlify" in lower_srv:
            _add_tech(detected, "Netlify", "CDN/WAF", None, f"Server header: {server}")
        if "akamaighost" in lower_srv:
            _add_tech(detected, "Akamai", "CDN/WAF", None, f"Server header: {server}")

    powered_by = headers.get("x-powered-by", "")
    if powered_by:
        for name, pattern in _BACKEND_HEADER_PATTERNS:
            match = pattern.search(powered_by)
            if match:
                version = match.group(1) if match.lastindex else None
                category = "Frontend" if name == "Next.js" else "Backend"
                _add_tech(detected, name, category, version, f"X-Powered-By: {powered_by}")

    aspnet_ver = headers.get("x-aspnet-version", "")
    if aspnet_ver:
        _add_tech(detected, "ASP.NET", "Backend", aspnet_ver.strip(), f"X-AspNet-Version: {aspnet_ver}")

    if "cf-ray" in headers or "cf-cache-status" in headers:
        _add_tech(detected, "Cloudflare", "CDN/WAF", None, "CF-Ray / CF-Cache-Status header")
    if "x-amz-cf-id" in headers or "cloudfront" in headers.get("via", "").lower() or "cloudfront" in headers.get("x-cache", "").lower():
        _add_tech(detected, "Amazon CloudFront", "CDN/WAF", None, "CloudFront Via/X-Amz-Cf-Id header")
    if "fastly-debug-digest" in headers or "fastly" in headers.get("via", "").lower() or "varnish" in headers.get("via", "").lower() and "x-served-by" in headers:
        _add_tech(detected, "Fastly", "CDN/WAF", None, "Fastly response headers")
    if "x-sucuri-id" in headers or "x-sucuri-cache" in headers:
        _add_tech(detected, "Sucuri WAF", "CDN/WAF", None, "X-Sucuri-ID header")
    if "x-drupal-cache" in headers or "x-drupal-dynamic-cache" in headers:
        _add_tech(detected, "Drupal", "CMS", None, "X-Drupal-Cache header")
    if "x-vercel-id" in headers:
        _add_tech(detected, "Vercel", "CDN/WAF", None, "X-Vercel-Id header")
    if "x-nf-request-id" in headers:
        _add_tech(detected, "Netlify", "CDN/WAF", None, "X-NF-Request-Id header")
    if "x-shopid" in headers:
        _add_tech(detected, "Shopify", "CMS", None, "X-ShopId header")


def _detect_from_cookies(
    cookies: list[str],
    detected: dict[tuple[str, str], dict[str, Any]],
) -> None:
    joined = " ; ".join(cookies).lower()
    if "phpsessid" in joined:
        _add_tech(detected, "PHP", "Backend", None, "Cookie: PHPSESSID")
    if "asp.net_sessionid" in joined:
        _add_tech(detected, "ASP.NET", "Backend", None, "Cookie: ASP.NET_SessionId")
    if "jsessionid" in joined:
        _add_tech(detected, "Java / Servlet", "Backend", None, "Cookie: JSESSIONID")
    if "laravel_session" in joined:
        _add_tech(detected, "Laravel", "Backend", None, "Cookie: laravel_session")
    if "wp-settings-" in joined or "wordpress_" in joined:
        _add_tech(detected, "WordPress", "CMS", None, "WordPress cookie signature")
    if "__cf_bm" in joined:
        _add_tech(detected, "Cloudflare", "CDN/WAF", None, "Cookie: __cf_bm")


def _detect_from_html(
    html: str,
    detected: dict[tuple[str, str], dict[str, Any]],
) -> None:
    if not html:
        return

    for match in _GENERATOR_RE.finditer(html):
        gen = (match.group(1) or match.group(2) or "").strip()
        if not gen:
            continue
        for cms_name, pat in (
            ("WordPress", re.compile(r"wordpress\s*([\d.]+)?", re.IGNORECASE)),
            ("Drupal", re.compile(r"drupal\s*([\d.]+)?", re.IGNORECASE)),
            ("Joomla", re.compile(r"joomla!?\s*([\d.]+)?", re.IGNORECASE)),
            ("Ghost", re.compile(r"ghost\s*([\d.]+)?", re.IGNORECASE)),
            ("Hugo", re.compile(r"hugo\s*([\d.]+)?", re.IGNORECASE)),
        ):
            cms_match = pat.search(gen)
            if cms_match:
                _add_tech(detected, cms_name, "CMS", cms_match.group(1), f"Meta generator: {gen}")

    lower_html = html.lower()
    if "/wp-content/" in lower_html or "/wp-includes/" in lower_html:
        _add_tech(detected, "WordPress", "CMS", None, "HTML reference to /wp-content/ or /wp-includes/")
    if "cdn.shopify.com" in lower_html:
        _add_tech(detected, "Shopify", "CMS", None, "HTML reference to cdn.shopify.com")
    if "data-wf-page" in lower_html or "webflow.js" in lower_html:
        _add_tech(detected, "Webflow", "CMS", None, "Webflow DOM/script signature")

    if "__next_data__" in lower_html or "/_next/static/" in lower_html:
        _add_tech(detected, "Next.js", "Frontend", None, "HTML __NEXT_DATA__ or /_next/static/ asset")
    if "__nuxt__" in lower_html or "/_nuxt/" in lower_html:
        _add_tech(detected, "Nuxt.js", "Frontend", None, "HTML __NUXT__ or /_nuxt/ asset")

    ng_match = re.search(r'ng-version=["\']([\d.]+)["\']', html, re.IGNORECASE)
    if ng_match:
        _add_tech(detected, "Angular", "Frontend", ng_match.group(1), f"ng-version={ng_match.group(1)}")
    elif "ng-app" in lower_html:
        _add_tech(detected, "AngularJS", "Frontend", None, "HTML ng-app attribute")

    react_match = re.search(r"react(?:-dom)?[@/-]([\d.]+)", html, re.IGNORECASE)
    if react_match:
        _add_tech(detected, "React", "Frontend", react_match.group(1), "React script reference")
    elif "data-reactroot" in lower_html or "data-reactid" in lower_html or "__next_data__" in lower_html:
        _add_tech(detected, "React", "Frontend", None, "React DOM/runtime marker")

    vue_match = re.search(r"vue(?:\.runtime)?[@/-]([\d.]+)", html, re.IGNORECASE)
    if vue_match:
        _add_tech(detected, "Vue.js", "Frontend", vue_match.group(1), "Vue script reference")
    elif "data-v-" in lower_html or "__vue__" in lower_html:
        _add_tech(detected, "Vue.js", "Frontend", None, "Vue scoped style / runtime marker")

    jq_match = re.search(r"jquery[-/.]([\d.]+)(?:\.min)?\.js", html, re.IGNORECASE)
    if jq_match:
        _add_tech(detected, "jQuery", "Frontend", jq_match.group(1), f"Script reference: jQuery {jq_match.group(1)}")
    elif "jquery.min.js" in lower_html:
        _add_tech(detected, "jQuery", "Frontend", None, "Script reference: jquery.min.js")

    bs_match = re.search(r"bootstrap[@/-]([\d.]+)", html, re.IGNORECASE)
    if bs_match:
        _add_tech(detected, "Bootstrap", "Frontend", bs_match.group(1), f"Bootstrap {bs_match.group(1)} asset")
    elif "bootstrap.min.css" in lower_html:
        _add_tech(detected, "Bootstrap", "Frontend", None, "Asset reference: bootstrap.min.css")

    if "tailwindcss" in lower_html or "tailwind.min.css" in lower_html:
        _add_tech(detected, "Tailwind CSS", "Frontend", None, "Tailwind CSS asset reference")


def fingerprint_target(
    headers: dict[str, Any] | None,
    html: str = "",
    cookies: list[str] | None = None,
) -> list[dict[str, Any]]:
    """Passively identify technologies from headers, cookies, and HTML snippet."""
    normalized_headers = {str(k).lower(): str(v) for k, v in (headers or {}).items() if v is not None}
    detected: dict[tuple[str, str], dict[str, Any]] = {}

    _detect_from_headers(normalized_headers, detected)
    _detect_from_cookies(cookies or [], detected)
    _detect_from_html(html, detected)

    return sorted(detected.values(), key=lambda item: (item["category"], item["name"]))


def group_technologies(tech_list: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    """Group detected technology entries by category."""
    grouped: dict[str, list[dict[str, Any]]] = {}
    for item in tech_list:
        category = str(item.get("category") or "Other")
        grouped.setdefault(category, []).append(item)
    return grouped
