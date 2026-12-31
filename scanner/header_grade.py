"""Observatory-style HTTP security header grading engine (pure computation, zero network access).

This module implements an original Python scoring rubric modeled on the
published MDN HTTP Observatory specification (``mdn/mdn-http-observatory``,
MPL-2.0). All inputs come exclusively from already-collected ``http_tls``,
``passive_checks`` (cookies and HTML), ``hsts_preload``, and ``cdn_context``.

Upstream references consulted (retrieved 2026-12-31):
- Repository: https://github.com/mdn/mdn-http-observatory
- Analyzer tests: https://github.com/mdn/mdn-http-observatory/tree/main/src/analyzer/tests
  - Content-Security-Policy: ``csp.ts`` / ``csp.py`` (``default-src 'none'`` +10,
    no unsafe +5, ``unsafe-inline`` in ``style-src`` only 0, duplicate directives 0,
    insecure passive scheme -10, ``unsafe-eval`` -10, ``unsafe-inline`` -20,
    insecure scheme -20, invalid/not implemented -25)
  - Cookies: ``cookies.ts`` / ``cookies.py`` (session patterns, anti-CSRF
    patterns, ``SameSite`` valid set ``Strict``/``Lax``/``None`` with ``Secure``)
  - Referrer-Policy: ``referrer-policy.ts`` (private set ``no-referrer``,
    ``same-origin``, ``strict-origin``, ``strict-origin-when-cross-origin`` +5;
    neutral ``no-referrer-when-downgrade`` / missing 0; unsafe ``origin``,
    ``origin-when-cross-origin``, ``unsafe-url`` -5; invalid -5)
  - Subresource Integrity, Strict-Transport-Security, Redirection,
    X-Content-Type-Options, X-Frame-Options, Cross-Origin-Resource-Policy,
    Cross-Origin-Embedder-Policy, Cross-Origin-Opener-Policy, and CORS.
"""

from __future__ import annotations

from html.parser import HTMLParser
import re
from typing import Any
from urllib.parse import urljoin, urlsplit

from scanner.passive_checks import parse_cookies

RUBRIC_VERSION: str = (
    "mdn-http-observatory-2026-12-31 "
    "(retrieved 2026-12-31; "
    "https://github.com/mdn/mdn-http-observatory, "
    "https://github.com/mdn/mdn-http-observatory/tree/main/src/analyzer/tests)"
)

HEADER_GRADE_DISCLAIMER: str = (
    "Not an official Mozilla score. Subset of Observatory tests; "
    "may differ from the live Observatory result."
)

HSTS_SIX_MONTHS_SECONDS: int = 15_768_000
MAX_EVIDENCE_CHARS: int = 200
MAX_SCORE: int = 145
MIN_SCORE: int = 0
BONUS_THRESHOLD: int = 90

# Documented session and anti-CSRF cookie name patterns (conservative: when unsure,
# treat as non-session so the header grade does not over-penalise).
SESSION_COOKIE_PATTERNS: tuple[str, ...] = (
    "sess",
    "session",
    "sid",
    "auth",
    "token",
    "jwt",
    "phpsessid",
    "jsessionid",
    "asp.net_sessionid",
    "connect.sid",
    "laravel_session",
    "_rails_session",
)
ANTI_CSRF_COOKIE_PATTERNS: tuple[str, ...] = (
    "csrf",
    "xsrf",
    "anti-csrf",
    "anticsrf",
)

_SESSION_COOKIE_RE = re.compile(
    r"(?:" + "|".join(re.escape(p) for p in SESSION_COOKIE_PATTERNS) + r")",
    re.IGNORECASE,
)
_ANTI_CSRF_COOKIE_RE = re.compile(
    r"(?:" + "|".join(re.escape(p) for p in ANTI_CSRF_COOKIE_PATTERNS) + r")",
    re.IGNORECASE,
)

# Upstream Referrer-Policy directive sets from mdn/mdn-http-observatory.
REFERRER_POLICY_PRIVATE: frozenset[str] = frozenset(
    {
        "no-referrer",
        "same-origin",
        "strict-origin",
        "strict-origin-when-cross-origin",
    }
)
REFERRER_POLICY_NEUTRAL: frozenset[str] = frozenset({"no-referrer-when-downgrade"})
REFERRER_POLICY_UNSAFE: frozenset[str] = frozenset(
    {
        "origin",
        "origin-when-cross-origin",
        "unsafe-url",
    }
)

_VALID_CSP_DIRECTIVES: frozenset[str] = frozenset(
    {
        "default-src",
        "script-src",
        "script-src-elem",
        "script-src-attr",
        "style-src",
        "style-src-elem",
        "style-src-attr",
        "img-src",
        "connect-src",
        "font-src",
        "object-src",
        "media-src",
        "frame-src",
        "child-src",
        "worker-src",
        "manifest-src",
        "base-uri",
        "form-action",
        "frame-ancestors",
        "plugin-types",
        "sandbox",
        "report-uri",
        "report-to",
        "upgrade-insecure-requests",
        "block-all-mixed-content",
        "require-trusted-types-for",
        "trusted-types",
        "navigate-to",
        "prefetch-src",
        "referrer",
        "disown-opener",
    }
)
_PASSIVE_CSP_DIRECTIVES: frozenset[str] = frozenset({"img-src", "media-src", "font-src"})
_ACTIVE_CSP_DIRECTIVES: frozenset[str] = frozenset(
    {
        "default-src",
        "script-src",
        "script-src-elem",
        "script-src-attr",
        "object-src",
        "style-src",
        "style-src-elem",
        "frame-src",
        "child-src",
        "worker-src",
        "connect-src",
        "base-uri",
        "form-action",
    }
)
_SRI_HASH_RE = re.compile(r"(?:^|\s)sha(?:256|384|512)-[A-Za-z0-9+/=_-]+(?:\s|$)")
_INVALID_CERT_STATUSES: frozenset[str] = frozenset(
    {"expired", "invalid", "hostname_mismatch", "self_signed", "untrusted"}
)
_WAF_ERROR_SIGNATURES: tuple[str, ...] = (
    "handshake failure",
    "handshake_failure",
    "alert handshake",
    "connection reset",
    "connection aborted",
    "forcibly closed",
    "eof occurred in violation of protocol",
)

OBSERVATORY_RUBRIC: dict[str, Any] = {
    "version": RUBRIC_VERSION,
    "retrieved_date": "2026-12-31",
    "source_urls": [
        "https://github.com/mdn/mdn-http-observatory",
        "https://github.com/mdn/mdn-http-observatory/tree/main/src/analyzer/tests",
    ],
    "grade_chart": (
        (100, "A+"),
        (90, "A"),
        (85, "A-"),
        (80, "B+"),
        (70, "B"),
        (65, "B-"),
        (60, "C+"),
        (50, "C"),
        (45, "C-"),
        (40, "D+"),
        (30, "D"),
        (25, "D-"),
        (0, "F"),
    ),
    "tests": {
        "Content-Security-Policy": {
            "csp-implemented-with-no-unsafe-default-src-none": 10,
            "csp-implemented-with-no-unsafe": 5,
            "csp-implemented-with-unsafe-in-style-src-only": 0,
            "csp-implemented-with-duplicate-directives": 0,
            "csp-implemented-with-insecure-scheme-in-passive-content-only": -10,
            "csp-implemented-with-unsafe-eval": -10,
            "csp-implemented-with-unsafe-inline": -20,
            "csp-implemented-with-insecure-scheme": -20,
            "csp-header-invalid": -25,
            "csp-not-implemented": -25,
        },
        "Cookies": {
            "cookies-secure-with-httponly-sessions-and-samesite": 5,
            "cookies-secure-with-httponly-sessions": 0,
            "cookies-not-found": 0,
            "cookies-without-secure-flag-but-protected-by-hsts": -5,
            "cookies-session-without-secure-flag-but-protected-by-hsts": -10,
            "cookies-without-secure-flag": -20,
            "cookies-samesite-flag-invalid": -20,
            "cookies-anticsrf-without-samesite-flag": -20,
            "cookies-session-without-httponly-flag": -30,
            "cookies-session-without-secure-flag": -40,
        },
        "Redirection": {
            "redirection-to-https": 0,
            "redirection-not-needed-no-http": 0,
            "redirection-off-host-from-http": -5,
            "redirection-not-to-https-on-initial-redirection": -10,
            "redirection-not-to-https": -20,
            "redirection-missing": -20,
            "redirection-invalid-cert": -20,
        },
        "Referrer-Policy": {
            "referrer-policy-private": 5,
            "referrer-policy-no-referrer-when-downgrade": 0,
            "referrer-policy-not-implemented": 0,
            "referrer-policy-unsafe": -5,
            "referrer-policy-header-invalid": -5,
        },
        "Strict-Transport-Security": {
            "hsts-preloaded": 5,
            "hsts-implemented-max-age-at-least-six-months": 0,
            "hsts-implemented-max-age-less-than-six-months": -10,
            "hsts-not-implemented": -20,
            "hsts-not-implemented-no-https": -20,
            "hsts-invalid-cert": -20,
            "hsts-header-invalid": -20,
        },
        "Subresource Integrity": {
            "sri-implemented-and-external-scripts-loaded-securely": 5,
            "sri-not-implemented-but-all-scripts-loaded-from-secure-origin": 0,
            "sri-not-implemented-but-no-scripts-loaded": 0,
            "sri-not-implemented-response-not-html": 0,
            "sri-implemented-and-external-scripts-not-loaded-with-sri": -5,
            "sri-implemented-but-external-scripts-not-loaded-securely": -20,
            "sri-not-implemented-and-external-scripts-not-loaded-securely": -50,
        },
        "X-Content-Type-Options": {
            "x-content-type-options-nosniff": 0,
            "x-content-type-options-not-implemented": -5,
            "x-content-type-options-header-invalid": -5,
        },
        "X-Frame-Options": {
            "x-frame-options-implemented-via-csp": 5,
            "x-frame-options-sameorigin-or-deny": 5,
            "x-frame-options-allow-from-origin": 0,
            "x-frame-options-not-implemented": -20,
            "x-frame-options-header-invalid": -20,
        },
        "Cross-Origin-Resource-Policy": {
            "corp-implemented-with-same-origin": 10,
            "corp-implemented-with-same-site": 10,
            "corp-implemented-with-cross-origin": 0,
            "corp-not-implemented": 0,
            "corp-header-invalid": -5,
        },
        "Cross-Origin-Embedder-Policy": {
            "coep-implemented-with-require-corp": 10,
            "coep-implemented-with-credentialless": 10,
            "coep-implemented-with-unsafe-none": 0,
            "coep-not-implemented": 0,
            "coep-header-invalid": -5,
        },
        "Cross-Origin-Opener-Policy": {
            "coop-implemented-with-same-origin": 10,
            "coop-implemented-with-same-origin-allow-popups": 10,
            "coop-implemented-with-noopener-allow-popups": 10,
            "coop-implemented-with-unsafe-none": 0,
            "coop-not-implemented": 0,
            "coop-header-invalid": -5,
        },
        "CORS": {
            "cors-not-assessed": 0,
        },
    },
}

TEST_NAMES: tuple[str, ...] = tuple(OBSERVATORY_RUBRIC["tests"].keys())


def _truncate_evidence(text: str, max_len: int = MAX_EVIDENCE_CHARS) -> str:
    clean = str(text or "")
    if len(clean) <= max_len:
        return clean
    return clean[: max_len - 3] + "..."


def _make_test_entry(
    name: str,
    result: str,
    modifier: int,
    *,
    status: str = "assessed",
    evidence: str = "",
    reason: str | None = None,
) -> dict[str, Any]:
    return {
        "name": name,
        "result": result,
        "modifier": int(modifier),
        "status": status,
        "evidence": _truncate_evidence(evidence),
        "reason": reason,
    }


def score_to_letter_grade(score: int | None) -> str:
    """Map numeric Observatory-style header score (0-145) to A+..F letter grade."""
    if score is None:
        return "not_graded"
    clamped = max(MIN_SCORE, min(MAX_SCORE, int(score)))
    for threshold, letter in OBSERVATORY_RUBRIC["grade_chart"]:
        if clamped >= threshold:
            return letter
    return "F"


def _normalize_headers(http_tls: dict[str, Any]) -> dict[str, str]:
    raw = http_tls.get("security_headers_raw") or http_tls.get("headers")
    if not isinstance(raw, dict) or not raw:
        fallback = http_tls.get("security_headers")
        if isinstance(fallback, dict):
            raw = fallback
        else:
            raw = {}
    return {
        str(k).strip().lower(): str(v).strip()
        for k, v in raw.items()
        if v is not None and str(k).strip()
    }


def _split_csp_policies(header_value: str) -> list[str]:
    """Split comma-separated CSP policies while ignoring commas inside single quotes."""
    policies: list[str] = []
    buf: list[str] = []
    in_quote = False
    for ch in header_value:
        if ch == "'":
            in_quote = not in_quote
        if ch == "," and not in_quote:
            policies.append("".join(buf).strip())
            buf.clear()
        else:
            buf.append(ch)
    policies.append("".join(buf).strip())
    return policies


def _parse_csp_header(header_value: str) -> tuple[dict[str, list[str]], bool] | None:
    """Parse CSP into effective directives (first wins) and duplicate flag; None if invalid."""
    raw = header_value.strip()
    if not raw:
        return None
    policies = _split_csp_policies(raw)
    if any(not p for p in policies):
        return None

    # Validate each policy and merge effective directives (strictly inspect first policy
    # or union of valid policies; track duplicates within any policy).
    merged: dict[str, list[str]] = {}
    has_duplicate = False

    for policy in policies:
        policy_directives: dict[str, list[str]] = {}
        segments = [seg.strip() for seg in policy.split(";")]
        non_empty_segments = [seg for seg in segments if seg]
        if not non_empty_segments:
            return None

        for seg in non_empty_segments:
            tokens = seg.split()
            if not tokens:
                continue
            directive_name = tokens[0].lower()
            if directive_name not in _VALID_CSP_DIRECTIVES:
                return None
            values = tokens[1:]
            # Unclosed single quote check on tokens like 'self or 'unsafe-inline
            for tok in values:
                if tok.startswith("'") and (len(tok) == 1 or not tok.endswith("'")):
                    return None
                if not tok.startswith("'") and tok.endswith("'"):
                    return None
            if directive_name in policy_directives:
                has_duplicate = True
                continue
            policy_directives[directive_name] = values

        if not policy_directives:
            return None
        for d_name, d_vals in policy_directives.items():
            if d_name not in merged:
                merged[d_name] = d_vals

    return merged, has_duplicate


def _is_insecure_csp_source(token: str) -> bool:
    low = token.lower()
    return low in {"http:", "ws:", "ftp:"} or low.startswith(("http://", "ws://", "ftp://"))


def _evaluate_csp(headers: dict[str, str]) -> tuple[dict[str, Any], bool]:
    """Evaluate Content-Security-Policy and return (test_entry, has_valid_frame_ancestors)."""
    csp_raw = headers.get("content-security-policy", "")
    report_only_raw = headers.get("content-security-policy-report-only", "")

    if not csp_raw:
        note = (
            "Only Content-Security-Policy-Report-Only was set (report-only does not enforce CSP)."
            if report_only_raw
            else "Content-Security-Policy header missing."
        )
        return (
            _make_test_entry(
                "Content-Security-Policy",
                "csp-not-implemented",
                -25,
                evidence=note,
            ),
            False,
        )

    parsed = _parse_csp_header(csp_raw)
    if parsed is None:
        return (
            _make_test_entry(
                "Content-Security-Policy",
                "csp-header-invalid",
                -25,
                evidence=f"Invalid Content-Security-Policy syntax: {csp_raw}",
            ),
            False,
        )

    directives, has_duplicate = parsed
    has_frame_ancestors = "frame-ancestors" in directives

    default_src = directives.get("default-src")
    script_src = directives.get("script-src", default_src)
    script_elem = directives.get("script-src-elem", script_src)
    style_src = directives.get("style-src", default_src)

    # Active execution directives to inspect for unsafe keywords/schemes
    active_script_lists = [
        vals for vals in (script_src, script_elem, directives.get("object-src")) if vals is not None
    ]
    active_script_tokens = [tok.lower() for vals in active_script_lists for tok in vals]

    # Check insecure schemes in active vs passive directives
    insecure_active = False
    insecure_passive = False
    for d_name, d_vals in directives.items():
        if any(_is_insecure_csp_source(tok) for tok in d_vals):
            if d_name in _PASSIVE_CSP_DIRECTIVES:
                insecure_passive = True
            elif d_name in _ACTIVE_CSP_DIRECTIVES or d_name not in _PASSIVE_CSP_DIRECTIVES:
                insecure_active = True

    if insecure_active:
        return (
            _make_test_entry(
                "Content-Security-Policy",
                "csp-implemented-with-insecure-scheme",
                -20,
                evidence=f"CSP allows insecure http:/ws: scheme in active directives: {csp_raw}",
            ),
            has_frame_ancestors,
        )

    # Script execution safety: missing both default-src and script-src leaves scripts unrestricted
    unrestricted_scripts = script_src is None and directives.get("script-src-elem") is None
    has_nonce_or_hash = any(
        tok.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-"))
        for tok in active_script_tokens
    )
    has_strict_dynamic = "'strict-dynamic'" in active_script_tokens
    unsafe_inline_in_scripts = (
        unrestricted_scripts
        or ("'unsafe-inline'" in active_script_tokens and not (has_strict_dynamic and has_nonce_or_hash))
        or any(tok in {"*", "data:", "https:"} for tok in active_script_tokens)
    )
    if unsafe_inline_in_scripts:
        return (
            _make_test_entry(
                "Content-Security-Policy",
                "csp-implemented-with-unsafe-inline",
                -20,
                evidence=f"CSP allows unsafe-inline or overly broad script sources: {csp_raw}",
            ),
            has_frame_ancestors,
        )

    if "'unsafe-eval'" in active_script_tokens:
        return (
            _make_test_entry(
                "Content-Security-Policy",
                "csp-implemented-with-unsafe-eval",
                -10,
                evidence=f"CSP allows 'unsafe-eval' in script directives: {csp_raw}",
            ),
            has_frame_ancestors,
        )

    if insecure_passive:
        return (
            _make_test_entry(
                "Content-Security-Policy",
                "csp-implemented-with-insecure-scheme-in-passive-content-only",
                -10,
                evidence=f"CSP allows insecure scheme in passive content directives: {csp_raw}",
            ),
            has_frame_ancestors,
        )

    style_tokens = [tok.lower() for tok in (style_src or [])]
    if "'unsafe-inline'" in style_tokens or any(tok in {"data:", "*"} for tok in style_tokens):
        return (
            _make_test_entry(
                "Content-Security-Policy",
                "csp-implemented-with-unsafe-in-style-src-only",
                0,
                evidence=f"CSP restricts scripts safely but allows unsafe-inline in style-src: {csp_raw}",
            ),
            has_frame_ancestors,
        )

    if has_duplicate:
        return (
            _make_test_entry(
                "Content-Security-Policy",
                "csp-implemented-with-duplicate-directives",
                0,
                evidence=f"CSP contains duplicate directives: {csp_raw}",
            ),
            has_frame_ancestors,
        )

    if default_src is not None and [t.lower() for t in default_src] == ["'none'"]:
        return (
            _make_test_entry(
                "Content-Security-Policy",
                "csp-implemented-with-no-unsafe-default-src-none",
                10,
                evidence=f"CSP enforces default-src 'none' with no unsafe sources: {csp_raw}",
            ),
            has_frame_ancestors,
        )

    return (
        _make_test_entry(
            "Content-Security-Policy",
            "csp-implemented-with-no-unsafe",
            5,
            evidence=f"CSP implemented with no unsafe script/style directives: {csp_raw}",
        ),
        has_frame_ancestors,
    )


def _classify_cookie(cookie: dict[str, Any]) -> tuple[bool, bool]:
    """Return (is_session, is_anti_csrf) using documented conservative patterns."""
    name = str(cookie.get("name") or "").strip()
    is_csrf = bool(_ANTI_CSRF_COOKIE_RE.search(name))
    if "is_session_cookie" in cookie:
        is_session = bool(cookie.get("is_session_cookie")) and not is_csrf
    else:
        is_session = bool(_SESSION_COOKIE_RE.search(name)) and not is_csrf
    return is_session, is_csrf


def _evaluate_cookies(
    http_tls: dict[str, Any],
    passive_checks: dict[str, Any],
    *,
    hsts_protects_cookies: bool,
) -> dict[str, Any]:
    raw_cookies = passive_checks.get("cookies")
    if raw_cookies is None and http_tls.get("set_cookies"):
        raw_cookies = parse_cookies(http_tls.get("set_cookies") or [])
    cookies = [c for c in (raw_cookies or []) if isinstance(c, dict)]

    if not cookies:
        return _make_test_entry(
            "Cookies",
            "cookies-not-found",
            0,
            evidence="No Set-Cookie headers observed on main-page response.",
        )

    final_url = str(http_tls.get("final_url") or "")
    sent_over_http = final_url.lower().startswith("http://")
    effective_hsts = hsts_protects_cookies and not sent_over_http

    session_missing_secure: list[str] = []
    session_missing_httponly: list[str] = []
    other_missing_secure: list[str] = []
    invalid_samesite: list[str] = []
    csrf_missing_samesite: list[str] = []
    all_sessions_have_samesite = True
    has_session = False

    for c in cookies:
        name = str(c.get("name") or "unnamed")
        secure = bool(c.get("secure", False)) and not sent_over_http
        httponly = bool(c.get("httponly", False))
        samesite_raw = c.get("samesite")
        samesite_norm = str(samesite_raw).strip().lower() if samesite_raw else ""

        is_session, is_csrf = _classify_cookie(c)

        if samesite_norm:
            if samesite_norm not in {"strict", "lax", "none"} or (samesite_norm == "none" and not secure):
                invalid_samesite.append(name)

        if is_csrf and samesite_norm not in {"strict", "lax"}:
            csrf_missing_samesite.append(name)

        if is_session:
            has_session = True
            if not secure:
                session_missing_secure.append(name)
            if not httponly:
                session_missing_httponly.append(name)
            if samesite_norm not in {"strict", "lax"}:
                all_sessions_have_samesite = False
        else:
            if not secure:
                other_missing_secure.append(name)

    if session_missing_secure and not effective_hsts:
        return _make_test_entry(
            "Cookies",
            "cookies-session-without-secure-flag",
            -40,
            evidence=f"Session cookie(s) missing Secure flag: {', '.join(session_missing_secure)}.",
        )

    if session_missing_httponly:
        return _make_test_entry(
            "Cookies",
            "cookies-session-without-httponly-flag",
            -30,
            evidence=f"Session cookie(s) missing HttpOnly flag: {', '.join(session_missing_httponly)}.",
        )

    if invalid_samesite:
        return _make_test_entry(
            "Cookies",
            "cookies-samesite-flag-invalid",
            -20,
            evidence=f"Cookie(s) with invalid SameSite attribute: {', '.join(invalid_samesite)}.",
        )

    if csrf_missing_samesite:
        return _make_test_entry(
            "Cookies",
            "cookies-anticsrf-without-samesite-flag",
            -20,
            evidence=f"Anti-CSRF cookie(s) missing SameSite=Strict/Lax: {', '.join(csrf_missing_samesite)}.",
        )

    if other_missing_secure and not effective_hsts:
        return _make_test_entry(
            "Cookies",
            "cookies-without-secure-flag",
            -20,
            evidence=f"Cookie(s) missing Secure flag without HSTS protection: {', '.join(other_missing_secure)}.",
        )

    if session_missing_secure and effective_hsts:
        return _make_test_entry(
            "Cookies",
            "cookies-session-without-secure-flag-but-protected-by-hsts",
            -10,
            evidence=f"Session cookie(s) missing Secure flag (mitigated by HSTS): {', '.join(session_missing_secure)}.",
        )

    if other_missing_secure and effective_hsts:
        return _make_test_entry(
            "Cookies",
            "cookies-without-secure-flag-but-protected-by-hsts",
            -5,
            evidence=f"Cookie(s) missing Secure flag (mitigated by HSTS): {', '.join(other_missing_secure)}.",
        )

    if has_session:
        if all_sessions_have_samesite:
            return _make_test_entry(
                "Cookies",
                "cookies-secure-with-httponly-sessions-and-samesite",
                5,
                evidence="All cookies use Secure; session cookies use HttpOnly and SameSite.",
            )
        return _make_test_entry(
            "Cookies",
            "cookies-secure-with-httponly-sessions",
            0,
            evidence="All cookies use Secure and session cookies use HttpOnly.",
        )

    all_have_samesite = all(
        str(c.get("samesite") or "").strip().lower() in {"strict", "lax"} for c in cookies
    )
    if all_have_samesite:
        return _make_test_entry(
            "Cookies",
            "cookies-secure-with-httponly-sessions-and-samesite",
            5,
            evidence="All cookies use Secure and SameSite.",
        )
    return _make_test_entry(
        "Cookies",
        "cookies-secure-with-httponly-sessions",
        0,
        evidence="All observed cookies use Secure.",
    )


def _evaluate_hsts(
    http_tls: dict[str, Any],
    headers: dict[str, str],
    hsts_preload: dict[str, Any],
    *,
    waf_https_unreachable: bool,
) -> tuple[dict[str, Any], bool]:
    """Return (test_entry, hsts_protects_cookies)."""
    if waf_https_unreachable:
        return (
            _make_test_entry(
                "Strict-Transport-Security",
                "hsts-not-assessed",
                0,
                status="not_assessed",
                reason="HTTPS unreachable behind CDN/WAF; HSTS cannot be reliably assessed.",
            ),
            False,
        )

    https_supported = bool(http_tls.get("https_supported", True))
    if not https_supported:
        return (
            _make_test_entry(
                "Strict-Transport-Security",
                "hsts-not-implemented-no-https",
                -20,
                evidence="HTTPS is not supported on port 443.",
            ),
            False,
        )

    cert_status = str(http_tls.get("cert_status") or "unknown").strip().lower()
    if cert_status in _INVALID_CERT_STATUSES:
        return (
            _make_test_entry(
                "Strict-Transport-Security",
                "hsts-invalid-cert",
                -20,
                evidence=f"TLS certificate status is '{cert_status}'.",
            ),
            False,
        )

    hsts_raw = headers.get("strict-transport-security", "")
    if not hsts_raw:
        return (
            _make_test_entry(
                "Strict-Transport-Security",
                "hsts-not-implemented",
                -20,
                evidence="Strict-Transport-Security header missing.",
            ),
            False,
        )

    max_age: int | None = None
    max_age_invalid = False
    for segment in hsts_raw.split(";"):
        token = segment.strip()
        if not token or "=" not in token:
            continue
        k, v = token.split("=", 1)
        if k.strip().lower() == "max-age":
            cleaned_v = v.strip().strip("\"'")
            if cleaned_v.isdigit():
                max_age = int(cleaned_v)
            else:
                max_age_invalid = True

    if max_age is None or max_age_invalid:
        return (
            _make_test_entry(
                "Strict-Transport-Security",
                "hsts-header-invalid",
                -20,
                evidence=f"Invalid Strict-Transport-Security header: {hsts_raw}",
            ),
            False,
        )

    if max_age < HSTS_SIX_MONTHS_SECONDS:
        return (
            _make_test_entry(
                "Strict-Transport-Security",
                "hsts-implemented-max-age-less-than-six-months",
                -10,
                evidence=f"HSTS max-age={max_age}s is under 6 months ({HSTS_SIX_MONTHS_SECONDS}s).",
            ),
            False,
        )

    preload_status = str(hsts_preload.get("hsts_preload_status") or "").strip().lower()
    list_status = str(hsts_preload.get("list_status") or "").strip().lower()
    if preload_status not in {"skipped", "skipped_ip", "unavailable"} and list_status == "preloaded":
        return (
            _make_test_entry(
                "Strict-Transport-Security",
                "hsts-preloaded",
                5,
                evidence=f"Domain is HSTS-preloaded with max-age={max_age}s.",
            ),
            True,
        )

    return (
        _make_test_entry(
            "Strict-Transport-Security",
            "hsts-implemented-max-age-at-least-six-months",
            0,
            evidence=f"Strict-Transport-Security max-age={max_age}s (>= {HSTS_SIX_MONTHS_SECONDS}s).",
        ),
        True,
    )


def _evaluate_redirection(
    http_tls: dict[str, Any],
    *,
    waf_https_unreachable: bool,
) -> dict[str, Any]:
    if waf_https_unreachable:
        return _make_test_entry(
            "Redirection",
            "redirection-not-assessed",
            0,
            status="not_assessed",
            reason="HTTPS unreachable behind CDN/WAF; redirection cannot be reliably assessed.",
        )

    https_supported = bool(http_tls.get("https_supported", True))
    if not https_supported:
        return _make_test_entry(
            "Redirection",
            "redirection-not-to-https",
            -20,
            evidence="HTTPS is not supported on port 443.",
        )

    cert_status = str(http_tls.get("cert_status") or "unknown").strip().lower()
    if cert_status in _INVALID_CERT_STATUSES:
        return _make_test_entry(
            "Redirection",
            "redirection-invalid-cert",
            -20,
            evidence=f"TLS certificate status is '{cert_status}'.",
        )

    if "http_reachable" not in http_tls and "http_redirects_to_https" not in http_tls:
        return _make_test_entry(
            "Redirection",
            "redirection-not-assessed",
            0,
            status="not_assessed",
            reason="HTTP-to-HTTPS redirect telemetry was not recorded.",
        )

    http_reachable = http_tls.get("http_reachable")
    if http_reachable is False:
        return _make_test_entry(
            "Redirection",
            "redirection-not-needed-no-http",
            0,
            evidence="Plain HTTP port 80 is unreachable; HTTPS is served directly.",
        )

    http_status = http_tls.get("http_status_code")
    redirect_loc = http_tls.get("http_redirect_location")
    redirects_to_https = bool(http_tls.get("http_redirects_to_https", False))
    final_url = str(http_tls.get("final_url") or "")

    if isinstance(http_status, int) and not (300 <= http_status < 400):
        return _make_test_entry(
            "Redirection",
            "redirection-missing",
            -20,
            evidence=f"HTTP probe returned HTTP {http_status} without redirecting to HTTPS.",
        )

    if redirect_loc:
        loc_str = str(redirect_loc).strip()
        base_host = (urlsplit(final_url).hostname or "").lower()
        if not base_host:
            base_host = str(http_tls.get("hostname") or "").lower()
        resolved = urljoin(f"http://{base_host or 'example.com'}/", loc_str)
        loc_parsed = urlsplit(resolved)
        if loc_parsed.scheme.lower() != "https":
            if final_url.lower().startswith("https://") and redirects_to_https:
                return _make_test_entry(
                    "Redirection",
                    "redirection-not-to-https-on-initial-redirection",
                    -10,
                    evidence=f"Initial HTTP redirect did not target HTTPS ({loc_str}).",
                )
            return _make_test_entry(
                "Redirection",
                "redirection-not-to-https",
                -20,
                evidence=f"HTTP redirect targeted non-HTTPS URL: {loc_str}",
            )

        target_host = (loc_parsed.hostname or "").lower()
        if base_host and target_host and target_host != base_host:
            return _make_test_entry(
                "Redirection",
                "redirection-off-host-from-http",
                -5,
                evidence=f"Initial HTTP->HTTPS redirect points to a different host ({target_host} vs {base_host}).",
            )

        return _make_test_entry(
            "Redirection",
            "redirection-to-https",
            0,
            evidence=f"HTTP redirects directly to HTTPS ({loc_str}).",
        )

    if redirects_to_https:
        return _make_test_entry(
            "Redirection",
            "redirection-not-assessed",
            0,
            status="not_assessed",
            reason="Redirect Location chain detail not recorded; off-host redirect check not assessed.",
        )

    return _make_test_entry(
        "Redirection",
        "redirection-missing",
        -20,
        evidence="HTTP endpoint did not redirect to HTTPS.",
    )


def _evaluate_referrer_policy(headers: dict[str, str]) -> dict[str, Any]:
    raw = headers.get("referrer-policy", "")
    if not raw:
        return _make_test_entry(
            "Referrer-Policy",
            "referrer-policy-not-implemented",
            0,
            evidence="Referrer-Policy header not set.",
        )

    tokens = [part.strip().lower() for part in raw.split(",") if part.strip()]
    recognized = [
        tok
        for tok in tokens
        if tok in REFERRER_POLICY_PRIVATE
        or tok in REFERRER_POLICY_NEUTRAL
        or tok in REFERRER_POLICY_UNSAFE
    ]
    if not recognized:
        return _make_test_entry(
            "Referrer-Policy",
            "referrer-policy-header-invalid",
            -5,
            evidence=f"Invalid Referrer-Policy value: {raw}",
        )

    effective = recognized[-1]
    if effective in REFERRER_POLICY_PRIVATE:
        return _make_test_entry(
            "Referrer-Policy",
            "referrer-policy-private",
            5,
            evidence=f"Referrer-Policy set to private directive '{effective}'.",
        )
    if effective in REFERRER_POLICY_NEUTRAL:
        return _make_test_entry(
            "Referrer-Policy",
            "referrer-policy-no-referrer-when-downgrade",
            0,
            evidence=f"Referrer-Policy set to '{effective}'.",
        )
    return _make_test_entry(
        "Referrer-Policy",
        "referrer-policy-unsafe",
        -5,
        evidence=f"Referrer-Policy uses unsafe directive '{effective}'.",
    )


class _ScriptTagParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.scripts: list[dict[str, str | None]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() != "script":
            return
        attr_map = {str(k).lower(): v for k, v in attrs if k}
        if "src" in attr_map and attr_map["src"] is not None:
            self.scripts.append(
                {
                    "src": attr_map["src"].strip(),
                    "integrity": (attr_map.get("integrity") or "").strip() or None,
                }
            )


def _normalized_origin(url: str) -> tuple[str, str, int | None] | None:
    try:
        parsed = urlsplit(url)
    except ValueError:
        return None
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    if not scheme or not host:
        return None
    try:
        port = parsed.port
    except ValueError:
        return None
    if (scheme == "https" and port == 443) or (scheme == "http" and port == 80):
        port = None
    return (scheme, host, port)


def _evaluate_sri(
    http_tls: dict[str, Any],
    passive_checks: dict[str, Any],
    headers: dict[str, str],
) -> dict[str, Any]:
    ct = headers.get("content-type", "").lower()
    has_html_in_http = "html_snippet" in http_tls
    has_html_in_passive = "html_snippet" in passive_checks or "html" in passive_checks

    raw_html = (
        http_tls.get("html_snippet")
        if has_html_in_http
        else (passive_checks.get("html_snippet") if "html_snippet" in passive_checks else passive_checks.get("html"))
    )

    if ct and "text/html" not in ct and "application/xhtml+xml" not in ct:
        if not (isinstance(raw_html, str) and ("<html" in raw_html[:512].lower() or "<script" in raw_html[:1024].lower())):
            return _make_test_entry(
                "Subresource Integrity",
                "sri-not-implemented-response-not-html",
                0,
                evidence=f"Response Content-Type '{ct}' is not HTML.",
            )

    if not (has_html_in_http or has_html_in_passive) or not isinstance(raw_html, str):
        return _make_test_entry(
            "Subresource Integrity",
            "sri-not-assessed",
            0,
            status="not_assessed",
            reason="HTML response body was not retained for SRI inspection.",
        )

    if "\x00" in raw_html:
        return _make_test_entry(
            "Subresource Integrity",
            "sri-not-assessed",
            0,
            status="not_assessed",
            reason="Response body contains null bytes and cannot be parsed as HTML.",
        )

    parser = _ScriptTagParser()
    try:
        parser.feed(raw_html)
    except Exception:  # noqa: BLE001
        return _make_test_entry(
            "Subresource Integrity",
            "sri-not-assessed",
            0,
            status="not_assessed",
            reason="HTML response body failed to parse.",
        )

    # Unclosed tag left buffered in HTMLParser.rawdata indicates truncated/unparseable markup
    if getattr(parser, "rawdata", "") and "<" in str(parser.rawdata):
        return _make_test_entry(
            "Subresource Integrity",
            "sri-not-assessed",
            0,
            status="not_assessed",
            reason="HTML response body is truncated or unparseable.",
        )

    if not parser.scripts:
        return _make_test_entry(
            "Subresource Integrity",
            "sri-not-implemented-but-no-scripts-loaded",
            0,
            evidence="No external or src-backed <script> elements found.",
        )

    base_url = str(http_tls.get("final_url") or "https://example.com/")
    page_origin = _normalized_origin(base_url)

    external_scripts: list[tuple[str, bool, bool]] = []  # (url, is_https, has_sri)
    any_sri = False
    all_same_origin_secure = True

    for script in parser.scripts:
        src = script["src"] or ""
        if not src:
            continue
        low_src = src.lower()
        if low_src.startswith(("data:", "blob:", "javascript:")):
            external_scripts.append((src, False, False))
            all_same_origin_secure = False
            continue

        resolved = urljoin(base_url, src)
        script_origin = _normalized_origin(resolved)
        has_sri = bool(script["integrity"] and _SRI_HASH_RE.search(script["integrity"]))
        if has_sri:
            any_sri = True

        if page_origin is not None and script_origin == page_origin:
            if script_origin[0] != "https":
                all_same_origin_secure = False
            continue

        is_https = bool(script_origin and script_origin[0] == "https")
        external_scripts.append((resolved, is_https, has_sri))

    if not external_scripts:
        if all_same_origin_secure:
            return _make_test_entry(
                "Subresource Integrity",
                "sri-not-implemented-but-all-scripts-loaded-from-secure-origin",
                0,
                evidence="All scripts are loaded from the same secure origin.",
            )
        return _make_test_entry(
            "Subresource Integrity",
            "sri-not-implemented-and-external-scripts-not-loaded-securely",
            -50,
            evidence="Scripts are loaded over insecure http://.",
        )

    any_insecure_ext = any(not is_https for _, is_https, _ in external_scripts)
    all_ext_sri = all(has_sri for _, _, has_sri in external_scripts)

    if any_insecure_ext:
        if any_sri:
            return _make_test_entry(
                "Subresource Integrity",
                "sri-implemented-but-external-scripts-not-loaded-securely",
                -20,
                evidence="SRI used on some scripts, but external scripts load over insecure schemes.",
            )
        return _make_test_entry(
            "Subresource Integrity",
            "sri-not-implemented-and-external-scripts-not-loaded-securely",
            -50,
            evidence="External scripts load over insecure schemes without SRI.",
        )

    if all_ext_sri:
        return _make_test_entry(
            "Subresource Integrity",
            "sri-implemented-and-external-scripts-loaded-securely",
            5,
            evidence="All external scripts are loaded over HTTPS with valid SRI integrity hashes.",
        )

    return _make_test_entry(
        "Subresource Integrity",
        "sri-implemented-and-external-scripts-not-loaded-with-sri",
        -5,
        evidence="External HTTPS script(s) loaded without SRI integrity attributes.",
    )


def _evaluate_xcto(headers: dict[str, str]) -> dict[str, Any]:
    raw = headers.get("x-content-type-options", "")
    if not raw:
        return _make_test_entry(
            "X-Content-Type-Options",
            "x-content-type-options-not-implemented",
            -5,
            evidence="X-Content-Type-Options header missing.",
        )
    if raw.lower() == "nosniff":
        return _make_test_entry(
            "X-Content-Type-Options",
            "x-content-type-options-nosniff",
            0,
            evidence="X-Content-Type-Options set to nosniff.",
        )
    return _make_test_entry(
        "X-Content-Type-Options",
        "x-content-type-options-header-invalid",
        -5,
        evidence=f"Invalid X-Content-Type-Options value: {raw}",
    )


def _evaluate_xfo(headers: dict[str, str], *, csp_has_frame_ancestors: bool) -> dict[str, Any]:
    if csp_has_frame_ancestors:
        return _make_test_entry(
            "X-Frame-Options",
            "x-frame-options-implemented-via-csp",
            5,
            evidence="Clickjacking protection enforced via CSP frame-ancestors.",
        )
    raw = headers.get("x-frame-options", "")
    if not raw:
        return _make_test_entry(
            "X-Frame-Options",
            "x-frame-options-not-implemented",
            -20,
            evidence="Neither X-Frame-Options nor CSP frame-ancestors is present.",
        )
    upper = raw.upper()
    if upper in {"DENY", "SAMEORIGIN"}:
        return _make_test_entry(
            "X-Frame-Options",
            "x-frame-options-sameorigin-or-deny",
            5,
            evidence=f"X-Frame-Options set to {upper}.",
        )
    if upper.startswith("ALLOW-FROM ") and len(upper.split(None, 1)) == 2:
        return _make_test_entry(
            "X-Frame-Options",
            "x-frame-options-allow-from-origin",
            0,
            evidence=f"X-Frame-Options uses legacy ALLOW-FROM: {raw}",
        )
    return _make_test_entry(
        "X-Frame-Options",
        "x-frame-options-header-invalid",
        -20,
        evidence=f"Invalid X-Frame-Options value: {raw}",
    )


def _evaluate_corp(headers: dict[str, str]) -> dict[str, Any]:
    raw = headers.get("cross-origin-resource-policy", "")
    if not raw:
        return _make_test_entry(
            "Cross-Origin-Resource-Policy",
            "corp-not-implemented",
            0,
            evidence="Cross-Origin-Resource-Policy header not set.",
        )
    low = raw.lower()
    if low == "same-origin":
        return _make_test_entry(
            "Cross-Origin-Resource-Policy",
            "corp-implemented-with-same-origin",
            10,
            evidence="Cross-Origin-Resource-Policy set to same-origin.",
        )
    if low == "same-site":
        return _make_test_entry(
            "Cross-Origin-Resource-Policy",
            "corp-implemented-with-same-site",
            10,
            evidence="Cross-Origin-Resource-Policy set to same-site.",
        )
    if low == "cross-origin":
        return _make_test_entry(
            "Cross-Origin-Resource-Policy",
            "corp-implemented-with-cross-origin",
            0,
            evidence="Cross-Origin-Resource-Policy set to cross-origin.",
        )
    return _make_test_entry(
        "Cross-Origin-Resource-Policy",
        "corp-header-invalid",
        -5,
        evidence=f"Invalid Cross-Origin-Resource-Policy value: {raw}",
    )


def _evaluate_coep(headers: dict[str, str]) -> dict[str, Any]:
    raw = headers.get("cross-origin-embedder-policy", "")
    if not raw:
        return _make_test_entry(
            "Cross-Origin-Embedder-Policy",
            "coep-not-implemented",
            0,
            evidence="Cross-Origin-Embedder-Policy header not set.",
        )
    low = raw.lower()
    if low == "require-corp":
        return _make_test_entry(
            "Cross-Origin-Embedder-Policy",
            "coep-implemented-with-require-corp",
            10,
            evidence="Cross-Origin-Embedder-Policy set to require-corp.",
        )
    if low == "credentialless":
        return _make_test_entry(
            "Cross-Origin-Embedder-Policy",
            "coep-implemented-with-credentialless",
            10,
            evidence="Cross-Origin-Embedder-Policy set to credentialless.",
        )
    if low == "unsafe-none":
        return _make_test_entry(
            "Cross-Origin-Embedder-Policy",
            "coep-implemented-with-unsafe-none",
            0,
            evidence="Cross-Origin-Embedder-Policy set to unsafe-none.",
        )
    return _make_test_entry(
        "Cross-Origin-Embedder-Policy",
        "coep-header-invalid",
        -5,
        evidence=f"Invalid Cross-Origin-Embedder-Policy value: {raw}",
    )


def _evaluate_coop(headers: dict[str, str]) -> dict[str, Any]:
    raw = headers.get("cross-origin-opener-policy", "")
    if not raw:
        return _make_test_entry(
            "Cross-Origin-Opener-Policy",
            "coop-not-implemented",
            0,
            evidence="Cross-Origin-Opener-Policy header not set.",
        )
    low = raw.lower()
    if low == "same-origin":
        return _make_test_entry(
            "Cross-Origin-Opener-Policy",
            "coop-implemented-with-same-origin",
            10,
            evidence="Cross-Origin-Opener-Policy set to same-origin.",
        )
    if low == "same-origin-allow-popups":
        return _make_test_entry(
            "Cross-Origin-Opener-Policy",
            "coop-implemented-with-same-origin-allow-popups",
            10,
            evidence="Cross-Origin-Opener-Policy set to same-origin-allow-popups.",
        )
    if low == "noopener-allow-popups":
        return _make_test_entry(
            "Cross-Origin-Opener-Policy",
            "coop-implemented-with-noopener-allow-popups",
            10,
            evidence="Cross-Origin-Opener-Policy set to noopener-allow-popups.",
        )
    if low == "unsafe-none":
        return _make_test_entry(
            "Cross-Origin-Opener-Policy",
            "coop-implemented-with-unsafe-none",
            0,
            evidence="Cross-Origin-Opener-Policy set to unsafe-none.",
        )
    return _make_test_entry(
        "Cross-Origin-Opener-Policy",
        "coop-header-invalid",
        -5,
        evidence=f"Invalid Cross-Origin-Opener-Policy value: {raw}",
    )


def _not_graded_result(reason: str) -> dict[str, Any]:
    tests = [
        _make_test_entry(
            name,
            f"{name.lower().replace(' ', '-')}-not-assessed",
            0,
            status="not_assessed",
            reason=reason,
        )
        for name in TEST_NAMES
    ]
    return {
        "grade": "not_graded",
        "score": None,
        "score_after_penalties": None,
        "bonus_applied": False,
        "tests": tests,
        "partial": True,
        "not_assessed_count": len(tests),
        "rubric_version": RUBRIC_VERSION,
        "disclaimer": HEADER_GRADE_DISCLAIMER,
        "not_graded_reason": reason,
    }


def _has_waf_interference(http_tls: dict[str, Any], cdn_context: dict[str, Any]) -> bool:
    if cdn_context.get("waf_interference_suspected"):
        return True
    cdn_waf = bool(cdn_context.get("cdn_waf_detected", False))
    if not cdn_waf:
        return False
    if http_tls.get("status_code") == 403 or http_tls.get("waf_detected"):
        return True
    combined_errors = " ".join(str(http_tls.get(k) or "") for k in ("tls_error", "http_error")).lower()
    return any(sig in combined_errors for sig in _WAF_ERROR_SIGNATURES)


def grade_headers(
    http_tls: dict[str, Any] | None,
    passive_checks: dict[str, Any] | None = None,
    hsts_preload: dict[str, Any] | None = None,
    cdn_context: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Compute an Observatory-style per-header grade from already-collected scan data."""
    http_dict = http_tls if isinstance(http_tls, dict) else {}
    passive_dict = passive_checks if isinstance(passive_checks, dict) else {}
    preload_dict = hsts_preload if isinstance(hsts_preload, dict) else {}
    cdn_dict = cdn_context if isinstance(cdn_context, dict) else {}

    headers = _normalize_headers(http_dict)
    has_response_data = bool(
        http_dict.get("reachable") is True
        or (
            "reachable" not in http_dict
            and (http_dict.get("status_code") is not None or headers or http_dict.get("https_supported") is not None)
        )
    )
    if not http_dict or http_dict.get("reachable") is False or not has_response_data:
        return _not_graded_result("Main-page HTTP response was not obtained.")

    waf_interference = _has_waf_interference(http_dict, cdn_dict)
    https_supported = bool(http_dict.get("https_supported", True))
    status_code = http_dict.get("status_code")
    waf_blocked_main_page = (
        status_code in {403, 429}
        and https_supported
        and (
            waf_interference
            or bool(http_dict.get("waf_detected"))
            or bool(cdn_dict.get("waf_detected"))
            or "cf-mitigated" in headers
            or "x-sucuri-id" in headers
        )
    )
    if waf_blocked_main_page:
        return _not_graded_result("Main-page fetch was blocked by a WAF or rate limiter.")

    waf_https_unreachable = waf_interference and not https_supported

    csp_entry, csp_has_frame_ancestors = _evaluate_csp(headers)
    hsts_entry, hsts_protects_cookies = _evaluate_hsts(
        http_dict,
        headers,
        preload_dict,
        waf_https_unreachable=waf_https_unreachable,
    )
    redirection_entry = _evaluate_redirection(
        http_dict,
        waf_https_unreachable=waf_https_unreachable,
    )
    cookies_entry = _evaluate_cookies(
        http_dict,
        passive_dict,
        hsts_protects_cookies=hsts_protects_cookies,
    )
    referrer_entry = _evaluate_referrer_policy(headers)
    sri_entry = _evaluate_sri(http_dict, passive_dict, headers)
    xcto_entry = _evaluate_xcto(headers)
    xfo_entry = _evaluate_xfo(headers, csp_has_frame_ancestors=csp_has_frame_ancestors)
    corp_entry = _evaluate_corp(headers)
    coep_entry = _evaluate_coep(headers)
    coop_entry = _evaluate_coop(headers)
    cors_entry = _make_test_entry(
        "CORS",
        "cors-not-assessed",
        0,
        status="not_assessed",
        reason="Requires an active cross-origin probe request, which this passive scanner does not send.",
    )

    tests = [
        csp_entry,
        cookies_entry,
        redirection_entry,
        referrer_entry,
        hsts_entry,
        sri_entry,
        xcto_entry,
        xfo_entry,
        corp_entry,
        coep_entry,
        coop_entry,
        cors_entry,
    ]

    assessed_tests = [t for t in tests if t["status"] == "assessed"]
    negative_sum = sum(t["modifier"] for t in assessed_tests if t["modifier"] < 0)
    positive_sum = sum(t["modifier"] for t in assessed_tests if t["modifier"] > 0)

    raw_after_penalties = 100 + negative_sum
    score_after_penalties = max(MIN_SCORE, min(MAX_SCORE, raw_after_penalties))
    bonus_applied = raw_after_penalties >= BONUS_THRESHOLD

    final_score = raw_after_penalties + positive_sum if bonus_applied else raw_after_penalties
    final_score = max(MIN_SCORE, min(MAX_SCORE, final_score))
    grade = score_to_letter_grade(final_score)

    not_assessed_count = sum(1 for t in tests if t["status"] == "not_assessed")
    partial = not_assessed_count > 0

    return {
        "grade": grade,
        "score": final_score,
        "score_after_penalties": score_after_penalties,
        "bonus_applied": bonus_applied,
        "tests": tests,
        "partial": partial,
        "not_assessed_count": not_assessed_count,
        "rubric_version": RUBRIC_VERSION,
        "disclaimer": HEADER_GRADE_DISCLAIMER,
    }


def format_header_grade_label(header_grade: dict[str, Any] | None) -> str:
    """Format a concise human-readable header grade label, e.g. 'B+ (82) (partial, 3 tests not assessed)'."""
    if not isinstance(header_grade, dict) or not header_grade:
        return "not graded"
    grade = str(header_grade.get("grade") or "not_graded")
    if grade == "not_graded":
        return "not graded"
    score = header_grade.get("score")
    base = f"{grade} ({int(score)})" if score is not None else grade
    if header_grade.get("partial"):
        tests = header_grade.get("tests") or []
        na_count = header_grade.get("not_assessed_count")
        if na_count is None:
            na_count = sum(1 for t in tests if isinstance(t, dict) and t.get("status") == "not_assessed")
        noun = "test" if int(na_count) == 1 else "tests"
        return f"{base} (partial, {int(na_count)} {noun} not assessed)"
    return base


def build_header_grade_ai_summary(
    header_grade: dict[str, Any] | None,
    *,
    minimal: bool = False,
) -> dict[str, Any]:
    """Extract an untrusted-data summary of header_grade for advisor and assistant payloads."""
    if not isinstance(header_grade, dict) or not header_grade:
        return {
            "grade": "not_graded",
            "score": None,
            "partial": True,
            "failing_tests": [],
        }

    tests = [t for t in (header_grade.get("tests") or []) if isinstance(t, dict)]
    failing_tests: list[dict[str, Any]] = []
    for t in tests:
        if t.get("status") == "assessed" and int(t.get("modifier") or 0) < 0:
            item: dict[str, Any] = {
                "name": str(t.get("name") or "")[:80],
                "result": str(t.get("result") or "")[:100],
                "modifier": int(t.get("modifier") or 0),
            }
            if not minimal and t.get("evidence"):
                # Minimal mode omits all raw header values and evidence strings.
                item["evidence"] = str(t["evidence"])[:200]
            failing_tests.append(item)

    not_assessed = [
        str(t.get("name") or "")[:80]
        for t in tests
        if t.get("status") == "not_assessed"
    ]
    return {
        "grade": str(header_grade.get("grade") or "not_graded")[:24],
        "score": header_grade.get("score"),
        "score_after_penalties": header_grade.get("score_after_penalties"),
        "bonus_applied": bool(header_grade.get("bonus_applied", False)),
        "partial": bool(header_grade.get("partial", False)),
        "failing_tests": failing_tests,
        "not_assessed_tests": not_assessed,
        "disclaimer": str(header_grade.get("disclaimer") or HEADER_GRADE_DISCLAIMER),
    }


__all__ = [
    "ANTI_CSRF_COOKIE_PATTERNS",
    "HEADER_GRADE_DISCLAIMER",
    "HSTS_SIX_MONTHS_SECONDS",
    "OBSERVATORY_RUBRIC",
    "REFERRER_POLICY_NEUTRAL",
    "REFERRER_POLICY_PRIVATE",
    "REFERRER_POLICY_UNSAFE",
    "RUBRIC_VERSION",
    "SESSION_COOKIE_PATTERNS",
    "TEST_NAMES",
    "build_header_grade_ai_summary",
    "format_header_grade_label",
    "grade_headers",
    "score_to_letter_grade",
]
