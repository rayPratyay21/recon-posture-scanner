"""Deterministic 0-100 security posture scoring engine."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from typing import Any

from scanner.breach_leak import (
    MAX_BREACH_LEAK_TOTAL_DEDUCTION,
    evaluate_breach_leak_findings,
)
from scanner.caa_check import evaluate_caa_findings
from scanner.email_auth import evaluate_email_auth_findings
from scanner.hsts_preload import evaluate_hsts_preload_findings
from scanner.origin_discovery import (
    MAX_ORIGIN_DISCOVERY_TOTAL_DEDUCTION,
    evaluate_origin_exposure_findings,
)

SENSITIVE_PORTS: dict[int, str] = {
    21: "FTP",
    22: "SSH",
    445: "SMB",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
}

SEVERITY_ORDER: dict[str, int] = {
    "Critical": 0,
    "High": 1,
    "Medium": 2,
    "Low": 3,
    "Info": 4,
}

_VERSION_IN_HEADER_RE = re.compile(r"/\d+(?:\.\d+)*|\b\d+\.\d+(?:\.\d+)*\b")
MAX_CVES_PER_TECH: int = 5
MAX_CVE_TOTAL_DEDUCTION: int = 40
TAKEOVER_POINTS_PER_CANDIDATE: int = 15
MAX_TAKEOVER_TOTAL_DEDUCTION: int = 45
MAX_EMAIL_AUTH_TOTAL_DEDUCTION: int = 40
MAX_SECURITY_TXT_TOTAL_DEDUCTION: int = 8
_WAF_BLOCK_ERROR_SIGNATURES: tuple[str, ...] = (
    "handshake failure",
    "handshake_failure",
    "alert handshake",
    "connection reset",
    "connection aborted",
    "forcibly closed",
    "eof occurred in violation of protocol",
)


def _looks_like_waf_block(http_tls: dict[str, Any]) -> bool:
    """Return True when TLS/HTTP errors or status code 403 suggest CDN/WAF edge blocking."""
    if not http_tls:
        return False
    if http_tls.get("status_code") == 403:
        return True
    combined_errors = " ".join(
        str(http_tls.get(key) or "") for key in ("tls_error", "http_error")
    ).lower()
    return any(sig in combined_errors for sig in _WAF_BLOCK_ERROR_SIGNATURES)


@dataclass(frozen=True)
class Finding:
    """Single deterministic deduction or informational finding."""

    rule_id: str
    category: str
    severity: str
    points_deducted: int
    title: str
    evidence: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def compute_grade(score: int) -> str:
    """Map numeric 0-100 posture score to an A-F letter grade."""
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def compute_risk_level(score: int) -> str:
    """Map numeric 0-100 posture score to a qualitative risk level."""
    if score >= 90:
        return "Low"
    if score >= 75:
        return "Moderate"
    if score >= 60:
        return "Elevated"
    if score >= 40:
        return "High"
    return "Critical"


def _normalize_headers(headers: dict[str, Any] | None) -> dict[str, str]:
    if not headers:
        return {}
    return {str(k).lower(): str(v) for k, v in headers.items() if v is not None}


def _has_csp_frame_ancestors(csp_value: str) -> bool:
    if not csp_value:
        return False
    directives = [part.strip().lower() for part in csp_value.split(";")]
    return any(d == "frame-ancestors" or d.startswith("frame-ancestors ") for d in directives)


def _is_weak_tls_version(tls_version: str | None) -> bool:
    if not tls_version:
        return False
    normalized = tls_version.strip().lower().replace(" ", "")
    weak_prefixes = ("ssl", "tlsv1.0", "tlsv1.1", "tls1.0", "tls1.1")
    if normalized in {"tlsv1", "tls1"}:
        return True
    return normalized.startswith(weak_prefixes)


def _evaluate_tls_and_transport(
    http_tls: dict[str, Any],
    headers: dict[str, str],
    findings: list[Finding],
    waf_interference_suspected: bool = False,
) -> None:
    https_supported = bool(http_tls.get("https_supported", False))
    if not https_supported:
        if waf_interference_suspected:
            findings.append(
                Finding(
                    rule_id="TLS_UNREACHABLE_BEHIND_CDN",
                    category="TLS & Transport",
                    severity="Info",
                    points_deducted=2,
                    title="HTTPS unreachable behind CDN/WAF (suspected edge interference)",
                    evidence=(
                        http_tls.get("tls_error")
                        or http_tls.get("http_error")
                        or "CDN/WAF edge returned a block or reset signature during HTTPS inspection."
                    ),
                    remediation=(
                        "This looks like edge interference rather than a confirmed TLS outage. "
                        "Verify HTTPS directly from an allowlisted IP or review CDN/WAF TLS and bot-protection rules."
                    ),
                )
            )
            return
        findings.append(
            Finding(
                rule_id="TLS_NO_HTTPS",
                category="TLS & Transport",
                severity="Critical",
                points_deducted=25,
                title="HTTPS is not supported or unreachable",
                evidence=http_tls.get("tls_error") or "No valid HTTPS endpoint responded on port 443.",
                remediation="Enable HTTPS with a valid TLS 1.2/1.3 certificate from a trusted CA and redirect all HTTP traffic to HTTPS.",
            )
        )
        return

    cert_status = str(http_tls.get("cert_status", "unknown")).lower()
    days_until_expiry = http_tls.get("cert_days_remaining")
    cert_invalid = cert_status in {"expired", "invalid", "hostname_mismatch", "self_signed", "untrusted"} or (
        isinstance(days_until_expiry, (int, float)) and days_until_expiry < 0
    )
    if cert_invalid:
        findings.append(
            Finding(
                rule_id="TLS_INVALID_CERT",
                category="TLS & Transport",
                severity="Critical",
                points_deducted=25,
                title="Expired or invalid TLS certificate",
                evidence=f"Certificate status: {cert_status}"
                + (f" ({days_until_expiry} days remaining)" if days_until_expiry is not None else ""),
                remediation="Renew or replace the TLS certificate with a valid, trusted certificate matching the target hostname.",
            )
        )

    tls_version = http_tls.get("tls_version")
    if _is_weak_tls_version(tls_version):
        findings.append(
            Finding(
                rule_id="TLS_WEAK_PROTOCOL",
                category="TLS & Transport",
                severity="High",
                points_deducted=15,
                title=f"Deprecated TLS protocol version negotiated ({tls_version})",
                evidence=f"Server negotiated {tls_version}, which is below TLS 1.2.",
                remediation="Disable SSLv3, TLS 1.0, and TLS 1.1 on the server/load balancer and enforce TLS 1.2 and TLS 1.3 only.",
            )
        )

    hsts = headers.get("strict-transport-security", "")
    if not hsts.strip():
        findings.append(
            Finding(
                rule_id="TLS_MISSING_HSTS",
                category="TLS & Transport",
                severity="Medium",
                points_deducted=8,
                title="Missing Strict-Transport-Security (HSTS) header",
                evidence="HTTPS response did not include a Strict-Transport-Security header.",
                remediation="Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains' over HTTPS responses.",
            )
        )


def _evaluate_whois(whois_data: dict[str, Any], findings: list[Finding]) -> None:
    if not whois_data:
        return

    days_left = whois_data.get("days_until_expiration")
    if isinstance(days_left, (int, float)) and days_left <= 30:
        findings.append(
            Finding(
                rule_id="WHOIS_EXPIRING_SOON",
                category="Domain & WHOIS Hygiene",
                severity="High",
                points_deducted=10,
                title="Domain registration expiring within 30 days",
                evidence=f"Domain expires in {int(days_left)} day(s) ({whois_data.get('expiration_date') or 'unknown date'}).",
                remediation="Renew the domain registration immediately and enable auto-renew with registrar lock.",
            )
        )

    dnssec_status = str(whois_data.get("dnssec_status", "unknown")).lower()
    if dnssec_status in {"unsigned", "disabled", "false", "no"}:
        findings.append(
            Finding(
                rule_id="WHOIS_DNSSEC_UNSIGNED",
                category="Domain & WHOIS Hygiene",
                severity="Low",
                points_deducted=3,
                title="DNSSEC is unsigned or disabled",
                evidence=f"DNSSEC status reported as '{whois_data.get('dnssec_status')}'.",
                remediation="Enable DNSSEC at your DNS provider and publish the DS record at your domain registrar.",
            )
        )


def _evaluate_headers_and_tech(
    http_tls: dict[str, Any],
    headers: dict[str, str],
    tech_stack: list[dict[str, Any]],
    findings: list[Finding],
) -> None:
    if not http_tls.get("reachable", True) and not headers:
        return

    csp = headers.get("content-security-policy", "").strip()
    if not csp:
        findings.append(
            Finding(
                rule_id="HDR_MISSING_CSP",
                category="Security Headers & Tech Exposure",
                severity="Medium",
                points_deducted=8,
                title="Missing Content-Security-Policy header",
                evidence="HTTP response did not include a Content-Security-Policy header.",
                remediation="Define a restrictive Content-Security-Policy (e.g., limiting script-src, object-src, and base-uri).",
            )
        )

    xfo = headers.get("x-frame-options", "").strip()
    if not xfo and not _has_csp_frame_ancestors(csp):
        findings.append(
            Finding(
                rule_id="HDR_MISSING_XFO",
                category="Security Headers & Tech Exposure",
                severity="Low",
                points_deducted=5,
                title="Missing clickjacking protection (X-Frame-Options / frame-ancestors)",
                evidence="Neither X-Frame-Options nor CSP frame-ancestors directive was present.",
                remediation="Set 'X-Frame-Options: DENY' (or SAMEORIGIN) and include 'frame-ancestors' in Content-Security-Policy.",
            )
        )

    xcto = headers.get("x-content-type-options", "").strip().lower()
    if xcto != "nosniff":
        findings.append(
            Finding(
                rule_id="HDR_MISSING_XCTO",
                category="Security Headers & Tech Exposure",
                severity="Low",
                points_deducted=4,
                title="Missing or misconfigured X-Content-Type-Options header",
                evidence=f"X-Content-Type-Options was '{headers.get('x-content-type-options', 'missing')}' instead of 'nosniff'.",
                remediation="Set 'X-Content-Type-Options: nosniff' on all HTTP responses.",
            )
        )

    referrer_policy = headers.get("referrer-policy", "").strip()
    if not referrer_policy:
        findings.append(
            Finding(
                rule_id="HDR_MISSING_REFERRER_POLICY",
                category="Security Headers & Tech Exposure",
                severity="Low",
                points_deducted=3,
                title="Missing Referrer-Policy header",
                evidence="HTTP response did not include a Referrer-Policy header.",
                remediation="Set 'Referrer-Policy: strict-origin-when-cross-origin' or stricter.",
            )
        )

    disclosure_evidence: list[str] = []
    server_hdr = headers.get("server", "").strip()
    if server_hdr and _VERSION_IN_HEADER_RE.search(server_hdr):
        disclosure_evidence.append(f"Server: {server_hdr}")

    for hdr_name in ("x-powered-by", "x-aspnet-version", "x-generator"):
        val = headers.get(hdr_name, "").strip()
        if val:
            disclosure_evidence.append(f"{hdr_name}: {val}")

    for tech in tech_stack:
        version = str(tech.get("version") or "").strip()
        category = str(tech.get("category") or "")
        name = str(tech.get("name") or "")
        if version and category in {"Web Server", "CMS", "Backend"}:
            disclosure_evidence.append(f"{name} {version} ({category})")

    if disclosure_evidence:
        unique_evidence = list(dict.fromkeys(disclosure_evidence))
        findings.append(
            Finding(
                rule_id="TECH_VERSION_DISCLOSURE",
                category="Security Headers & Tech Exposure",
                severity="Low",
                points_deducted=4,
                title="Verbose server, backend, or CMS version disclosure",
                evidence="; ".join(unique_evidence[:5]),
                remediation="Strip version numbers from Server headers, remove X-Powered-By/X-Generator headers, and disable CMS version meta tags.",
            )
        )


def _evaluate_cookies(passive_checks: dict[str, Any], findings: list[Finding]) -> None:
    cookies = passive_checks.get("cookies") or []
    missing_secure: list[str] = []
    missing_httponly: list[str] = []

    for cookie in cookies:
        if not cookie.get("is_session_cookie"):
            continue
        name = str(cookie.get("name") or "unnamed")
        if not cookie.get("secure", False):
            missing_secure.append(name)
        if not cookie.get("httponly", False):
            missing_httponly.append(name)

    if missing_secure:
        findings.append(
            Finding(
                rule_id="COOKIE_MISSING_SECURE",
                category="Cookies",
                severity="Medium",
                points_deducted=6,
                title="Session/auth cookie missing Secure flag",
                evidence=f"Cookies without Secure attribute: {', '.join(missing_secure)}",
                remediation="Add the 'Secure' attribute to all session and authentication cookies so they are only sent over HTTPS.",
            )
        )

    if missing_httponly:
        findings.append(
            Finding(
                rule_id="COOKIE_MISSING_HTTPONLY",
                category="Cookies",
                severity="Medium",
                points_deducted=6,
                title="Session/auth cookie missing HttpOnly flag",
                evidence=f"Cookies without HttpOnly attribute: {', '.join(missing_httponly)}",
                remediation="Add the 'HttpOnly' attribute to session and authentication cookies to prevent client-side script access.",
            )
        )


def _evaluate_exposed_paths(passive_checks: dict[str, Any], findings: list[Finding]) -> None:
    exposed_paths = passive_checks.get("exposed_paths") or []
    for item in exposed_paths:
        if not item.get("exposed"):
            continue
        status_code = item.get("status_code")
        if status_code in {403, 429}:
            continue
        path = str(item.get("path") or "unknown")
        status_code = item.get("status_code")
        sig = item.get("signature_matched") or "sensitive content signature"
        safe_id = re.sub(r"[^A-Z0-9]+", "_", path.upper()).strip("_") or "PATH"
        findings.append(
            Finding(
                rule_id=f"EXPOSED_PATH_{safe_id}",
                category="Exposed Paths & Ports",
                severity="Critical",
                points_deducted=25,
                title=f"Publicly accessible sensitive path: {path}",
                evidence=f"GET/HEAD {path} returned HTTP {status_code} matching {sig}.",
                remediation=f"Immediately restrict public web access to {path}, remove sensitive artifacts from web root, and rotate any potentially exposed credentials.",
            )
        )


def _quote_security_txt_line(prefix: str, line: str | None, fallback: str) -> str:
    """Format evidence quoting the offending security.txt line, truncated to 200 chars."""
    raw = str(line or "").strip()
    if not raw:
        return fallback
    quoted = raw if len(raw) <= 200 else raw[:197] + "..."
    text = f"{prefix}'{quoted}'"
    if len(text) > 200:
        return text[:197] + "..."
    return text


def _first_matching_line(items: list[Any], *, codes: set[str] | None = None, exclude_codes: set[str] | None = None) -> str | None:
    for item in items:
        if not isinstance(item, dict):
            continue
        code = str(item.get("code") or "")
        if codes is not None and code not in codes:
            continue
        if exclude_codes is not None and code in exclude_codes:
            continue
        line = item.get("line")
        if isinstance(line, str) and line.strip():
            return line.strip()
    return None


def _evaluate_security_txt(passive_checks: dict[str, Any], findings: list[Finding]) -> None:
    """Evaluate RFC 9116 security.txt checks and cap module deductions at -8."""
    sec_txt = passive_checks.get("security_txt")
    if not sec_txt or not isinstance(sec_txt, dict):
        return

    overall_status = str(sec_txt.get("status") or "").strip().lower()
    if overall_status == "unreachable":
        return

    category = "Security Policy (security.txt)"
    present = bool(sec_txt.get("present", False))

    if not present:
        waf_unknown = bool(
            sec_txt.get("waf_blocked")
            or overall_status == "unknown"
            or (sec_txt.get("waf_signals") or [])
            or sec_txt.get("status_code") in {403, 429}
        )
        if waf_unknown:
            signals = ", ".join(str(s) for s in (sec_txt.get("waf_signals") or []))
            detail = f" ({signals})" if signals else f" (HTTP {sec_txt.get('status_code')})"
            findings.append(
                Finding(
                    rule_id="SECTXT_MISSING",
                    category=category,
                    severity="Info",
                    points_deducted=0,
                    title="security.txt availability unknown due to WAF or rate-limiting",
                    evidence=f"security.txt paths returned a WAF/rate-limit response{detail}; missing status cannot be confirmed.",
                    remediation=(
                        "Verify /.well-known/security.txt directly from an allowlisted IP or review "
                        "WAF/bot rules on /.well-known/security.txt and /security.txt."
                    ),
                )
            )
            return

        findings.append(
            Finding(
                rule_id="SECTXT_MISSING",
                category=category,
                severity="Low",
                points_deducted=2,
                title="Missing security.txt file",
                evidence="Neither /.well-known/security.txt nor /security.txt returned a valid security.txt file.",
                remediation=(
                    "Add Contact: mailto:security@example.com and Expires: 2027-12-31T23:59:59Z "
                    "to /.well-known/security.txt. securitytxt.org can generate one."
                ),
            )
        )
        return

    raw_findings: list[Finding] = []
    location = sec_txt.get("location")
    path = sec_txt.get("path")
    final_url = sec_txt.get("final_url")

    if location == "legacy" or (not location and path == "/security.txt"):
        raw_findings.append(
            Finding(
                rule_id="SECTXT_LEGACY_LOCATION_ONLY",
                category=category,
                severity="Low",
                points_deducted=1,
                title="security.txt is served only at legacy /security.txt location",
                evidence=_quote_security_txt_line(
                    "Legacy location used: ",
                    str(final_url or path or "/security.txt"),
                    "security.txt found at /security.txt while /.well-known/security.txt was missing.",
                ),
                remediation=(
                    "Serve security.txt at /.well-known/security.txt per RFC 9116 (and optionally redirect /security.txt there)."
                ),
            )
        )

    https_ok = sec_txt.get("https")
    redirected_to_http = bool(sec_txt.get("redirected_to_http", False))
    final_is_http = isinstance(final_url, str) and final_url.lower().startswith("http://")
    if https_ok is False or redirected_to_http or final_is_http:
        reason_prefix = "Redirected to HTTP: " if redirected_to_http else "Fetched over HTTP: "
        raw_findings.append(
            Finding(
                rule_id="SECTXT_NOT_HTTPS",
                category=category,
                severity="Low",
                points_deducted=2,
                title="security.txt fetched over HTTP or redirected to HTTP",
                evidence=_quote_security_txt_line(
                    reason_prefix,
                    str(final_url or path or ""),
                    "security.txt was served or redirected over unencrypted HTTP.",
                ),
                remediation=(
                    "Serve /.well-known/security.txt exclusively over HTTPS and ensure redirects stay on HTTPS."
                ),
            )
        )

    parsed = sec_txt.get("parsed")
    parsed_dict = parsed if isinstance(parsed, dict) else {}
    parsed_status = str(parsed_dict.get("status") or overall_status or "").lower()
    too_large = parsed_status == "too_large" or overall_status == "too_large"

    if parsed_dict and not too_large:
        expires = parsed_dict.get("expires") or {}
        exp_status = str(expires.get("status") or "").lower()
        errors = parsed_dict.get("errors") or []
        warnings = parsed_dict.get("warnings") or []

        if exp_status == "expired":
            exp_line = _first_matching_line(errors, codes={"expired"}) or (
                f"Expires: {expires.get('value')}" if expires.get("value") else None
            )
            raw_findings.append(
                Finding(
                    rule_id="SECTXT_EXPIRED",
                    category=category,
                    severity="Medium",
                    points_deducted=4,
                    title="security.txt Expires timestamp is in the past",
                    evidence=_quote_security_txt_line(
                        "Expired line: ",
                        exp_line,
                        "security.txt Expires timestamp is in the past.",
                    ),
                    remediation=(
                        "Update Expires in /.well-known/security.txt to a valid RFC 3339 date less than a year ahead "
                        "(e.g., Expires: 2027-12-31T23:59:59Z)."
                    ),
                )
            )

        non_expiry_errors = [
            err for err in errors
            if not (isinstance(err, dict) and err.get("code") == "expired")
        ]
        if non_expiry_errors or (parsed_status == "invalid" and exp_status != "expired"):
            err_line = _first_matching_line(errors, exclude_codes={"expired"})
            fallback_msg = "security.txt is missing a valid Contact or Expires field, or failed RFC 9116 validation."
            if non_expiry_errors and isinstance(non_expiry_errors[0], dict) and non_expiry_errors[0].get("message"):
                fallback_msg = str(non_expiry_errors[0]["message"])[:200]
            raw_findings.append(
                Finding(
                    rule_id="SECTXT_INVALID",
                    category=category,
                    severity="Low",
                    points_deducted=3,
                    title="security.txt is present but invalid per RFC 9116",
                    evidence=_quote_security_txt_line(
                        "Invalid line: ",
                        err_line,
                        fallback_msg,
                    ),
                    remediation=(
                        "Add Contact: mailto:security@example.com and Expires: 2027-12-31T23:59:59Z "
                        "to /.well-known/security.txt. securitytxt.org can generate one."
                    ),
                )
            )

        days_rem = expires.get("days_remaining")
        if exp_status == "too_far" or (
            exp_status == "valid" and isinstance(days_rem, (int, float)) and 0 <= days_rem < 30
        ):
            adv_line = _first_matching_line(warnings, codes={"expires_too_far", "expires_soon"}) or (
                f"Expires: {expires.get('value')}" if expires.get("value") else None
            )
            adv_title = (
                "security.txt Expires is more than a year ahead"
                if exp_status == "too_far"
                else f"security.txt expires within 30 days ({int(days_rem)} day(s) remaining)"
            )
            raw_findings.append(
                Finding(
                    rule_id="SECTXT_EXPIRY_ADVISORY",
                    category=category,
                    severity="Info",
                    points_deducted=0,
                    title=adv_title,
                    evidence=_quote_security_txt_line(
                        "Expires line: ",
                        adv_line,
                        adv_title,
                    ),
                    remediation=(
                        "Keep Expires in /.well-known/security.txt less than one year ahead and renew before expiry."
                    ),
                )
            )

        insecure_warnings = [
            w for w in warnings
            if isinstance(w, dict)
            and (w.get("code") == "contact_bare_email" or str(w.get("code") or "").endswith("_insecure_http"))
        ]
        if insecure_warnings:
            bad_uri_line = _first_matching_line(insecure_warnings)
            raw_findings.append(
                Finding(
                    rule_id="SECTXT_INSECURE_OR_MALFORMED_URI",
                    category=category,
                    severity="Low",
                    points_deducted=1,
                    title="security.txt contains a bare email Contact or insecure http:// URI",
                    evidence=_quote_security_txt_line(
                        "Offending line: ",
                        bad_uri_line,
                        "security.txt uses a bare email address without mailto: or an insecure http:// URI.",
                    ),
                    remediation=(
                        "Prefix email contacts with mailto: (e.g. Contact: mailto:security@example.com) "
                        "and use https:// instead of http:// for all web URIs."
                    ),
                )
            )

        if parsed_dict.get("canonical_matches_url") is False:
            canon_line = _first_matching_line(warnings, codes={"canonical_mismatch"})
            if not canon_line:
                canon_list = (parsed_dict.get("fields") or {}).get("canonical") or []
                canon_line = f"Canonical: {canon_list[0]}" if canon_list else None
            raw_findings.append(
                Finding(
                    rule_id="SECTXT_CANONICAL_MISMATCH",
                    category=category,
                    severity="Low",
                    points_deducted=1,
                    title="security.txt Canonical field does not list the fetched URL",
                    evidence=_quote_security_txt_line(
                        "Canonical line: ",
                        canon_line,
                        f"Canonical entries do not match fetched URL '{final_url or path}'.",
                    ),
                    remediation=(
                        f"Add 'Canonical: {final_url or 'https://example.com/.well-known/security.txt'}' "
                        "(or the primary HTTPS /.well-known/security.txt URL) to /.well-known/security.txt."
                    ),
                )
            )

    advisory_notes: list[str] = []
    if too_large:
        reason = str(parsed_dict.get("too_large_reason") or "File exceeds RFC 9116 section 5.4 size limits (too_large).")
        advisory_notes.append(reason)
    if sec_txt.get("content_type_ok") is False:
        ct_val = sec_txt.get("content_type") or "missing"
        advisory_notes.append(f"Content-Type is '{ct_val}' instead of 'text/plain; charset=utf-8'")
    if not too_large and parsed_dict and parsed_dict.get("signed") is False:
        advisory_notes.append("File is unsigned (no OpenPGP clear-signature)")

    if advisory_notes:
        raw_findings.append(
            Finding(
                rule_id="SECTXT_ADVISORY",
                category=category,
                severity="Info",
                points_deducted=0,
                title="security.txt configuration advisory",
                evidence="; ".join(advisory_notes)[:200],
                remediation=(
                    "Serve /.well-known/security.txt with Content-Type: text/plain; charset=utf-8, "
                    "within RFC 9116 size limits (<= 32 KB, <= 1,000 lines, <= 2,048 chars/field), "
                    "and optionally OpenPGP clear-sign the file."
                ),
            )
        )

    ordered = sorted(
        raw_findings,
        key=lambda f: (SEVERITY_ORDER.get(f.severity, 99), -f.points_deducted, f.rule_id),
    )
    remaining_budget = MAX_SECURITY_TXT_TOTAL_DEDUCTION
    for item in ordered:
        base_points = max(0, int(item.points_deducted))
        deducted = min(base_points, remaining_budget)
        remaining_budget -= deducted
        evidence = item.evidence
        if base_points > 0 and deducted < base_points:
            cap_suffix = f" (capped at -{deducted} pts, -{MAX_SECURITY_TXT_TOTAL_DEDUCTION} module cap)"
            if len(evidence) + len(cap_suffix) <= 200:
                evidence = evidence + cap_suffix
        findings.append(
            Finding(
                rule_id=item.rule_id,
                category=item.category,
                severity=item.severity,
                points_deducted=deducted,
                title=item.title,
                evidence=evidence,
                remediation=item.remediation,
            )
        )


def _evaluate_open_ports(
    port_results: list[dict[str, Any]],
    findings: list[Finding],
    waf_interference_suspected: bool = False,
) -> None:
    seen_ports: set[int] = set()
    sensitive_entries: list[tuple[int, str, str]] = []
    for entry in port_results:
        if str(entry.get("state", "open")).lower() != "open":
            continue
        try:
            port = int(entry["port"])
        except (KeyError, TypeError, ValueError):
            continue
        if port not in SENSITIVE_PORTS or port in seen_ports:
            continue
        seen_ports.add(port)
        service = str(entry.get("service") or SENSITIVE_PORTS[port])
        banner = str(entry.get("banner") or "").strip()
        sensitive_entries.append((port, service, banner))

    if not sensitive_entries:
        return

    if waf_interference_suspected:
        port_summary = ", ".join(f"{port}/{service}" for port, service, _ in sensitive_entries)
        findings.append(
            Finding(
                rule_id="PORT_SCAN_UNRELIABLE_BEHIND_CDN",
                category="Exposed Paths & Ports",
                severity="Info",
                points_deducted=1,
                title="Sensitive port results unreliable behind CDN/WAF edge",
                evidence=(
                    f"Sensitive ports ({port_summary}) appeared open alongside CDN/WAF block signatures; "
                    "the scanned IP is shared CDN/anycast infrastructure and the ports likely belong to an unrelated tenant."
                ),
                remediation=(
                    "Verify open ports directly against the origin server IP from an authorized host "
                    "rather than the shared CDN/anycast edge address."
                ),
            )
        )
        return

    for port, service, banner in sensitive_entries:
        evidence = f"TCP port {port} ({service}) accepted external connections."
        if banner:
            evidence += f" Banner: {banner[:100]}"
        findings.append(
            Finding(
                rule_id=f"PORT_SENSITIVE_{port}",
                category="Exposed Paths & Ports",
                severity="High",
                points_deducted=10,
                title=f"Administrative/database port {port} ({service}) exposed externally",
                evidence=evidence,
                remediation=f"Restrict external firewall/security-group access to TCP port {port} ({service}) using an allowlist or VPN/bastion host.",
            )
        )


def _map_cvss_to_severity(cvss_score: float | None) -> tuple[str, int]:
    if cvss_score is None or cvss_score <= 0:
        return "Info", 0
    if cvss_score >= 9.0:
        return "Critical", 25
    if cvss_score >= 7.0:
        return "High", 15
    if cvss_score >= 4.0:
        return "Medium", 8
    return "Low", 3


def _evaluate_cve_findings(cve_results: dict[str, Any] | None, findings: list[Finding]) -> None:
    if not cve_results:
        return

    matches = cve_results.get("matches") or []
    if not isinstance(matches, list):
        return

    candidates_by_id: dict[str, dict[str, Any]] = {}
    for tech_entry in matches:
        if not isinstance(tech_entry, dict):
            continue
        raw_cves = tech_entry.get("cves") or []
        if not isinstance(raw_cves, list):
            continue

        tech_deduped: dict[str, dict[str, Any]] = {}
        for item in raw_cves:
            if not isinstance(item, dict):
                continue
            cve_id = str(item.get("cve_id") or "").strip()
            if not cve_id:
                continue
            raw_score = item.get("cvss_score")
            try:
                cvss_score = float(raw_score) if raw_score is not None else None
            except (TypeError, ValueError):
                cvss_score = None
            normalized = {
                "cve_id": cve_id,
                "cvss_score": cvss_score,
                "description": str(item.get("description") or "").strip(),
                "nvd_url": str(item.get("nvd_url") or f"https://nvd.nist.gov/vuln/detail/{cve_id}"),
                "cpe": str(item.get("cpe") or "").strip(),
                "tech_name": str(item.get("tech_name") or tech_entry.get("tech_name") or "Unknown"),
                "tech_version": str(item.get("tech_version") or tech_entry.get("version") or ""),
            }
            existing_tech = tech_deduped.get(cve_id)
            if existing_tech is None or (cvss_score or 0.0) > (existing_tech.get("cvss_score") or 0.0):
                tech_deduped[cve_id] = normalized

        top_for_tech = sorted(
            tech_deduped.values(),
            key=lambda c: (-(c.get("cvss_score") or 0.0), c["cve_id"]),
        )[:MAX_CVES_PER_TECH]

        for cve_item in top_for_tech:
            cve_id = cve_item["cve_id"]
            existing_global = candidates_by_id.get(cve_id)
            if existing_global is None or (cve_item.get("cvss_score") or 0.0) > (existing_global.get("cvss_score") or 0.0):
                candidates_by_id[cve_id] = cve_item

    ordered_cves = sorted(
        candidates_by_id.values(),
        key=lambda c: (-(c.get("cvss_score") or 0.0), c["cve_id"]),
    )

    remaining_budget = MAX_CVE_TOTAL_DEDUCTION
    for cve_item in ordered_cves:
        cve_id = cve_item["cve_id"]
        cvss_score = cve_item.get("cvss_score")
        severity, base_points = _map_cvss_to_severity(cvss_score)
        deducted = min(base_points, remaining_budget)
        remaining_budget -= deducted

        tech_name = cve_item["tech_name"]
        tech_version = cve_item["tech_version"]
        tech_label = f"{tech_name} {tech_version}".strip()
        cvss_text = f"CVSS {cvss_score:.1f}" if cvss_score is not None else "CVSS unscored"
        nvd_url = cve_item["nvd_url"]
        cpe_text = f" ({cve_item['cpe']})" if cve_item.get("cpe") else ""
        desc = cve_item.get("description") or ""
        desc_part = f" Summary: {desc}" if desc else ""
        cap_note = (
            f" Deduction capped at -{deducted} pts (overall -{MAX_CVE_TOTAL_DEDUCTION} pt CVE category cap)."
            if deducted < base_points
            else ""
        )

        normalized_id = cve_id.upper().replace("-", "_")
        rule_id = normalized_id if normalized_id.startswith("CVE_") else f"CVE_{normalized_id}"

        findings.append(
            Finding(
                rule_id=rule_id,
                category="Known CVEs (NVD)",
                severity=severity,
                points_deducted=deducted,
                title=f"{tech_label}: {cve_id} ({cvss_text})",
                evidence=(
                    f"Heuristic match based on detected version-string matching for {tech_label}{cpe_text} "
                    f"against NVD {cve_id} ({cvss_text}).{desc_part} "
                    f"Reference: {nvd_url}. "
                    "Passive version banners/assets can reflect vendor-backported patches or custom builds; "
                    f"manually verify against the linked CVE before treating it as confirmed.{cap_note}"
                ),
                remediation=(
                    f"Manually verify whether {tech_label} is affected by {cve_id} at {nvd_url}, "
                    "and upgrade to a patched release or confirm vendor security backports are applied."
                ),
            )
        )


def _evaluate_takeover_findings(
    takeover_results: dict[str, Any] | None,
    findings: list[Finding],
) -> None:
    if not takeover_results or not isinstance(takeover_results, dict):
        return

    raw_candidates = takeover_results.get("candidates") or []
    if not isinstance(raw_candidates, list):
        return

    deduped: dict[str, dict[str, Any]] = {}
    for item in raw_candidates:
        if not isinstance(item, dict):
            continue
        subdomain = str(item.get("subdomain") or "").strip().lower().rstrip(".")
        cname = str(item.get("cname") or "").strip().lower().rstrip(".")
        service = str(item.get("service") or "").strip()
        signature = str(item.get("signature") or "").strip()
        signal = str(item.get("signal") or "").strip().lower()
        nxdomain = bool(item.get("nxdomain", False)) or signal == "nxdomain"
        http_match = signal == "http_fingerprint" or item.get("http_status") is not None

        if not subdomain or not cname or not service or not (nxdomain or http_match):
            continue

        if subdomain not in deduped:
            deduped[subdomain] = {
                "subdomain": subdomain,
                "cname": cname,
                "service": service,
                "signature": signature,
                "nxdomain": nxdomain,
                "http_status": item.get("http_status"),
            }

    remaining_budget = MAX_TAKEOVER_TOTAL_DEDUCTION
    for sub in sorted(deduped):
        cand = deduped[sub]
        deducted = min(TAKEOVER_POINTS_PER_CANDIDATE, remaining_budget)
        remaining_budget -= deducted

        service = cand["service"]
        cname = cand["cname"]
        signature = cand["signature"]
        sig_label = signature or "N/A"
        if cand["nxdomain"]:
            signal_detail = (
                f"CNAME {cname} matches {service} (signature: '{sig_label}') "
                "and target resolution returned NXDOMAIN."
            )
        else:
            status_label = (
                f"HTTP {cand['http_status']}" if cand["http_status"] is not None else "HTTP response"
            )
            signal_detail = (
                f"CNAME {cname} matches {service} and {status_label} "
                f"matched unclaimed fingerprint signature '{sig_label}'."
            )

        cap_note = (
            f" Deduction capped at -{deducted} pts (overall -{MAX_TAKEOVER_TOTAL_DEDUCTION} pt "
            "subdomain takeover category cap)."
            if deducted < TAKEOVER_POINTS_PER_CANDIDATE
            else ""
        )

        safe_sub = re.sub(r"[^A-Z0-9]+", "_", sub.upper()).strip("_") or "SUBDOMAIN"
        findings.append(
            Finding(
                rule_id=f"TAKEOVER_{safe_sub}",
                category="Subdomain Takeover",
                severity="High",
                points_deducted=deducted,
                title=f"Potential subdomain takeover on {sub} ({service})",
                evidence=(
                    f"{signal_detail} "
                    "This is a fingerprint-based heuristic and should be manually verified before action."
                    f"{cap_note}"
                ),
                remediation=(
                    f"Remove the dangling DNS CNAME record for {sub} (-> {cname}), "
                    f"or re-provision/reclaim the resource through your own legitimate {service} account."
                ),
            )
        )


def _evaluate_email_auth(
    email_result: dict[str, Any] | None,
    findings: list[Finding],
) -> None:
    if not email_result or not isinstance(email_result, dict):
        return

    raw_findings = evaluate_email_auth_findings(email_result)
    if not raw_findings:
        return

    ordered = sorted(
        raw_findings,
        key=lambda item: (
            SEVERITY_ORDER.get(str(item.get("severity") or "Info"), 99),
            -int(item.get("points_deducted") or 0),
            str(item.get("rule_id") or ""),
        ),
    )

    remaining_budget = MAX_EMAIL_AUTH_TOTAL_DEDUCTION
    for item in ordered:
        base_points = max(0, int(item.get("points_deducted") or 0))
        deducted = min(base_points, remaining_budget)
        remaining_budget -= deducted

        evidence = str(item.get("evidence") or "")
        if base_points > 0 and deducted < base_points:
            evidence += (
                f" Deduction capped at -{deducted} pts (overall "
                f"-{MAX_EMAIL_AUTH_TOTAL_DEDUCTION} pt email authentication category cap)."
            )

        findings.append(
            Finding(
                rule_id=str(item["rule_id"]),
                category=str(item.get("category") or "Email Authentication"),
                severity=str(item.get("severity") or "Info"),
                points_deducted=deducted,
                title=str(item.get("title") or ""),
                evidence=evidence,
                remediation=str(item.get("remediation") or ""),
            )
        )


def _evaluate_caa(
    caa_result: dict[str, Any] | None,
    findings: list[Finding],
    dns_data: dict[str, Any] | None = None,
) -> None:
    """Evaluate CAA collector output and append findings within the overall score cap."""
    if not caa_result or not isinstance(caa_result, dict):
        return

    raw_findings = evaluate_caa_findings(caa_result, dns_data=dns_data)
    if not raw_findings:
        return

    for item in raw_findings:
        findings.append(
            Finding(
                rule_id=str(item["rule_id"]),
                category=str(item.get("category") or "Certificate Authority Authorization"),
                severity=str(item.get("severity") or "Info"),
                points_deducted=max(0, int(item.get("points_deducted") or 0)),
                title=str(item.get("title") or ""),
                evidence=str(item.get("evidence") or ""),
                remediation=str(item.get("remediation") or ""),
            )
        )


def _evaluate_hsts_preload(
    result: dict[str, Any] | None,
    findings: list[Finding],
) -> None:
    """Evaluate HSTS preload status and header directives within the overall score cap."""
    if not result or not isinstance(result, dict):
        return

    raw_findings = evaluate_hsts_preload_findings(result)
    if not raw_findings:
        return

    for item in raw_findings:
        findings.append(
            Finding(
                rule_id=str(item["rule_id"]),
                category=str(item.get("category") or "TLS & Transport"),
                severity=str(item.get("severity") or "Info"),
                points_deducted=max(0, int(item.get("points_deducted") or 0)),
                title=str(item.get("title") or ""),
                evidence=str(item.get("evidence") or ""),
                remediation=str(item.get("remediation") or ""),
            )
        )


def _evaluate_breach_leak(
    result: dict[str, Any] | None,
    findings: list[Finding],
) -> None:
    """Evaluate passive breach & leak exposure findings capped at -15 pts."""
    if not result or not isinstance(result, dict):
        return

    raw_findings = evaluate_breach_leak_findings(result)
    if not raw_findings:
        return

    ordered = sorted(
        raw_findings,
        key=lambda item: (
            SEVERITY_ORDER.get(str(item.get("severity") or "Info"), 99),
            -int(item.get("points_deducted") or 0),
            str(item.get("rule_id") or ""),
        ),
    )

    remaining_budget = MAX_BREACH_LEAK_TOTAL_DEDUCTION
    for item in ordered:
        base_points = max(0, int(item.get("points_deducted") or 0))
        deducted = min(base_points, remaining_budget)
        remaining_budget -= deducted

        evidence = str(item.get("evidence") or "")
        if base_points > 0 and deducted < base_points:
            evidence += (
                f" Deduction capped at -{deducted} pts (overall "
                f"-{MAX_BREACH_LEAK_TOTAL_DEDUCTION} pt breach/leak module cap)."
            )

        findings.append(
            Finding(
                rule_id=str(item["rule_id"]),
                category=str(item.get("category") or "Breach & Leak Exposure"),
                severity=str(item.get("severity") or "Info"),
                points_deducted=deducted,
                title=str(item.get("title") or ""),
                evidence=evidence,
                remediation=str(item.get("remediation") or ""),
            )
        )


def _evaluate_origin_exposure(
    result: dict[str, Any] | None,
    findings: list[Finding],
) -> None:
    """Evaluate passive origin-exposure discovery findings capped at -10 pts."""
    if not result or not isinstance(result, dict):
        return

    raw_findings = evaluate_origin_exposure_findings(result)
    if not raw_findings:
        return

    ordered = sorted(
        raw_findings,
        key=lambda item: (
            SEVERITY_ORDER.get(str(item.get("severity") or "Info"), 99),
            -int(item.get("points_deducted") or 0),
            str(item.get("rule_id") or ""),
        ),
    )

    remaining_budget = MAX_ORIGIN_DISCOVERY_TOTAL_DEDUCTION
    for item in ordered:
        base_points = max(0, int(item.get("points_deducted") or 0))
        deducted = min(base_points, remaining_budget)
        remaining_budget -= deducted

        evidence = str(item.get("evidence") or "")
        if base_points > 0 and deducted < base_points:
            evidence += (
                f" Deduction capped at -{deducted} pts (overall "
                f"-{MAX_ORIGIN_DISCOVERY_TOTAL_DEDUCTION} pt origin exposure module cap)."
            )

        findings.append(
            Finding(
                rule_id=str(item["rule_id"]),
                category=str(item.get("category") or "Origin Exposure"),
                severity=str(item.get("severity") or "Info"),
                points_deducted=deducted,
                title=str(item.get("title") or ""),
                evidence=evidence,
                remediation=str(item.get("remediation") or ""),
            )
        )


def score_posture(scan_data: dict[str, Any]) -> dict[str, Any]:
    """Evaluate collected scan artifacts and return deterministic score, grade, and findings."""
    findings: list[Finding] = []

    http_tls = scan_data.get("http_tls") or {}
    whois_data = scan_data.get("whois") or {}
    tech_stack = scan_data.get("tech_stack") or []
    passive_checks = scan_data.get("passive_checks") or {}
    open_ports = scan_data.get("open_ports") or []
    cve_results = scan_data.get("cve_results") or {}
    takeover_results = scan_data.get("takeover_results") or {}
    email_auth = scan_data.get("email_auth") or {}
    caa_results = scan_data.get("caa_results") or scan_data.get("caa") or {}
    hsts_preload = scan_data.get("hsts_preload") or scan_data.get("hsts_preload_results") or {}
    breach_leak = scan_data.get("breach_leak") or scan_data.get("breach_leak_results") or {}
    origin_discovery = scan_data.get("origin_discovery") or scan_data.get("origin_discovery_results") or {}
    dns_data = scan_data.get("dns")

    cdn_waf_detected = any(t.get("category") == "CDN/WAF" for t in tech_stack)
    waf_interference_suspected = cdn_waf_detected and _looks_like_waf_block(http_tls)

    headers = _normalize_headers(http_tls.get("security_headers_raw") or http_tls.get("headers"))

    _evaluate_tls_and_transport(
        http_tls,
        headers,
        findings,
        waf_interference_suspected=waf_interference_suspected,
    )
    _evaluate_whois(whois_data, findings)
    _evaluate_headers_and_tech(http_tls, headers, tech_stack, findings)
    _evaluate_cookies(passive_checks, findings)
    _evaluate_exposed_paths(passive_checks, findings)
    _evaluate_security_txt(passive_checks, findings)
    _evaluate_open_ports(
        open_ports,
        findings,
        waf_interference_suspected=waf_interference_suspected,
    )
    _evaluate_cve_findings(cve_results, findings)
    _evaluate_takeover_findings(takeover_results, findings)
    _evaluate_email_auth(email_auth, findings)
    _evaluate_caa(caa_results, findings, dns_data=dns_data)
    _evaluate_hsts_preload(hsts_preload, findings)
    _evaluate_breach_leak(breach_leak, findings)
    _evaluate_origin_exposure(origin_discovery, findings)

    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 99), -f.points_deducted, f.rule_id))

    total_deductions = sum(f.points_deducted for f in findings)
    posture_score = max(0, min(100, 100 - total_deductions))
    exposure_risk_score = 100 - posture_score

    severity_counts: dict[str, int] = {sev: 0 for sev in SEVERITY_ORDER}
    for f in findings:
        severity_counts[f.severity] = severity_counts.get(f.severity, 0) + 1

    return {
        "posture_score": posture_score,
        "exposure_risk_score": exposure_risk_score,
        "grade": compute_grade(posture_score),
        "risk_level": compute_risk_level(posture_score),
        "total_deductions": total_deductions,
        "findings_count": len(findings),
        "severity_counts": severity_counts,
        "cdn_waf_detected": cdn_waf_detected,
        "findings": [f.to_dict() for f in findings],
    }
