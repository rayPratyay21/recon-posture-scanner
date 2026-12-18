"""Unit tests for the deterministic security posture scoring engine and parsers."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from scanner import AuthorizationRequiredError, InvalidTargetError, normalize_target
from scanner.db import get_scan, list_scans, save_scan
from scanner.dns_recon import parse_crtsh_payload
from scanner.passive_checks import detect_mixed_content, parse_cookies, verify_sensitive_signature
from scanner.runner import run_scan
from scanner.scorer import compute_grade, compute_risk_level, score_posture
from scanner.tech_fingerprint import fingerprint_target, group_technologies
from scanner.whois_recon import parse_whois_result


def _perfect_baseline_scan() -> dict:
    return {
        "http_tls": {
            "reachable": True,
            "https_supported": True,
            "tls_version": "TLSv1.3",
            "cert_status": "valid",
            "cert_days_remaining": 180,
            "headers": {
                "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
                "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "strict-origin-when-cross-origin",
                "Server": "cloudflare",
            },
        },
        "whois": {
            "registrar": "Example Registrar",
            "days_until_expiration": 240,
            "dnssec_status": "signed",
        },
        "tech_stack": [
            {"name": "Cloudflare", "category": "CDN/WAF", "version": None},
            {"name": "React", "category": "Frontend", "version": "18.2.0"},
        ],
        "passive_checks": {
            "cookies": [
                {
                    "name": "session_id",
                    "is_session_cookie": True,
                    "secure": True,
                    "httponly": True,
                    "samesite": "Lax",
                }
            ],
            "exposed_paths": [
                {"path": "/.env", "exposed": False, "status_code": 404},
                {"path": "/.git/HEAD", "exposed": False, "status_code": 404},
            ],
        },
        "open_ports": [
            {"port": 80, "service": "HTTP", "state": "open"},
            {"port": 443, "service": "HTTPS", "state": "open"},
        ],
    }


def test_perfect_baseline_scores_100() -> None:
    result = score_posture(_perfect_baseline_scan())
    assert result["posture_score"] == 100
    assert result["exposure_risk_score"] == 0
    assert result["grade"] == "A"
    assert result["risk_level"] == "Low"
    assert result["findings"] == []


def test_csp_frame_ancestors_satisfies_clickjacking_check() -> None:
    scan = _perfect_baseline_scan()
    assert "X-Frame-Options" not in scan["http_tls"]["headers"]
    result = score_posture(scan)
    rule_ids = {f["rule_id"] for f in result["findings"]}
    assert "HDR_MISSING_XFO" not in rule_ids

    scan["http_tls"]["headers"]["Content-Security-Policy"] = "default-src 'self'"
    result_missing = score_posture(scan)
    assert result_missing["posture_score"] == 95
    assert {f["rule_id"] for f in result_missing["findings"]} == {"HDR_MISSING_XFO"}


def test_tls_and_transport_deductions() -> None:
    scan = _perfect_baseline_scan()
    scan["http_tls"]["https_supported"] = False
    result = score_posture(scan)
    assert result["posture_score"] == 75
    assert result["exposure_risk_score"] == 25
    assert {f["rule_id"] for f in result["findings"]} == {"TLS_NO_HTTPS"}

    scan_weak = _perfect_baseline_scan()
    scan_weak["http_tls"]["cert_status"] = "expired"
    scan_weak["http_tls"]["cert_days_remaining"] = -5
    scan_weak["http_tls"]["tls_version"] = "TLSv1.1"
    del scan_weak["http_tls"]["headers"]["Strict-Transport-Security"]
    result_weak = score_posture(scan_weak)
    # -25 (expired cert) - 15 (TLS 1.1) - 8 (missing HSTS) = 52
    assert result_weak["posture_score"] == 52
    assert result_weak["grade"] == "F"
    assert {f["rule_id"] for f in result_weak["findings"]} == {
        "TLS_INVALID_CERT",
        "TLS_WEAK_PROTOCOL",
        "TLS_MISSING_HSTS",
    }


def test_whois_and_header_and_tech_deductions() -> None:
    scan = _perfect_baseline_scan()
    scan["whois"]["days_until_expiration"] = 14
    scan["whois"]["dnssec_status"] = "unsigned"
    scan["http_tls"]["headers"] = {
        "Strict-Transport-Security": "max-age=31536000",
        "Server": "nginx/1.22.1",
        "X-Powered-By": "PHP/8.1.2",
    }
    result = score_posture(scan)
    # -10 (expiring) - 3 (dnssec) - 8 (CSP) - 5 (XFO) - 4 (XCTO) - 3 (Referrer) - 4 (version) = 63
    assert result["posture_score"] == 63
    assert result["grade"] == "D"
    assert result["exposure_risk_score"] == 37


def test_cookie_and_exposed_paths_and_sensitive_ports() -> None:
    scan = _perfect_baseline_scan()
    scan["passive_checks"]["cookies"] = [
        {
            "name": "PHPSESSID",
            "is_session_cookie": True,
            "secure": False,
            "httponly": False,
            "samesite": None,
        },
        {
            "name": "theme_pref",
            "is_session_cookie": False,
            "secure": False,
            "httponly": False,
            "samesite": None,
        },
    ]
    scan["passive_checks"]["exposed_paths"] = [
        {"path": "/.env", "exposed": True, "status_code": 200, "signature_matched": "env key-value pairs"},
    ]
    scan["open_ports"] = [
        {"port": 22, "service": "SSH", "state": "open", "banner": "SSH-2.0-OpenSSH_8.9"},
        {"port": 3306, "service": "MySQL", "state": "open", "banner": ""},
        {"port": 443, "service": "HTTPS", "state": "open", "banner": ""},
    ]
    result = score_posture(scan)
    # -6 (Secure) - 6 (HttpOnly) - 25 (/.env) - 10 (22) - 10 (3306) = 43
    assert result["posture_score"] == 43
    assert result["exposure_risk_score"] == 57
    assert result["grade"] == "F"
    assert result["risk_level"] == "High"


def test_score_clamped_at_zero() -> None:
    scan = _perfect_baseline_scan()
    scan["http_tls"]["cert_status"] = "expired"
    scan["http_tls"]["tls_version"] = "TLSv1.0"
    scan["passive_checks"]["exposed_paths"] = [
        {"path": "/.env", "exposed": True, "status_code": 200, "signature_matched": "env pairs"},
        {"path": "/.git/HEAD", "exposed": True, "status_code": 200, "signature_matched": "git ref"},
    ]
    scan["open_ports"] = [
        {"port": p, "state": "open"} for p in (21, 22, 445, 3306, 3389, 5432)
    ]
    result = score_posture(scan)
    assert result["posture_score"] == 0
    assert result["exposure_risk_score"] == 100
    assert result["grade"] == "F"
    assert result["risk_level"] == "Critical"


def test_grade_and_risk_boundaries() -> None:
    assert compute_grade(90) == "A"
    assert compute_grade(80) == "B"
    assert compute_grade(70) == "C"
    assert compute_grade(60) == "D"
    assert compute_grade(59) == "F"
    assert compute_risk_level(90) == "Low"
    assert compute_risk_level(75) == "Moderate"
    assert compute_risk_level(60) == "Elevated"
    assert compute_risk_level(40) == "High"
    assert compute_risk_level(39) == "Critical"


def test_target_normalization_and_authorization_guardrail() -> None:
    info = normalize_target("sub.example.co.uk")
    assert info["scheme"] == "https"
    assert info["hostname"] == "sub.example.co.uk"
    assert info["domain"] == "example.co.uk"

    with pytest.raises(InvalidTargetError):
        normalize_target("ftp://example.com")

    with pytest.raises(AuthorizationRequiredError):
        run_scan("example.com", authorized=False, save_to_db=False)


def test_crtsh_parser_deduplicates_and_strips_wildcards() -> None:
    mock_entries = [
        {"name_value": "*.example.com\napi.example.com"},
        {"name_value": "API.example.com"},
        {"name_value": "unrelated.org"},
        {"name_value": "admin@example.com"},
    ]
    subs = parse_crtsh_payload(mock_entries, "example.com")
    assert subs == ["api.example.com", "example.com"]


def test_whois_parser_handles_lists_and_dnssec() -> None:
    now = datetime(2026, 12, 13, 0, 0, tzinfo=timezone.utc)
    mock_whois = {
        "registrar": "Cloudflare Registrar",
        "creation_date": [datetime(2020, 12, 13), datetime(2020, 12, 14)],
        "expiration_date": datetime(2026, 12, 28),
        "name_servers": ["NS1.EXAMPLE.COM", "ns2.example.com."],
        "dnssec": "unsigned",
    }
    parsed = parse_whois_result(mock_whois, now=now)
    assert parsed["registrar"] == "Cloudflare Registrar"
    assert parsed["days_until_expiration"] == 15
    assert parsed["domain_age_days"] > 2000
    assert parsed["nameservers"] == ["ns1.example.com", "ns2.example.com"]
    assert parsed["dnssec_status"] == "unsigned"


def test_tech_fingerprint_and_grouping() -> None:
    headers = {
        "Server": "nginx/1.24.0",
        "X-Powered-By": "PHP/8.2.4",
        "CF-Ray": "8a1b2c3d4e5f-SIN",
    }
    html = """
    <html>
      <head><meta name="generator" content="WordPress 6.5.2" /></head>
      <body>
        <script src="/assets/jquery-3.7.1.min.js"></script>
        <div id="__NEXT_DATA__"></div>
      </body>
    </html>
    """
    tech = fingerprint_target(headers, html=html, cookies=["PHPSESSID=abc; HttpOnly"])
    grouped = group_technologies(tech)
    assert any(t["name"] == "Nginx" and t["version"] == "1.24.0" for t in grouped["Web Server"])
    assert any(t["name"] == "Cloudflare" for t in grouped["CDN/WAF"])
    assert any(t["name"] == "WordPress" and t["version"] == "6.5.2" for t in grouped["CMS"])
    assert any(t["name"] == "PHP" and t["version"] == "8.2.4" for t in grouped["Backend"])
    assert any(t["name"] == "jQuery" and t["version"] == "3.7.1" for t in grouped["Frontend"])


def test_passive_parsers_cookies_mixed_content_and_sensitive_sigs() -> None:
    cookies = parse_cookies(
        [
            "session_token=secret123; Path=/; HttpOnly; SameSite=Lax",
            "csrftoken=xyz; Path=/; Secure; SameSite=Strict",
        ]
    )
    assert len(cookies) == 2
    assert cookies[0]["is_session_cookie"] is True
    assert cookies[0]["secure"] is False
    assert cookies[0]["httponly"] is True
    assert cookies[0]["samesite"] == "Lax"
    assert "value" not in cookies[0]
    assert cookies[1]["is_session_cookie"] is False

    mixed = detect_mixed_content(
        '<script src="http://cdn.example.com/a.js"></script><img src="https://ok/i.png">',
        page_is_https=True,
    )
    assert mixed == [{"tag": "script", "url": "http://cdn.example.com/a.js"}]

    assert verify_sensitive_signature("/.git/HEAD", 200, "text/plain", "ref: refs/heads/main\n")[0] is True
    assert verify_sensitive_signature("/.git/HEAD", 200, "text/html", "<html>404</html>")[0] is False
    assert verify_sensitive_signature("/.env", 200, "text/plain", "APP_ENV=production\nDB_HOST=localhost\n")[0] is True
    assert verify_sensitive_signature("/.env", 200, "text/html", "<html>Not Found</html>")[0] is False


def test_sqlite_save_and_load_roundtrip(tmp_path) -> None:
    db_file = str(tmp_path / "test_scans.db")
    mock_scan = _perfect_baseline_scan()
    mock_scan["open_ports"].append({"port": 22, "service": "SSH", "state": "open", "banner": "SSH-2.0", "is_sensitive": True})
    score = score_posture(mock_scan)
    full_payload = {
        "target": "https://example.com",
        "hostname": "example.com",
        "domain": "example.com",
        "scanned_at": "2026-12-13T07:30:00+00:00",
        "dns": {"records": {"A": ["93.184.216.34"], "AAAA": [], "MX": [], "NS": [], "TXT": [], "CNAME": []}, "subdomains": ["www.example.com"]},
        "whois": mock_scan["whois"],
        "tech_stack": mock_scan["tech_stack"],
        "http_tls": mock_scan["http_tls"],
        "open_ports": mock_scan["open_ports"],
        "passive_checks": mock_scan["passive_checks"],
        "score": score,
        "errors": [],
    }
    scan_id = save_scan(full_payload, db_path=db_file)
    loaded = get_scan(scan_id, db_path=db_file)
    assert loaded is not None
    assert loaded["score"]["posture_score"] == 90
    assert loaded["dns"]["subdomains"] == ["www.example.com"]
    assert len(loaded["open_ports"]) == 3
    history = list_scans(db_path=db_file)
    assert len(history) == 1
    assert history[0]["scan_id"] == scan_id


def test_sqlite_roundtrip_preserves_cdn_and_cve_fields(tmp_path) -> None:
    """Regression test: cdn_waf_detected / cve_lookup_status / cve_results must survive
    the SQLite save/load round trip, not just exist in the in-memory run_scan() result."""
    db_file = str(tmp_path / "test_cve_roundtrip.db")
    mock_scan = _perfect_baseline_scan()
    score = score_posture(mock_scan)
    assert score["cdn_waf_detected"] is True  # baseline fixture includes Cloudflare

    full_payload = {
        "target": "https://example.com",
        "hostname": "example.com",
        "domain": "example.com",
        "scanned_at": "2026-12-18T00:00:00+00:00",
        "dns": {"records": {"A": [], "AAAA": [], "MX": [], "NS": [], "TXT": [], "CNAME": []}, "subdomains": []},
        "whois": mock_scan["whois"],
        "tech_stack": mock_scan["tech_stack"],
        "http_tls": mock_scan["http_tls"],
        "open_ports": mock_scan["open_ports"],
        "passive_checks": mock_scan["passive_checks"],
        "cve_lookup_status": "ok",
        "cve_results": {"matches": [{"cve_id": "CVE-2024-0000"}], "notes": [], "errors": []},
        "score": score,
        "errors": [],
    }
    scan_id = save_scan(full_payload, db_path=db_file)
    loaded = get_scan(scan_id, db_path=db_file)
    assert loaded is not None
    assert loaded["score"]["cdn_waf_detected"] is True
    assert loaded["cve_lookup_status"] == "ok"
    assert loaded["cve_results"]["matches"] == [{"cve_id": "CVE-2024-0000"}]

