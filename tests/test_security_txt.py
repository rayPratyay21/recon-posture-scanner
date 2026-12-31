"""Comprehensive tests for RFC 9116 security.txt parsing, fetching, scoring, exports, advisor/assistant, and UI."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import shutil
import subprocess
from unittest.mock import MagicMock, patch

import pytest

import app as app_module
import cli
from scanner.ai_advisor import build_advisor_scan_payload
from scanner.assistant import build_assistant_scan_payload, format_scan_context_block
from scanner.db import get_scan, save_scan
from scanner.passive_checks import run_passive_checks
from scanner.runner import render_markdown_report
from scanner.scorer import score_posture
from scanner.security_txt import MAX_BYTES, parse_security_txt

ROOT_DIR = Path(__file__).resolve().parent.parent
WEB_DIR = ROOT_DIR / "web"

FIXED_NOW = datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)


def _baseline_scan(security_txt_payload: dict | None = None) -> dict:
    passive = {
        "robots_txt": {"present": False, "status_code": 404, "disallow_count": 0},
        "exposed_paths": [],
        "mixed_content": [],
        "cookies": [],
    }
    if security_txt_payload is not None:
        passive["security_txt"] = security_txt_payload
    return {
        "target": "https://example.com",
        "hostname": "example.com",
        "domain": "example.com",
        "scanned_at": "2026-06-01T12:00:00+00:00",
        "dns": {
            "records": {"A": ["93.184.216.34"], "AAAA": [], "MX": [], "NS": [], "TXT": [], "CNAME": []},
            "subdomains": [],
        },
        "http_tls": {
            "reachable": True,
            "final_url": "https://example.com",
            "https_supported": True,
            "tls_version": "TLSv1.3",
            "cert_status": "valid",
            "cert_days_remaining": 180,
            "headers": {
                "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
                "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "strict-origin-when-cross-origin",
            },
        },
        "whois": {
            "registrar": "Example Registrar",
            "days_until_expiration": 180,
            "dnssec_status": "signed",
        },
        "tech_stack": [],
        "passive_checks": passive,
        "open_ports": [],
    }


def _mock_response(
    status_code: int = 200,
    text: str = "",
    *,
    content_type: str = "text/plain; charset=utf-8",
    headers: dict[str, str] | None = None,
    url: str | None = None,
    history: list | None = None,
) -> MagicMock:
    resp = MagicMock()
    resp.status_code = status_code
    hdrs = {"Content-Type": content_type}
    if headers:
        hdrs.update(headers)
    resp.headers = hdrs
    resp.encoding = "utf-8"
    if url is not None:
        resp.url = url
    else:
        del resp.url
    if history is not None:
        resp.history = history
    else:
        del resp.history
    raw = text.encode("utf-8")
    resp.iter_content.return_value = iter([raw[i : i + 1024] for i in range(0, len(raw), 1024)] or [b""])
    return resp


def test_valid_minimal_file_and_zero_deduction_scoring() -> None:
    future_exp = (FIXED_NOW + timedelta(days=180)).strftime("%Y-%m-%dT%H:%M:%SZ")
    text = f"Contact: mailto:security@example.com\nExpires: {future_exp}\n"

    parsed = parse_security_txt(text, "https://example.com/.well-known/security.txt", now=FIXED_NOW)
    assert parsed["status"] == "valid"
    assert parsed["signed"] is False
    assert parsed["errors"] == []
    assert parsed["warnings"] == []
    assert parsed["unknown_fields"] == []
    assert parsed["fields"]["contact"] == ["mailto:security@example.com"]
    assert parsed["expires"] == {"value": future_exp, "days_remaining": 180, "status": "valid"}
    assert parsed["canonical_matches_url"] is None
    assert parsed["line_count"] == 2

    # Signed valid file at well-known over HTTPS with proper Content-Type -> zero findings
    signed_parsed = {**parsed, "signed": True}
    sec_payload = {
        "present": True,
        "status_code": 200,
        "path": "/.well-known/security.txt",
        "location": "well-known",
        "final_url": "https://example.com/.well-known/security.txt",
        "https": True,
        "content_type_ok": True,
        "content_type": "text/plain; charset=utf-8",
        "redirected_to_http": False,
        "redirects": [],
        "waf_blocked": False,
        "waf_signals": [],
        "status": "valid",
        "parsed": signed_parsed,
    }
    scored_signed = score_posture(_baseline_scan(sec_payload))
    assert scored_signed["posture_score"] == 100
    assert scored_signed["findings"] == []

    # Unsigned valid file -> SECTXT_ADVISORY (Info, 0 points), still zero deduction
    sec_payload_unsigned = {**sec_payload, "parsed": parsed}
    scored_unsigned = score_posture(_baseline_scan(sec_payload_unsigned))
    assert scored_unsigned["posture_score"] == 100
    assert [f["rule_id"] for f in scored_unsigned["findings"]] == ["SECTXT_ADVISORY"]
    assert scored_unsigned["findings"][0]["severity"] == "Info"
    assert scored_unsigned["findings"][0]["points_deducted"] == 0


def test_missing_contact_missing_expires_duplicate_expires_and_bad_date_errors() -> None:
    future_exp = (FIXED_NOW + timedelta(days=90)).strftime("%Y-%m-%dT%H:%M:%SZ")

    # Missing Contact
    res_no_contact = parse_security_txt(f"Expires: {future_exp}\n", now=FIXED_NOW)
    assert res_no_contact["status"] == "invalid"
    assert any(e["code"] == "missing_contact" for e in res_no_contact["errors"])

    # Missing Expires
    res_no_exp = parse_security_txt("Contact: mailto:sec@example.com\n", now=FIXED_NOW)
    assert res_no_exp["status"] == "invalid"
    assert res_no_exp["expires"]["status"] == "missing"
    assert any(e["code"] == "missing_expires" for e in res_no_exp["errors"])

    # Duplicate Expires
    res_dup_exp = parse_security_txt(
        f"Contact: mailto:sec@example.com\nExpires: {future_exp}\nExpires: {future_exp}\n",
        now=FIXED_NOW,
    )
    assert res_dup_exp["status"] == "invalid"
    assert res_dup_exp["expires"]["status"] == "invalid"
    assert any(e["code"] == "duplicate_expires" for e in res_dup_exp["errors"])

    # Bad dates (missing time/tz, invalid calendar date, plain string)
    for bad in ("not-a-date", "2027-01-01", "2027-01-01T12:00:00", "2027-02-30T00:00:00Z"):
        res_bad = parse_security_txt(
            f"Contact: mailto:sec@example.com\nExpires: {bad}\n",
            now=FIXED_NOW,
        )
        assert res_bad["status"] == "invalid", bad
        assert res_bad["expires"]["status"] == "invalid", bad
        assert any(e["code"] == "invalid_expires" for e in res_bad["errors"]), bad

    # Scoring invalid file -> SECTXT_INVALID (-3)
    scored = score_posture(
        _baseline_scan(
            {
                "present": True,
                "status_code": 200,
                "path": "/.well-known/security.txt",
                "location": "well-known",
                "final_url": "https://example.com/.well-known/security.txt",
                "https": True,
                "content_type_ok": True,
                "status": "invalid",
                "parsed": {**res_no_contact, "signed": True},
            }
        )
    )
    assert scored["posture_score"] == 97
    assert [f["rule_id"] for f in scored["findings"]] == ["SECTXT_INVALID"]


def test_expiry_states_expired_soon_and_too_far() -> None:
    past = (FIXED_NOW - timedelta(days=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
    ten_days = (FIXED_NOW + timedelta(days=10)).strftime("%Y-%m-%dT%H:%M:%SZ")
    two_years = (FIXED_NOW + timedelta(days=730)).strftime("%Y-%m-%dT%H:%M:%SZ")

    parsed_exp = parse_security_txt(f"Contact: mailto:sec@example.com\nExpires: {past}\n", now=FIXED_NOW)
    assert parsed_exp["expires"]["status"] == "expired"
    assert parsed_exp["expires"]["days_remaining"] == -5
    scored_exp = score_posture(
        _baseline_scan(
            {
                "present": True,
                "status_code": 200,
                "path": "/.well-known/security.txt",
                "location": "well-known",
                "final_url": "https://example.com/.well-known/security.txt",
                "https": True,
                "content_type_ok": True,
                "status": "expired",
                "parsed": {**parsed_exp, "signed": True},
            }
        )
    )
    assert [f["rule_id"] for f in scored_exp["findings"]] == ["SECTXT_EXPIRED"]
    assert scored_exp["findings"][0]["severity"] == "Medium"
    assert scored_exp["findings"][0]["points_deducted"] == 4
    assert scored_exp["posture_score"] == 96

    # Ten days left -> advisory (Info, 0)
    parsed_soon = parse_security_txt(f"Contact: mailto:sec@example.com\nExpires: {ten_days}\n", now=FIXED_NOW)
    assert parsed_soon["status"] == "valid"
    assert parsed_soon["expires"]["status"] == "valid"
    assert parsed_soon["expires"]["days_remaining"] == 10
    assert any(w["code"] == "expires_soon" for w in parsed_soon["warnings"])
    scored_soon = score_posture(
        _baseline_scan(
            {
                "present": True,
                "status_code": 200,
                "path": "/.well-known/security.txt",
                "location": "well-known",
                "final_url": "https://example.com/.well-known/security.txt",
                "https": True,
                "content_type_ok": True,
                "status": "valid",
                "parsed": {**parsed_soon, "signed": True},
            }
        )
    )
    assert [f["rule_id"] for f in scored_soon["findings"]] == ["SECTXT_EXPIRY_ADVISORY"]
    assert scored_soon["findings"][0]["severity"] == "Info"
    assert scored_soon["findings"][0]["points_deducted"] == 0
    assert scored_soon["posture_score"] == 100

    # Two years ahead -> advisory (Info, 0)
    parsed_far = parse_security_txt(f"Contact: mailto:sec@example.com\nExpires: {two_years}\n", now=FIXED_NOW)
    assert parsed_far["status"] == "valid"
    assert parsed_far["expires"]["status"] == "too_far"
    assert parsed_far["expires"]["days_remaining"] == 730
    assert any(w["code"] == "expires_too_far" for w in parsed_far["warnings"])
    scored_far = score_posture(
        _baseline_scan(
            {
                "present": True,
                "status_code": 200,
                "path": "/.well-known/security.txt",
                "location": "well-known",
                "final_url": "https://example.com/.well-known/security.txt",
                "https": True,
                "content_type_ok": True,
                "status": "valid",
                "parsed": {**parsed_far, "signed": True},
            }
        )
    )
    assert [f["rule_id"] for f in scored_far["findings"]] == ["SECTXT_EXPIRY_ADVISORY"]
    assert scored_far["findings"][0]["severity"] == "Info"
    assert scored_far["findings"][0]["points_deducted"] == 0


def test_contact_schemes_bare_email_http_tel_mailto_and_unrecognized() -> None:
    future_exp = (FIXED_NOW + timedelta(days=90)).strftime("%Y-%m-%dT%H:%M:%SZ")

    # tel:, mailto:, https: pass cleanly
    ok = parse_security_txt(
        f"Contact: mailto:security@example.com\nContact: tel:+1-201-555-0123\nContact: https://example.com/sec\nExpires: {future_exp}\n",
        now=FIXED_NOW,
    )
    assert ok["status"] == "valid"
    assert ok["errors"] == []
    assert ok["warnings"] == []

    # bare email and http: Contact -> warnings (and SECTXT_INSECURE_OR_MALFORMED_URI -1)
    bare_and_http = parse_security_txt(
        f"Contact: security@example.com\nContact: http://example.com/sec\nExpires: {future_exp}\n",
        now=FIXED_NOW,
    )
    assert bare_and_http["status"] == "valid"
    assert bare_and_http["errors"] == []
    codes = {w["code"] for w in bare_and_http["warnings"]}
    assert codes == {"contact_bare_email", "contact_insecure_http"}

    scored = score_posture(
        _baseline_scan(
            {
                "present": True,
                "status_code": 200,
                "path": "/.well-known/security.txt",
                "location": "well-known",
                "final_url": "https://example.com/.well-known/security.txt",
                "https": True,
                "content_type_ok": True,
                "status": "valid",
                "parsed": {**bare_and_http, "signed": True},
            }
        )
    )
    assert [f["rule_id"] for f in scored["findings"]] == ["SECTXT_INSECURE_OR_MALFORMED_URI"]
    assert scored["findings"][0]["points_deducted"] == 1

    # Unrecognized scheme noted
    unrec = parse_security_txt(
        f"Contact: mailto:security@example.com\nContact: ftp://example.com/sec\nExpires: {future_exp}\n",
        now=FIXED_NOW,
    )
    assert any(w["code"] == "contact_unrecognized_scheme" for w in unrec["warnings"])


def test_encryption_inline_pgp_error_and_openpgp4fpr_passes() -> None:
    future_exp = (FIXED_NOW + timedelta(days=90)).strftime("%Y-%m-%dT%H:%M:%SZ")

    ok = parse_security_txt(
        f"Contact: mailto:sec@example.com\n"
        f"Encryption: openpgp4fpr:5f2de5521c63a801ab59ccb603d44de593d37524\n"
        f"Encryption: dns:5d2d37ab._openpgpkey.example.com?type=OPENPGPKEY\n"
        f"Encryption: https://example.com/pgp-key.txt\n"
        f"Expires: {future_exp}\n",
        now=FIXED_NOW,
    )
    assert ok["status"] == "valid"
    assert ok["errors"] == []
    assert ok["warnings"] == []

    inline_single = parse_security_txt(
        f"Contact: mailto:sec@example.com\n"
        f"Encryption: -----BEGIN PGP PUBLIC KEY BLOCK-----\n"
        f"Expires: {future_exp}\n",
        now=FIXED_NOW,
    )
    assert inline_single["status"] == "invalid"
    assert any(e["code"] == "inline_pgp_key" for e in inline_single["errors"])

    inline_multi = parse_security_txt(
        f"Contact: mailto:sec@example.com\n"
        f"Encryption:\n"
        f"-----BEGIN PGP PUBLIC KEY BLOCK-----\n"
        f"mQINBF...\n"
        f"-----END PGP PUBLIC KEY BLOCK-----\n"
        f"Expires: {future_exp}\n",
        now=FIXED_NOW,
    )
    assert inline_multi["status"] == "invalid"
    assert any(e["code"] == "inline_pgp_key" for e in inline_multi["errors"])


def test_preferred_languages_duplicate_error_and_bad_tag_warning() -> None:
    future_exp = (FIXED_NOW + timedelta(days=90)).strftime("%Y-%m-%dT%H:%M:%SZ")

    ok = parse_security_txt(
        f"Contact: mailto:sec@example.com\nPreferred-Languages: en, en-US, zh-Hans-CN\nExpires: {future_exp}\n",
        now=FIXED_NOW,
    )
    assert ok["status"] == "valid"
    assert ok["errors"] == []
    assert ok["warnings"] == []
    assert ok["fields"]["preferred_languages"] == ["en", "en-US", "zh-Hans-CN"]

    dup = parse_security_txt(
        f"Contact: mailto:sec@example.com\nPreferred-Languages: en\nPreferred-Languages: fr\nExpires: {future_exp}\n",
        now=FIXED_NOW,
    )
    assert dup["status"] == "invalid"
    assert any(e["code"] == "duplicate_preferred_languages" for e in dup["errors"])

    bad_tag = parse_security_txt(
        f"Contact: mailto:sec@example.com\nPreferred-Languages: en, english, 123\nExpires: {future_exp}\n",
        now=FIXED_NOW,
    )
    assert bad_tag["status"] == "valid"
    bad_warnings = [w for w in bad_tag["warnings"] if w["code"] == "invalid_language_tag"]
    assert len(bad_warnings) == 2


def test_canonical_mismatch_and_case_trailing_slash_match() -> None:
    future_exp = (FIXED_NOW + timedelta(days=90)).strftime("%Y-%m-%dT%H:%M:%SZ")

    matched = parse_security_txt(
        f"Contact: mailto:sec@example.com\nCanonical: HTTPS://EXAMPLE.COM/.well-known/security.txt/\nExpires: {future_exp}\n",
        "https://example.com/.well-known/security.txt",
        now=FIXED_NOW,
    )
    assert matched["canonical_matches_url"] is True
    assert matched["warnings"] == []

    mismatch = parse_security_txt(
        f"Contact: mailto:sec@example.com\nCanonical: https://other.example.com/.well-known/security.txt\nExpires: {future_exp}\n",
        "https://example.com/.well-known/security.txt",
        now=FIXED_NOW,
    )
    assert mismatch["canonical_matches_url"] is False
    assert any(w["code"] == "canonical_mismatch" for w in mismatch["warnings"])

    scored = score_posture(
        _baseline_scan(
            {
                "present": True,
                "status_code": 200,
                "path": "/.well-known/security.txt",
                "location": "well-known",
                "final_url": "https://example.com/.well-known/security.txt",
                "https": True,
                "content_type_ok": True,
                "status": "valid",
                "parsed": {**mismatch, "signed": True},
            }
        )
    )
    assert [f["rule_id"] for f in scored["findings"]] == ["SECTXT_CANONICAL_MISMATCH"]
    assert scored["findings"][0]["points_deducted"] == 1


def test_unknown_fields_comments_blank_lines_and_crlf() -> None:
    future_exp = (FIXED_NOW + timedelta(days=90)).strftime("%Y-%m-%dT%H:%M:%SZ")
    raw = (
        "# Leading comment\r\n"
        "\r\n"
        "contact: mailto:sec@example.com\r\n"
        "X-Bug-Bounty: yes\r\n"
        "  # Indented comment\r\n"
        "X-Custom-Header: value\r\n"
        "x-bug-bounty: duplicate-ignored\r\n"
        f"EXPIRES: {future_exp}\r\n"
    )
    parsed = parse_security_txt(raw, "https://example.com/.well-known/security.txt", now=FIXED_NOW)
    assert parsed["status"] == "valid"
    assert parsed["errors"] == []
    assert parsed["warnings"] == []
    assert parsed["unknown_fields"] == ["X-Bug-Bounty", "X-Custom-Header"]
    assert parsed["fields"]["contact"] == ["mailto:sec@example.com"]


def test_clear_signed_wrapper_and_dash_escaped_lines() -> None:
    future_exp = (FIXED_NOW + timedelta(days=90)).strftime("%Y-%m-%dT%H:%M:%SZ")
    signed_text = (
        "-----BEGIN PGP SIGNED MESSAGE-----\n"
        "Hash: SHA512\n"
        "\n"
        "- # Dash-escaped comment\n"
        "- Contact: mailto:sec@example.com\n"
        f"Expires: {future_exp}\n"
        "Policy: https://example.com/security-policy\n"
        "-----BEGIN PGP SIGNATURE-----\n"
        "\n"
        "iQIzBAEBCgAdFiEEFAKEUNVERIFIEDSIGNATURE\n"
        "-----END PGP SIGNATURE-----\n"
    )
    parsed = parse_security_txt(signed_text, "https://example.com/.well-known/security.txt", now=FIXED_NOW)
    assert parsed["status"] == "valid"
    assert parsed["signed"] is True
    assert parsed["fields"]["contact"] == ["mailto:sec@example.com"]
    assert parsed["fields"]["policy"] == ["https://example.com/security-policy"]
    assert parsed["errors"] == []

    # Verify CLI and Markdown label signature as unverified and never claim verification
    scan = _baseline_scan(
        {
            "present": True,
            "status_code": 200,
            "path": "/.well-known/security.txt",
            "location": "well-known",
            "final_url": "https://example.com/.well-known/security.txt",
            "https": True,
            "content_type_ok": True,
            "status": "valid",
            "parsed": parsed,
        }
    )
    scan["score"] = score_posture(scan)
    md = render_markdown_report(scan)
    assert "signed (unverified)" in md
    assert "verified" not in md.lower().replace("unverified", "")


def test_size_limits_too_large_nothing_parsed() -> None:
    future_exp = (FIXED_NOW + timedelta(days=90)).strftime("%Y-%m-%dT%H:%M:%SZ")
    header = f"Contact: mailto:sec@example.com\nExpires: {future_exp}\n"

    # Over 32 KB
    over_bytes = header + ("# " + ("a" * 100) + "\n") * 330
    assert len(over_bytes.encode("utf-8")) > MAX_BYTES
    res_bytes = parse_security_txt(over_bytes, now=FIXED_NOW)
    assert res_bytes["status"] == "too_large"
    assert res_bytes["fields"] == {}
    assert res_bytes["errors"] == []

    # Over 1,000 lines (under 32 KB)
    over_lines = header + ("# c\n" * 1000)
    assert len(over_lines.encode("utf-8")) < MAX_BYTES
    res_lines = parse_security_txt(over_lines, now=FIXED_NOW)
    assert res_lines["status"] == "too_large"
    assert res_lines["fields"] == {}
    assert res_lines["line_count"] == 1002

    # 2,049-character field value
    long_val = "https://example.com/" + ("x" * 2029)
    assert len(long_val) == 2049
    over_field = f"Contact: mailto:sec@example.com\nX-Ignored: foo\nPolicy: {long_val}\nExpires: {future_exp}\n"
    res_field = parse_security_txt(over_field, now=FIXED_NOW)
    assert res_field["status"] == "too_large"
    assert res_field["fields"] == {}
    assert res_field["unknown_fields"] == []

    # Scorer treats too_large as SECTXT_ADVISORY (Info, 0), not SECTXT_INVALID
    scored = score_posture(
        _baseline_scan(
            {
                "present": True,
                "status_code": 200,
                "path": "/.well-known/security.txt",
                "location": "well-known",
                "final_url": "https://example.com/.well-known/security.txt",
                "https": True,
                "content_type_ok": True,
                "status": "too_large",
                "parsed": res_field,
            }
        )
    )
    assert [f["rule_id"] for f in scored["findings"]] == ["SECTXT_ADVISORY"]
    assert scored["findings"][0]["points_deducted"] == 0
    assert scored["posture_score"] == 100


def test_fetch_html_soft_404_both_locations_legacy_only_and_no_extra_urls_requested() -> None:
    future_exp = (FIXED_NOW + timedelta(days=90)).strftime("%Y-%m-%dT%H:%M:%SZ")
    http_tls_stub = {"reachable": True, "final_url": "https://example.com", "cert_status": "valid", "set_cookies": [], "html_snippet": ""}

    # 1) HTML soft-404 with status 200 -> not present
    requested_urls: list[str] = []

    def fake_get_soft404(url: str, **kwargs):
        requested_urls.append(url)
        if url.endswith("/.well-known/security.txt"):
            return _mock_response(200, "<!DOCTYPE html><html><body>404</body></html>", content_type="text/html; charset=utf-8", url=url)
        if url.endswith("/security.txt"):
            return _mock_response(200, "<html>Not found</html>", content_type="text/plain", url=url)
        return _mock_response(404, "Not found", url=url)

    with (
        patch("scanner.passive_checks.requests.head", return_value=_mock_response(404)),
        patch("scanner.passive_checks.requests.get", side_effect=fake_get_soft404),
    ):
        res_soft404 = run_passive_checks("https://example.com", http_tls_stub)

    assert res_soft404["security_txt"]["present"] is False
    assert res_soft404["security_txt"]["status"] == "missing"

    # 2) Both locations present -> well-known copy used; only fixed paths requested, never URLs inside file
    well_known_body = (
        f"Contact: https://example.com/contact-inside-file\n"
        f"Policy: https://example.com/policy-inside-file\n"
        f"Encryption: https://example.com/pgp-inside-file\n"
        f"Acknowledgments: https://example.com/ack-inside-file\n"
        f"Hiring: https://example.com/hiring-inside-file\n"
        f"Canonical: https://example.com/.well-known/security.txt\n"
        f"Expires: {future_exp}\n"
    )
    legacy_body = f"Contact: mailto:legacy@example.com\nExpires: {future_exp}\n"
    requested_urls.clear()

    def fake_get_both(url: str, **kwargs):
        requested_urls.append(url)
        if url.endswith("/.well-known/security.txt"):
            return _mock_response(200, well_known_body, url=url)
        if url.endswith("/security.txt"):
            return _mock_response(200, legacy_body, url=url)
        return _mock_response(404, "", url=url)

    with (
        patch("scanner.passive_checks.requests.head", return_value=_mock_response(404)),
        patch("scanner.passive_checks.requests.get", side_effect=fake_get_both),
    ):
        res_both = run_passive_checks("https://example.com", http_tls_stub)

    sec = res_both["security_txt"]
    assert sec["present"] is True
    assert sec["status_code"] == 200
    assert sec["path"] == "/.well-known/security.txt"
    assert sec["location"] == "well-known"
    assert sec["final_url"] == "https://example.com/.well-known/security.txt"
    assert sec["https"] is True
    assert sec["content_type_ok"] is True
    assert sec["parsed"]["fields"]["contact"] == ["https://example.com/contact-inside-file"]
    assert all("inside-file" not in u for u in requested_urls)
    assert set(requested_urls) <= {
        "https://example.com/robots.txt",
        "https://example.com/.well-known/security.txt",
        "https://example.com/security.txt",
    }

    # 3) Legacy only -> SECTXT_LEGACY_LOCATION_ONLY (-1)
    def fake_get_legacy(url: str, **kwargs):
        if url.endswith("/.well-known/security.txt"):
            return _mock_response(404, "", url=url)
        if url.endswith("/security.txt"):
            return _mock_response(200, legacy_body, url=url)
        return _mock_response(404, "", url=url)

    with (
        patch("scanner.passive_checks.requests.head", return_value=_mock_response(404)),
        patch("scanner.passive_checks.requests.get", side_effect=fake_get_legacy),
    ):
        res_legacy = run_passive_checks("https://example.com", http_tls_stub)

    assert res_legacy["security_txt"]["location"] == "legacy"
    assert res_legacy["security_txt"]["path"] == "/security.txt"
    scored_legacy = score_posture({**_baseline_scan(), "passive_checks": res_legacy})
    rules_legacy = {f["rule_id"]: f for f in scored_legacy["findings"]}
    assert "SECTXT_LEGACY_LOCATION_ONLY" in rules_legacy
    assert rules_legacy["SECTXT_LEGACY_LOCATION_ONLY"]["points_deducted"] == 1

    # 4) File without Contact line is present but invalid (not "not found")
    def fake_get_no_contact(url: str, **kwargs):
        if url.endswith("/.well-known/security.txt"):
            return _mock_response(200, f"Expires: {future_exp}\n", url=url)
        return _mock_response(404, "", url=url)

    with (
        patch("scanner.passive_checks.requests.head", return_value=_mock_response(404)),
        patch("scanner.passive_checks.requests.get", side_effect=fake_get_no_contact),
    ):
        res_no_contact = run_passive_checks("https://example.com", http_tls_stub)

    assert res_no_contact["security_txt"]["present"] is True
    assert res_no_contact["security_txt"]["parsed"]["status"] == "invalid"


def test_waf_403_unknown_and_http_redirect_and_module_cap_and_evidence_truncation() -> None:
    http_tls_stub = {"reachable": True, "final_url": "https://example.com", "cert_status": "valid", "set_cookies": [], "html_snippet": ""}

    # 403 + WAF header on both paths -> unknown, SECTXT_MISSING is Info with 0 points
    def fake_get_waf(url: str, **kwargs):
        if "security.txt" in url:
            return _mock_response(403, "Blocked", content_type="text/html", headers={"CF-Mitigated": "challenge"}, url=url)
        return _mock_response(404, "", url=url)

    with (
        patch("scanner.passive_checks.requests.head", return_value=_mock_response(404)),
        patch("scanner.passive_checks.requests.get", side_effect=fake_get_waf),
    ):
        res_waf = run_passive_checks("https://example.com", http_tls_stub)

    assert res_waf["security_txt"]["present"] is False
    assert res_waf["security_txt"]["waf_blocked"] is True
    assert res_waf["security_txt"]["status"] == "unknown"
    scored_waf = score_posture({**_baseline_scan(), "passive_checks": res_waf})
    assert len(scored_waf["findings"]) == 1
    assert scored_waf["findings"][0]["rule_id"] == "SECTXT_MISSING"
    assert scored_waf["findings"][0]["severity"] == "Info"
    assert scored_waf["findings"][0]["points_deducted"] == 0
    assert scored_waf["posture_score"] == 100

    # Redirect via HTTP hop -> redirected_to_http=True and SECTXT_NOT_HTTPS (-2)
    hop = MagicMock()
    hop.url = "https://example.com/.well-known/security.txt"
    hop.status_code = 302
    hop.headers = {"Location": "http://cdn.example.com/security.txt"}
    future_exp = (FIXED_NOW + timedelta(days=90)).strftime("%Y-%m-%dT%H:%M:%SZ")
    redir_body = f"Contact: mailto:sec@example.com\nExpires: {future_exp}\n"

    def fake_get_http_hop(url: str, **kwargs):
        if url.endswith("/.well-known/security.txt"):
            return _mock_response(
                200,
                redir_body,
                url="https://cdn.example.com/security.txt",
                history=[hop],
            )
        return _mock_response(404, "", url=url)

    with (
        patch("scanner.passive_checks.requests.head", return_value=_mock_response(404)),
        patch("scanner.passive_checks.requests.get", side_effect=fake_get_http_hop),
    ):
        res_http_hop = run_passive_checks("https://example.com", http_tls_stub)

    assert res_http_hop["security_txt"]["redirected_to_http"] is True
    scored_hop = score_posture({**_baseline_scan(), "passive_checks": res_http_hop})
    assert any(f["rule_id"] == "SECTXT_NOT_HTTPS" and f["points_deducted"] == 2 for f in scored_hop["findings"])

    # Redirect to HTTP + legacy + expired + invalid + http: URI + canonical mismatch -> module cap at -8
    past = (FIXED_NOW - timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ")
    long_http = "http://example.com/" + ("a" * 300)
    bad_parsed = parse_security_txt(
        f"Contact: {long_http}\nCanonical: https://other.example.com/.well-known/security.txt\nExpires: {past}\nPreferred-Languages: en\nPreferred-Languages: fr\n",
        "http://example.com/security.txt",
        now=FIXED_NOW,
    )
    heavy_sec = {
        "present": True,
        "status_code": 200,
        "path": "/security.txt",
        "location": "legacy",
        "final_url": "http://example.com/security.txt",
        "https": False,
        "content_type_ok": False,
        "content_type": "text/plain",
        "redirected_to_http": True,
        "status": "expired",
        "parsed": bad_parsed,
    }
    scored_heavy = score_posture(_baseline_scan(heavy_sec))
    sec_findings = [f for f in scored_heavy["findings"] if f["rule_id"].startswith("SECTXT_")]
    total_sec_deduction = sum(f["points_deducted"] for f in sec_findings)
    assert total_sec_deduction == 8
    assert scored_heavy["posture_score"] == 92
    for f in sec_findings:
        assert len(f["evidence"]) <= 200


def test_sqlite_roundtrip_and_cli_markdown_and_advisor_minimal(tmp_path, capsys) -> None:
    future_exp = (FIXED_NOW + timedelta(days=90)).strftime("%Y-%m-%dT%H:%M:%SZ")
    parsed = parse_security_txt(
        f"Contact: mailto:secret-contact@example.com\n"
        f"Policy: https://example.com/secret-policy-url\n"
        f"Expires: {future_exp}\n"
        f"Expires: {future_exp}\n",
        "https://example.com/.well-known/security.txt",
        now=FIXED_NOW,
    )
    sec_payload = {
        "present": True,
        "status_code": 200,
        "path": "/.well-known/security.txt",
        "location": "well-known",
        "final_url": "https://example.com/.well-known/security.txt",
        "https": True,
        "content_type_ok": True,
        "content_type": "text/plain; charset=utf-8",
        "redirected_to_http": False,
        "redirects": [],
        "waf_blocked": False,
        "waf_signals": [],
        "status": "invalid",
        "parsed": parsed,
    }
    scan = _baseline_scan(sec_payload)
    scan["score"] = score_posture(scan)

    # SQLite round-trip preserves old keys and new parsed data
    db_file = str(tmp_path / "sec_txt.db")
    scan_id = save_scan(scan, db_path=db_file)
    loaded = get_scan(scan_id, db_path=db_file)
    assert loaded is not None
    loaded_sec = loaded["passive_checks"]["security_txt"]
    assert loaded_sec["present"] is True
    assert loaded_sec["status_code"] == 200
    assert loaded_sec["path"] == "/.well-known/security.txt"
    assert loaded_sec["location"] == "well-known"
    assert loaded_sec["final_url"] == "https://example.com/.well-known/security.txt"
    assert loaded_sec["https"] is True
    assert loaded_sec["content_type_ok"] is True
    assert loaded_sec["parsed"]["fields"]["contact"] == ["mailto:secret-contact@example.com"]
    assert loaded_sec["parsed"]["expires"]["status"] == "invalid"

    # Markdown and CLI terminal report include security.txt block
    md = render_markdown_report(loaded)
    assert "## security.txt" in md
    assert "well-known (/.well-known/security.txt)" in md
    assert "unsigned (unverified)" in md
    assert "mailto:secret-contact@example.com" in md
    assert "https://example.com/secret-policy-url" in md

    cli._print_terminal_summary(loaded)
    term_out = capsys.readouterr().out
    assert "security.txt:" in term_out
    assert "well-known (/.well-known/security.txt)" in term_out
    assert "unsigned (unverified)" in term_out
    assert "mailto:secret-contact@example.com" in term_out
    assert "https://example.com/secret-policy-url" in term_out

    # Advisor minimal mode: includes status, expiry status, and error codes; NO raw Contact or URL values
    adv_min = build_advisor_scan_payload(loaded, minimal=True)
    serialized_min = json.dumps(adv_min)
    assert adv_min["security_txt"]["status"] == "invalid"
    assert adv_min["security_txt"]["expiry_status"] == "invalid"
    assert "duplicate_expires" in adv_min["security_txt"]["error_codes"]
    assert "secret-contact@example.com" not in serialized_min
    assert "secret-policy-url" not in serialized_min
    assert "https://example.com/.well-known/security.txt" not in serialized_min

    # Assistant context wraps security.txt inside untrusted <scan_data> block
    ctx = format_scan_context_block(loaded)
    assert "<scan_data>" in ctx and "</scan_data>" in ctx
    asst_payload = build_assistant_scan_payload(loaded)
    assert asst_payload["passive_checks"]["security_txt"]["status"] == "invalid"
    assert "duplicate_expires" in asst_payload["passive_checks"]["security_txt"]["error_codes"]

    # Flask export endpoints include the new security.txt data
    test_app = app_module.create_app(db_path=db_file)
    client = test_app.test_client()
    resp_json = client.get(f"/api/scans/{scan_id}/export?format=json")
    assert resp_json.status_code == 200
    exported_json = json.loads(resp_json.get_data(as_text=True))
    assert exported_json["passive_checks"]["security_txt"]["parsed"]["fields"]["contact"] == [
        "mailto:secret-contact@example.com"
    ]
    resp_md = client.get(f"/api/scans/{scan_id}/export?format=markdown")
    assert resp_md.status_code == 200
    assert "## security.txt" in resp_md.get_data(as_text=True)

    # CLI --format markdown prints security.txt block
    with patch("cli.run_scan", return_value=loaded):
        rc = cli.main(["example.com", "--authorized", "--no-save", "--format", "markdown"])
    assert rc == 0
    md_cli_out = capsys.readouterr().out
    assert "## security.txt" in md_cli_out
    assert "mailto:secret-contact@example.com" in md_cli_out


def test_web_ui_hostile_security_txt_escaped_and_https_only_links() -> None:
    if shutil.which("node") is None:
        pytest.skip("Node.js not installed")

    index_html_path = (WEB_DIR / "index.html").as_posix()
    app_js_path = (WEB_DIR / "app.js").as_posix()

    node_script = r"""
const fs = require("node:fs");
const assert = require("node:assert/strict");

const html = fs.readFileSync(process.env.INDEX_HTML_PATH, "utf8");
const appJs = fs.readFileSync(process.env.APP_JS_PATH, "utf8");

class FakeClassList {
  constructor() { this.set = new Set(); }
  add(...n) { n.forEach((x) => this.set.add(x)); }
  remove(...n) { n.forEach((x) => this.set.delete(x)); }
  toggle(name, force) {
    if (force === undefined) {
      if (this.set.has(name)) { this.set.delete(name); return false; }
      this.set.add(name); return true;
    }
    if (force) this.set.add(name); else this.set.delete(name);
    return Boolean(force);
  }
  contains(name) { return this.set.has(name); }
}

class FakeElement {
  constructor(tagName = "div", id = "") {
    this.tagName = tagName.toUpperCase();
    this.id = id;
    this.children = [];
    this.childNodes = [];
    this.attributes = {};
    this.dataset = {};
    this.style = {};
    this.listeners = {};
    this.classList = new FakeClassList();
    this._textContent = "";
    this._innerHTML = "";
    this.value = "";
    this.checked = false;
    this.disabled = false;
    this.href = "";
    this.target = "";
    this.rel = "";
    this.options = [];
  }
  set className(v) { this.classList.set = new Set(String(v || "").split(/\s+/).filter(Boolean)); }
  get className() { return Array.from(this.classList.set).join(" "); }
  set textContent(v) { this._textContent = String(v ?? ""); this._innerHTML = ""; this.children = []; this.childNodes = []; }
  get textContent() { return this.childNodes.length ? this.childNodes.map((c) => c.textContent).join("") : this._textContent; }
  set innerHTML(v) { this._innerHTML = String(v ?? ""); this.children = []; this.childNodes = []; }
  get innerHTML() { return this._innerHTML; }
  appendChild(c) { this.childNodes.push(c); this.children.push(c); return c; }
  replaceChildren(...nodes) { this.children = []; this.childNodes = []; nodes.forEach((n) => this.appendChild(n)); }
  setAttribute(k, v) { this.attributes[String(k).toLowerCase()] = String(v); }
  getAttribute(k) { return this.attributes[String(k).toLowerCase()] ?? null; }
  addEventListener(type, fn) { (this.listeners[type] ||= []).push(fn); }
  async dispatch(type, evt = {}) { for (const fn of this.listeners[type] || []) await fn({ preventDefault() {}, stopPropagation() {}, target: this, ...evt }); }
  querySelector() { return new FakeElement("span"); }
  closest() { return null; }
  focus() {}
}

const byId = new Map();
for (const m of html.matchAll(/<([a-zA-Z0-9]+)[^>]*\bid="([^"]+)"[^>]*>/g)) {
  const el = new FakeElement(m[1], m[2]);
  if (/class="[^"]*\bhidden\b/.test(m[0])) el.classList.add("hidden");
  byId.set(m[2], el);
}

const fakeDoc = {
  getElementById(id) { if (!byId.has(id)) byId.set(id, new FakeElement("div", id)); return byId.get(id); },
  createElement(tag) { return new FakeElement(tag); },
  createDocumentFragment() { return new FakeElement("fragment"); },
  querySelectorAll() { return []; },
};

let nextScanResponse = null;
global.window = { matchMedia: () => ({ matches: false, addEventListener() {} }), location: { href: "" } };
global.document = fakeDoc;
global.localStorage = { getItem: () => null, setItem() {} };
global.requestAnimationFrame = (fn) => fn();
global.fetch = async (url) => {
  if (url === "/api/scans") return { ok: true, json: async () => ({ scans: [] }) };
  if (url === "/api/scan") return { ok: true, json: async () => nextScanResponse };
  throw new Error("Unexpected fetch: " + url);
};

eval(appJs);

function walk(node, pred, out = []) {
  if (pred(node)) out.push(node);
  for (const ch of node.children || []) walk(ch, pred, out);
  return out;
}

(async () => {
  byId.get("authorizedCheck").checked = true;
  byId.get("targetInput").value = "example.com";

  nextScanResponse = {
    scan_id: 1,
    target: "https://example.com",
    hostname: "example.com",
    scanned_at: "2026-06-01T12:00:00Z",
    http_tls: { reachable: true, https_supported: true, waf_signals: [], headers: {}, security_headers: {}, server_banners: {} },
    dns: { records: {}, subdomains: [] },
    whois: {},
    open_ports: [],
    tech_stack: [],
    passive_checks: {
      robots_txt: { present: false, disallow_count: 0 },
      exposed_paths: [],
      mixed_content: [],
      cookies: [],
      security_txt: {
        present: true,
        status_code: 200,
        path: "/.well-known/security.txt",
        location: "well-known",
        final_url: "https://example.com/.well-known/security.txt",
        https: true,
        content_type_ok: true,
        status: "invalid",
        parsed: {
          signed: true,
          status: "invalid",
          expires: { value: "2027-01-01T00:00:00Z", days_remaining: 214, status: "valid" },
          fields: {
            contact: [
              "<img src=x onerror=alert(1)>",
              "mailto:security@example.com",
              "tel:+1-555-0100",
              "https://example.com/security-contact",
            ],
            policy: ["javascript:alert(1)", "https://example.com/policy"],
            acknowledgments: ["http://example.com/thanks"],
            hiring: ["data:text/html,<script>alert(1)</script>"],
            encryption: ["openpgp4fpr:5f2de5521c63a801ab59ccb603d44de593d37524"],
            canonical: ["https://example.com/.well-known/security.txt"],
          },
          errors: [{ code: "no_valid_contact", message: "Bad <script>alert(1)</script>" }],
          warnings: [{ code: "policy_invalid_uri", message: "Unsafe javascript: URI" }],
        },
      },
    },
    score: { posture_score: 97, exposure_risk_score: 3, grade: "A", risk_level: "Low", total_deductions: 3, findings_count: 0, severity_counts: {}, cdn_waf_detected: false, findings: [] },
    errors: [],
  };

  await byId.get("scanForm").dispatch("submit");

  const cardBody = byId.get("securityTxtBody");
  assert.equal(byId.get("securityTxtStatusBadge").textContent, "Invalid");
  assert.equal(byId.get("securityTxtSignedBadge").textContent, "Signed (unverified)");
  assert.equal(walk(cardBody, (n) => n.tagName === "IMG" || n.tagName === "SCRIPT").length, 0);

  const links = walk(cardBody, (n) => n.tagName === "A");
  const linkHrefs = links.map((a) => a.href);
  assert.deepEqual(linkHrefs, [
    "https://example.com/.well-known/security.txt",
    "https://example.com/security-contact",
    "https://example.com/policy",
    "https://example.com/.well-known/security.txt",
  ]);
  for (const a of links) {
    assert.equal(a.target, "_blank");
    assert.equal(a.rel, "noopener noreferrer");
  }

  // Hostile/non-https values appear as plain text and are NOT linked
  assert.equal(cardBody.textContent.includes("<img src=x onerror=alert(1)>"), true);
  assert.equal(cardBody.textContent.includes("javascript:alert(1)"), true);
  assert.equal(cardBody.textContent.includes("mailto:security@example.com"), true);
  assert.equal(cardBody.textContent.includes("tel:+1-555-0100"), true);
  assert.equal(cardBody.textContent.includes("data:text/html,<script>alert(1)</script>"), true);

  // Verify remaining status badges
  const cases = [
    [{ present: false, status: "missing" }, "Missing"],
    [{ present: false, status: "unknown", waf_blocked: true, waf_signals: ["HTTP 403"] }, "Unknown (blocked)"],
    [{ present: true, status: "expired", parsed: { status: "invalid", signed: false, expires: { status: "expired", value: "2020-01-01T00:00:00Z", days_remaining: -100 }, fields: {} } }, "Expired"],
    [{ present: true, status: "too_large", parsed: { status: "too_large", signed: false, expires: { status: "missing" }, fields: {} } }, "Too large"],
    [{ present: true, status: "valid", parsed: { status: "valid", signed: false, expires: { status: "valid", value: "2027-01-01T00:00:00Z", days_remaining: 200 }, fields: {} } }, "Valid"],
  ];
  for (const [secTxt, expectedBadge] of cases) {
    nextScanResponse = { ...nextScanResponse, passive_checks: { ...nextScanResponse.passive_checks, security_txt: secTxt } };
    await byId.get("scanForm").dispatch("submit");
    assert.equal(byId.get("securityTxtStatusBadge").textContent, expectedBadge);
  }

  console.log("SECURITY_TXT_UI_PASSED");
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
"""

    proc = subprocess.run(
        ["node", "-e", node_script],
        env={
            **dict(
                __import__("os").environ,
                INDEX_HTML_PATH=index_html_path,
                APP_JS_PATH=app_js_path,
            )
        },
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"Node UI test failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    assert "SECURITY_TXT_UI_PASSED" in proc.stdout
