"""Tests for Observatory-style header grade engine, DB migration, exports, advisor, and UI."""

from __future__ import annotations

import json
from pathlib import Path
import shutil
import sqlite3
import subprocess
from unittest.mock import patch

import pytest

import app as app_module
import cli
from scanner.ai_advisor import build_advisor_scan_payload
from scanner.assistant import build_assistant_scan_payload
from scanner.db import get_scan, save_scan
from scanner.header_grade import (
    HEADER_GRADE_DISCLAIMER,
    RUBRIC_VERSION,
    grade_headers,
    score_to_letter_grade,
)
from scanner.runner import render_markdown_report, run_scan
from scanner.scorer import score_posture

ROOT_DIR = Path(__file__).resolve().parent.parent
WEB_DIR = ROOT_DIR / "web"


def _base_http_tls(headers: dict | None = None, **overrides) -> dict:
    data = {
        "reachable": True,
        "final_url": "https://example.com/",
        "status_code": 200,
        "https_supported": True,
        "tls_version": "TLSv1.3",
        "cert_status": "valid",
        "cert_days_remaining": 180,
        "http_reachable": True,
        "http_status_code": 301,
        "http_redirect_location": "https://example.com/",
        "http_redirects_to_https": True,
        "headers": headers if headers is not None else {},
        "html_snippet": "<html><body><h1>Hello</h1></body></html>",
    }
    data.update(overrides)
    return data


def _tests_by_name(result: dict) -> dict[str, dict]:
    return {t["name"]: t for t in result["tests"]}


def test_worked_example_no_security_headers_scores_30_grade_d() -> None:
    res = grade_headers(_base_http_tls({}), {"cookies": []}, {"hsts_preload_status": "ok", "list_status": "not_preloaded"}, {})
    assert res["score"] == 30
    assert res["score_after_penalties"] == 30
    assert res["bonus_applied"] is False
    assert res["grade"] == "D"
    assert res["disclaimer"] == HEADER_GRADE_DISCLAIMER
    assert "2026-12-31" in RUBRIC_VERSION
    assert "https://github.com/mdn/mdn-http-observatory" in RUBRIC_VERSION

    by_name = _tests_by_name(res)
    assert by_name["Content-Security-Policy"]["modifier"] == -25
    assert by_name["Strict-Transport-Security"]["modifier"] == -20
    assert by_name["X-Frame-Options"]["modifier"] == -20
    assert by_name["X-Content-Type-Options"]["modifier"] == -5
    assert by_name["Redirection"]["modifier"] == 0
    assert by_name["CORS"]["status"] == "not_assessed"


def test_bonus_gate_95_applies_bonuses_while_80_does_not() -> None:
    # Only X-Content-Type-Options missing (-5) -> 95 after penalties -> bonuses apply
    strong_headers = {
        "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
        "Strict-Transport-Security": "max-age=31536000",
        "Referrer-Policy": "strict-origin-when-cross-origin",
        "Cross-Origin-Resource-Policy": "same-origin",
    }
    res_95 = grade_headers(_base_http_tls(strong_headers), {"cookies": []}, {"hsts_preload_status": "skipped"}, {})
    assert res_95["score_after_penalties"] == 95
    assert res_95["bonus_applied"] is True
    # +5 (CSP) +5 (RP) +5 (XFO via CSP) +10 (CORP) = +25 -> 120 (A+)
    assert res_95["score"] == 120
    assert res_95["grade"] == "A+"

    # One -20 result (XFO missing) plus available bonuses -> 80 < 90 -> no bonuses applied
    missing_xfo_headers = {
        "Content-Security-Policy": "default-src 'none'",
        "Strict-Transport-Security": "max-age=31536000",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
        "Cross-Origin-Resource-Policy": "same-origin",
    }
    res_80 = grade_headers(
        _base_http_tls(missing_xfo_headers),
        {"cookies": []},
        {"hsts_preload_status": "ok", "list_status": "preloaded"},
        {},
    )
    assert res_80["score_after_penalties"] == 80
    assert res_80["bonus_applied"] is False
    assert res_80["score"] == 80
    assert res_80["grade"] == "B+"


def test_perfect_case_clamped_at_145_and_grade_boundaries() -> None:
    perfect_headers = {
        "Content-Security-Policy": "default-src 'none'; script-src 'self'; frame-ancestors 'none'",
        "Strict-Transport-Security": "max-age=31536000; includeSubDomains; preload",
        "Referrer-Policy": "no-referrer",
        "X-Content-Type-Options": "nosniff",
        "Cross-Origin-Resource-Policy": "same-origin",
        "Cross-Origin-Embedder-Policy": "require-corp",
        "Cross-Origin-Opener-Policy": "same-origin",
    }
    perfect_html = (
        '<html><head>'
        '<script src="https://cdn.example.com/app.js" integrity="sha384-oqVuAfXRKap7fdgcCY5uykM6+R9GqQ8K/uxy9rx7HNQlGYl1kPzQho1wx4JwY8w"></script>'
        "</head></html>"
    )
    cookies = [{"name": "session_id", "is_session_cookie": True, "secure": True, "httponly": True, "samesite": "Strict"}]
    res = grade_headers(
        _base_http_tls(perfect_headers, html_snippet=perfect_html),
        {"cookies": cookies},
        {"hsts_preload_status": "ok", "list_status": "preloaded"},
        {},
    )
    assert res["score_after_penalties"] == 100
    assert res["bonus_applied"] is True
    assert res["score"] == 145
    assert res["grade"] == "A+"

    # Exact grade boundary checks
    assert score_to_letter_grade(24) == "F"
    assert score_to_letter_grade(25) == "D-"
    assert score_to_letter_grade(89) == "A-"
    assert score_to_letter_grade(90) == "A"
    assert score_to_letter_grade(100) == "A+"


def test_csp_cases_and_xfo_and_hsts_cases() -> None:
    def _csp(policy: str | None, *, report_only: str | None = None) -> dict:
        hdrs = {}
        if policy is not None:
            hdrs["Content-Security-Policy"] = policy
        if report_only is not None:
            hdrs["Content-Security-Policy-Report-Only"] = report_only
        return _tests_by_name(grade_headers(_base_http_tls(hdrs), {"cookies": []}, {}, {}))["Content-Security-Policy"]

    assert _csp("default-src 'none'")["modifier"] == 10
    assert _csp("default-src 'self'; script-src 'self' 'unsafe-inline'")["modifier"] == -20
    assert _csp("default-src 'self'; style-src 'self' 'unsafe-inline'")["modifier"] == 0
    assert _csp("default-src 'self'; script-src 'self' 'unsafe-eval'")["modifier"] == -10
    assert _csp("default-src 'self'; script-src http://cdn.example.com")["modifier"] == -20
    assert _csp("default-src 'self'; img-src http://cdn.example.com")["modifier"] == -10
    assert _csp(None, report_only="default-src 'none'")["modifier"] == -25
    assert _csp("default-src 'self'; script-src 'self'; script-src 'none'")["modifier"] == 0
    assert _csp("not-a-valid-directive foo")["modifier"] == -25

    # XFO via CSP frame-ancestors earns +5
    xfo_csp = _tests_by_name(
        grade_headers(_base_http_tls({"Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'"}), {"cookies": []}, {}, {})
    )["X-Frame-Options"]
    assert xfo_csp["modifier"] == 5
    assert xfo_csp["result"] == "x-frame-options-implemented-via-csp"

    # HSTS under 6 months -> -10; preloaded -> +5; skipped -> 0 (no preload bonus, no penalty)
    hsts_short = _tests_by_name(
        grade_headers(_base_http_tls({"Strict-Transport-Security": "max-age=3600"}), {"cookies": []}, {}, {})
    )["Strict-Transport-Security"]
    assert hsts_short["modifier"] == -10

    hsts_pre = _tests_by_name(
        grade_headers(
            _base_http_tls({"Strict-Transport-Security": "max-age=31536000; includeSubDomains; preload"}),
            {"cookies": []},
            {"hsts_preload_status": "ok", "list_status": "preloaded"},
            {},
        )
    )["Strict-Transport-Security"]
    assert hsts_pre["modifier"] == 5

    hsts_skipped = _tests_by_name(
        grade_headers(
            _base_http_tls({"Strict-Transport-Security": "max-age=31536000"}),
            {"cookies": []},
            {"hsts_preload_status": "skipped", "list_status": "unknown"},
            {},
        )
    )["Strict-Transport-Security"]
    assert hsts_skipped["modifier"] == 0


def test_cookie_grading_cases() -> None:
    def _cookies_res(cookies: list[dict], headers: dict | None = None) -> dict:
        return _tests_by_name(grade_headers(_base_http_tls(headers or {}), {"cookies": cookies}, {}, {}))["Cookies"]

    assert _cookies_res([{"name": "session_id", "is_session_cookie": True, "secure": False, "httponly": True}])["modifier"] == -40
    assert _cookies_res([{"name": "session_id", "is_session_cookie": True, "secure": True, "httponly": False}])["modifier"] == -30

    # Non-session-like name is not penalized as a session cookie (-40/-30)
    non_session = _cookies_res([{"name": "theme_pref", "secure": True, "httponly": False, "samesite": "Lax"}])
    assert non_session["modifier"] >= 0

    non_session_no_sec = _cookies_res([{"name": "theme_pref", "secure": False, "httponly": False}])
    assert non_session_no_sec["modifier"] == -20

    # HSTS mitigates missing Secure flag (-10 for session, -5 for non-session)
    hsts_hdr = {"Strict-Transport-Security": "max-age=31536000"}
    assert _cookies_res([{"name": "session_id", "is_session_cookie": True, "secure": False, "httponly": True}], hsts_hdr)["modifier"] == -10
    assert _cookies_res([{"name": "theme_pref", "secure": False, "httponly": False}], hsts_hdr)["modifier"] == -5

    # Invalid SameSite and anti-CSRF cookie without SameSite -> -20
    assert _cookies_res([{"name": "prefs", "secure": True, "httponly": True, "samesite": "Bogus"}])["modifier"] == -20
    assert _cookies_res([{"name": "csrftoken", "secure": True, "httponly": False}])["modifier"] == -20


def test_redirection_referrer_policy_sri_and_cross_origin_headers() -> None:
    # Redirection variants
    off_host = _tests_by_name(
        grade_headers(_base_http_tls({}, http_redirect_location="https://www.example.com/"), {}, {}, {})
    )["Redirection"]
    assert off_host["modifier"] == -5

    first_not_https = _tests_by_name(
        grade_headers(
            _base_http_tls({}, http_redirect_location="http://www.example.com/", http_redirects_to_https=True),
            {},
            {},
            {},
        )
    )["Redirection"]
    assert first_not_https["modifier"] == -10

    no_redir = _tests_by_name(
        grade_headers(_base_http_tls({}, http_status_code=200, http_redirect_location=None, http_redirects_to_https=False), {}, {}, {})
    )["Redirection"]
    assert no_redir["modifier"] == -20

    invalid_cert = _tests_by_name(grade_headers(_base_http_tls({}, cert_status="expired"), {}, {}, {}))["Redirection"]
    assert invalid_cert["modifier"] == -20

    no_http = _tests_by_name(grade_headers(_base_http_tls({}, http_reachable=False), {}, {}, {}))["Redirection"]
    assert no_http["modifier"] == 0

    # Referrer-Policy variants
    assert _tests_by_name(grade_headers(_base_http_tls({"Referrer-Policy": "strict-origin-when-cross-origin"}), {}, {}, {}))["Referrer-Policy"]["modifier"] == 5
    assert _tests_by_name(grade_headers(_base_http_tls({"Referrer-Policy": "no-referrer-when-downgrade"}), {}, {}, {}))["Referrer-Policy"]["modifier"] == 0
    assert _tests_by_name(grade_headers(_base_http_tls({"Referrer-Policy": "unsafe-url"}), {}, {}, {}))["Referrer-Policy"]["modifier"] == -5
    assert _tests_by_name(grade_headers(_base_http_tls({"Referrer-Policy": "invalid-policy"}), {}, {}, {}))["Referrer-Policy"]["modifier"] == -5

    # SRI variants
    sri_same = _tests_by_name(grade_headers(_base_http_tls({}, html_snippet='<script src="/app.js"></script>'), {}, {}, {}))["Subresource Integrity"]
    assert sri_same["modifier"] == 0
    sri_ext_no_hash = _tests_by_name(grade_headers(_base_http_tls({}, html_snippet='<script src="https://cdn.example.com/a.js"></script>'), {}, {}, {}))["Subresource Integrity"]
    assert sri_ext_no_hash["modifier"] == -5
    sri_mixed_with_hash = _tests_by_name(
        grade_headers(
            _base_http_tls({}, html_snippet='<script src="https://cdn.example.com/a.js" integrity="sha384-abc"></script><script src="http://evil.example/b.js"></script>'),
            {},
            {},
            {},
        )
    )["Subresource Integrity"]
    assert sri_mixed_with_hash["modifier"] == -20
    sri_ext_insecure = _tests_by_name(grade_headers(_base_http_tls({}, html_snippet='<script src="http://evil.example/b.js"></script>'), {}, {}, {}))["Subresource Integrity"]
    assert sri_ext_insecure["modifier"] == -50

    # CORP / COEP / COOP variants
    co_hdrs = {
        "Cross-Origin-Resource-Policy": "same-site",
        "Cross-Origin-Embedder-Policy": "credentialless",
        "Cross-Origin-Opener-Policy": "noopener-allow-popups",
    }
    co_res = _tests_by_name(grade_headers(_base_http_tls(co_hdrs), {}, {}, {}))
    assert co_res["Cross-Origin-Resource-Policy"]["modifier"] == 10
    assert co_res["Cross-Origin-Embedder-Policy"]["modifier"] == 10
    assert co_res["Cross-Origin-Opener-Policy"]["modifier"] == 10

    co_bad = _tests_by_name(
        grade_headers(
            _base_http_tls(
                {
                    "Cross-Origin-Resource-Policy": "bogus",
                    "Cross-Origin-Embedder-Policy": "bogus",
                    "Cross-Origin-Opener-Policy": "bogus",
                }
            ),
            {},
            {},
            {},
        )
    )
    assert co_bad["Cross-Origin-Resource-Policy"]["modifier"] == -5
    assert co_bad["Cross-Origin-Embedder-Policy"]["modifier"] == -5
    assert co_bad["Cross-Origin-Opener-Policy"]["modifier"] == -5


def test_not_graded_waf_partial_sri_and_cors_always_not_assessed() -> None:
    # No main-page response -> not_graded, never F
    res_unreach = grade_headers({"reachable": False, "https_supported": False}, {}, {}, {})
    assert res_unreach["grade"] == "not_graded"
    assert res_unreach["score"] is None
    assert all(t["status"] == "not_assessed" for t in res_unreach["tests"])

    # Blocked main-page fetch -> not_graded, never F
    res_blocked = grade_headers(
        {"reachable": True, "https_supported": True, "status_code": 403, "waf_detected": True, "headers": {}},
        {},
        {},
        {"cdn_waf_detected": True, "waf_interference_suspected": True},
    )
    assert res_blocked["grade"] == "not_graded"

    # waf_interference_suspected with HTTPS unreachable -> HSTS & Redirection not_assessed, partial=True, no -20
    res_waf_tls = grade_headers(
        _base_http_tls(
            {
                "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
                "X-Content-Type-Options": "nosniff",
            },
            https_supported=False,
            status_code=403,
            tls_error="SSLError: handshake failure",
        ),
        {"cookies": []},
        {},
        {"cdn_waf_detected": True, "waf_interference_suspected": True},
    )
    by_name = _tests_by_name(res_waf_tls)
    assert res_waf_tls["partial"] is True
    assert by_name["Strict-Transport-Security"]["status"] == "not_assessed"
    assert by_name["Strict-Transport-Security"]["modifier"] == 0
    assert by_name["Redirection"]["status"] == "not_assessed"
    assert by_name["Redirection"]["modifier"] == 0
    assert res_waf_tls["grade"] != "F"

    # HTML not parseable -> SRI not_assessed
    res_bad_html = grade_headers(
        _base_http_tls({}, html_snippet="<script src='https://cdn.example.com/a.js"),
        {"cookies": []},
        {},
        {},
    )
    assert _tests_by_name(res_bad_html)["Subresource Integrity"]["status"] == "not_assessed"

    # CORS is always not_assessed
    assert _tests_by_name(res_bad_html)["CORS"]["status"] == "not_assessed"


def test_no_network_calls_and_posture_score_unchanged() -> None:
    baseline_scan = {
        "http_tls": _base_http_tls({}),
        "whois": {"days_until_expiration": 180, "dnssec_status": "signed"},
        "tech_stack": [],
        "passive_checks": {"cookies": [], "exposed_paths": []},
        "open_ports": [],
    }
    score_without = score_posture(baseline_scan)

    with (
        patch("requests.get", side_effect=AssertionError("network call forbidden")),
        patch("requests.head", side_effect=AssertionError("network call forbidden")),
        patch("socket.create_connection", side_effect=AssertionError("socket call forbidden")),
    ):
        hg = grade_headers(baseline_scan["http_tls"], baseline_scan["passive_checks"], {}, {})
        score_with = score_posture({**baseline_scan, "header_grade": hg})

    assert score_with == score_without


def test_sqlite_roundtrip_old_row_migration_cli_markdown_advisor_and_ui(tmp_path, capsys) -> None:
    # 1) Legacy DB without header_grade_json migrates cleanly and loads old rows safely
    legacy_db = str(tmp_path / "legacy.db")
    with sqlite3.connect(legacy_db) as conn:
        conn.execute(
            """
            CREATE TABLE scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target TEXT NOT NULL,
                hostname TEXT NOT NULL,
                domain TEXT NOT NULL,
                scanned_at TEXT NOT NULL,
                posture_score INTEGER NOT NULL,
                exposure_risk_score INTEGER NOT NULL,
                grade TEXT NOT NULL,
                risk_level TEXT NOT NULL,
                total_deductions INTEGER NOT NULL,
                findings_count INTEGER NOT NULL,
                http_tls_json TEXT NOT NULL,
                passive_checks_json TEXT NOT NULL,
                errors_json TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            INSERT INTO scans (
                target, hostname, domain, scanned_at,
                posture_score, exposure_risk_score, grade, risk_level,
                total_deductions, findings_count,
                http_tls_json, passive_checks_json, errors_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "https://old.example",
                "old.example",
                "old.example",
                "2026-01-01T00:00:00+00:00",
                90,
                10,
                "A",
                "Low",
                0,
                0,
                "{}",
                "{}",
                "[]",
            ),
        )
    old_loaded = get_scan(1, db_path=legacy_db)
    assert old_loaded is not None
    assert old_loaded["header_grade"] == {}

    # 2) Full run_scan (mocked collectors) computes D (30) with no security headers, persists, exports, and formats
    http_no_headers = _base_http_tls({"X-Secret-Header": "top-secret-header-val"})
    with (
        patch("scanner.runner.collect_dns_recon", return_value={"records": {"A": ["93.184.216.34"], "AAAA": [], "MX": [], "NS": [], "TXT": [], "CNAME": []}, "subdomains": [], "errors": []}),
        patch("scanner.runner.collect_whois", return_value={"days_until_expiration": 180, "dnssec_status": "signed", "error": None}),
        patch("scanner.runner.inspect_http_and_tls", return_value=http_no_headers),
        patch("scanner.runner.check_common_ports", return_value={"checked_ports": [443], "open_ports": [], "errors": []}),
        patch("scanner.runner.run_passive_checks", return_value={"robots_txt": {"present": False, "status_code": 404, "disallow_count": 0}, "security_txt": {"present": False, "status_code": 404, "path": None}, "exposed_paths": [], "mixed_content": [], "cookies": [], "notes": []}),
        patch("scanner.runner.lookup_cves_for_tech_stack", return_value={"cve_lookup_status": "skipped", "matches": [], "notes": [], "errors": []}),
        patch("scanner.runner.check_subdomain_takeovers", return_value={"takeover_check_status": "skipped", "checked_count": 0, "candidates": [], "notes": [], "errors": []}),
        patch("scanner.runner.collect_email_auth", return_value={"email_auth_status": "skipped", "does_not_send_mail": False, "spf": {"status": "skipped"}, "dmarc": {"status": "skipped"}, "dkim": {"status": "skipped", "selectors_found": []}, "notes": [], "errors": []}),
        patch("scanner.runner.collect_caa", return_value={"caa_status": "skipped", "notes": [], "errors": []}),
        patch("scanner.runner.collect_hsts_preload", return_value={"hsts_preload_status": "skipped", "list_status": "unknown", "notes": [], "errors": []}),
        patch("scanner.runner.collect_breach_leak", return_value={"breach_leak_status": "skipped", "notes": [], "errors": []}),
    ):
        result = run_scan("example.com", authorized=True, save_to_db=True, db_path=legacy_db, skip_advisor=True)

    assert result["header_grade"]["grade"] == "D"
    assert result["header_grade"]["score"] == 30
    assert result["header_grade"]["disclaimer"] == HEADER_GRADE_DISCLAIMER

    reloaded = get_scan(result["scan_id"], db_path=legacy_db)
    assert reloaded is not None
    assert reloaded["header_grade"]["grade"] == "D"
    assert reloaded["header_grade"]["score"] == 30

    # CLI terminal + Markdown + JSON export include grade and disclaimer
    cli._print_terminal_summary(reloaded)
    term_out = capsys.readouterr().out
    assert "Header Grade" in term_out
    assert "D (30)" in term_out
    assert HEADER_GRADE_DISCLAIMER in term_out

    md = render_markdown_report(reloaded)
    assert "## Header Grade" in md
    assert "D (30)" in md
    assert HEADER_GRADE_DISCLAIMER in md

    test_app = app_module.create_app(db_path=legacy_db)
    client = test_app.test_client()
    resp_json = client.get(f"/api/scans/{result['scan_id']}/export?format=json")
    assert resp_json.status_code == 200
    assert json.loads(resp_json.get_data(as_text=True))["header_grade"]["score"] == 30

    # Advisor minimal omits raw header values/evidence; assistant includes grade and failing tests
    hostile_hg = grade_headers(
        _base_http_tls({"Content-Security-Policy": "bad-csp-<img src=x onerror=alert(1)>"}),
        {"cookies": []},
        {},
        {},
    )
    reloaded_hostile = {**reloaded, "header_grade": hostile_hg}
    adv_min = build_advisor_scan_payload(reloaded_hostile, minimal=True)
    adv_min_str = json.dumps(adv_min)
    assert adv_min["header_grade"]["grade"] == hostile_hg["grade"]
    assert any(t["name"] == "Content-Security-Policy" for t in adv_min["header_grade"]["failing_tests"])
    assert "bad-csp-" not in adv_min_str
    assert "top-secret-header-val" not in adv_min_str

    asst_payload = build_assistant_scan_payload(reloaded_hostile)
    assert asst_payload["header_grade"]["grade"] == hostile_hg["grade"]
    assert any(t["name"] == "Content-Security-Policy" for t in asst_payload["header_grade"]["failing_tests"])

    # 3) Web UI test with hostile <img src=x onerror=alert(1)> header + long CSP + D (30) chip
    if shutil.which("node") is None:
        pytest.skip("Node.js not installed")

    index_html_path = (WEB_DIR / "index.html").as_posix()
    app_js_path = (WEB_DIR / "app.js").as_posix()
    long_csp = "bad-csp-<img src=x onerror=alert(1)> " + ("x" * 240)
    ui_hg = grade_headers(_base_http_tls({"Content-Security-Policy": long_csp}), {"cookies": []}, {}, {})

    node_script = r"""
const fs = require("node:fs");
const assert = require("node:assert/strict");

const html = fs.readFileSync(process.env.INDEX_HTML_PATH, "utf8");
const appJs = fs.readFileSync(process.env.APP_JS_PATH, "utf8");
const hostileHg = JSON.parse(process.env.HOSTILE_HG_JSON);
const d30Hg = JSON.parse(process.env.D30_HG_JSON);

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
    passive_checks: { robots_txt: { present: false, disallow_count: 0 }, security_txt: { present: false }, exposed_paths: [], mixed_content: [], cookies: [] },
    header_grade: hostileHg,
    score: { posture_score: 70, exposure_risk_score: 30, grade: "C", risk_level: "Moderate", total_deductions: 30, findings_count: 0, severity_counts: {}, cdn_waf_detected: false, findings: [] },
    errors: [],
  };

  await byId.get("scanForm").dispatch("submit");

  const tableBody = byId.get("headerGradeTableBody");
  assert.equal(walk(tableBody, (n) => n.tagName === "IMG" || n.tagName === "SCRIPT").length, 0);
  assert.equal(tableBody.textContent.includes("<img src=x onerror=alert(1)>"), true);
  assert.equal(byId.get("headerGradeDisclaimer").textContent.includes("Not an official Mozilla score"), true);
  const cspEv = walk(tableBody.children[0], (n) => n.classList.contains("record-subnote"))[0].textContent;
  assert.equal(cspEv.length <= 200, true);

  // D (30) overview chip check
  nextScanResponse = { ...nextScanResponse, header_grade: d30Hg };
  await byId.get("scanForm").dispatch("submit");
  assert.equal(byId.get("headerGradeChip").textContent.includes("Headers: D (30)"), true);

  // Not graded overview chip check
  nextScanResponse = { ...nextScanResponse, header_grade: { grade: "not_graded", score: null, partial: true, tests: [], disclaimer: hostileHg.disclaimer } };
  await byId.get("scanForm").dispatch("submit");
  assert.equal(byId.get("headerGradeChip").textContent, "Headers: Not graded");

  console.log("HEADER_GRADE_UI_PASSED");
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
                HOSTILE_HG_JSON=json.dumps(ui_hg),
                D30_HG_JSON=json.dumps(reloaded["header_grade"]),
            )
        },
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"Node UI test failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    assert "HEADER_GRADE_UI_PASSED" in proc.stdout
