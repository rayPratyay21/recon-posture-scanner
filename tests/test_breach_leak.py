"""Unit tests for passive breach & leak exposure checks (HIBP & GitHub Code Search)."""

from __future__ import annotations

from contextlib import ExitStack, contextmanager
from datetime import date, datetime, timedelta, timezone
import json
import logging
from pathlib import Path
import shutil
import sqlite3
import subprocess
import threading
import time
from unittest.mock import MagicMock, patch

import pytest
import requests

import app as app_module
import cli
from scanner.ai_advisor import _SYSTEM_INSTRUCTION as ADVISOR_SYS_INSTRUCTION, build_advisor_scan_payload
from scanner.assistant import _SYSTEM_INSTRUCTION as ASSISTANT_SYS_INSTRUCTION, build_assistant_scan_payload
from scanner.breach_leak import (
    BREACH_LEAK_USER_AGENT,
    GITHUB_CODE_SEARCH_URL,
    HIBP_ATTRIBUTION,
    HIBP_BREACHES_URL,
    HIBP_DOMAIN_URL,
    collect_breach_leak,
    evaluate_breach_leak_findings,
)
from scanner.db import get_cached_breach_source, get_scan, init_db, save_scan
from scanner.runner import render_markdown_report, run_scan
from scanner.scorer import score_posture

ROOT_DIR = Path(__file__).resolve().parent.parent
WEB_DIR = ROOT_DIR / "web"


def _mock_resp(status_code: int, payload: object = None, headers: dict[str, str] | None = None) -> MagicMock:
    resp = MagicMock()
    resp.status_code = status_code
    resp.headers = headers or {}
    resp.json.return_value = payload
    return resp


def _clean_score_baseline() -> dict:
    return {
        "http_tls": {
            "reachable": True,
            "https_supported": True,
            "tls_version": "TLSv1.3",
            "cert_status": "valid",
            "cert_days_remaining": 180,
            "headers": {
                "Strict-Transport-Security": "max-age=31536000",
                "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "strict-origin-when-cross-origin",
            },
        },
        "whois": {"days_until_expiration": 180, "dnssec_status": "signed", "error": None},
        "tech_stack": [],
        "passive_checks": {"cookies": [], "exposed_paths": []},
        "open_ports": [],
    }


@contextmanager
def _mock_clean_runner_deps():
    with ExitStack() as stack:
        for target, val in (
            ("scanner.runner.collect_dns_recon", {"records": {"A": ["93.184.216.34"], "AAAA": [], "MX": [], "NS": [], "TXT": [], "CNAME": []}, "subdomains": [], "errors": []}),
            ("scanner.runner.collect_whois", {"days_until_expiration": 180, "dnssec_status": "signed", "error": None}),
            ("scanner.runner.inspect_http_and_tls", {**_clean_score_baseline()["http_tls"], "html_snippet": "", "set_cookies": [], "notes": []}),
            ("scanner.runner.check_common_ports", {"checked_ports": [443], "open_ports": [], "errors": []}),
            ("scanner.runner.run_passive_checks", {"cookies": [], "exposed_paths": [], "notes": []}),
            ("scanner.runner.lookup_cves_for_tech_stack", {"cve_lookup_status": "ok", "matches": [], "notes": [], "errors": []}),
            ("scanner.runner.check_subdomain_takeovers", {"takeover_check_status": "skipped_no_subdomains", "checked_count": 0, "candidates": [], "notes": [], "errors": []}),
            ("scanner.runner.collect_email_auth", {"email_auth_status": "skipped", "does_not_send_mail": False, "spf": {"status": "skipped"}, "dmarc": {"status": "skipped"}, "dkim": {"status": "skipped", "selectors_found": []}, "notes": [], "errors": []}),
            ("scanner.runner.collect_caa", {"caa_status": "skipped", "notes": [], "errors": []}),
            ("scanner.runner.collect_hsts_preload", {"hsts_preload_status": "skipped", "list_status": "unknown", "notes": [], "errors": []}),
        ):
            stack.enter_context(patch(target, return_value=val))
        yield


def test_source_a_recent_breach_triggers_medium_finding_and_uses_apex_and_ua(tmp_path) -> None:
    recent_date = (datetime.now(timezone.utc).date() - timedelta(days=120)).isoformat()
    captured: list[tuple[str, dict]] = []

    def fake_get(url: str, **kwargs):
        captured.append((url, dict(kwargs.get("headers") or {})))
        return _mock_resp(
            200,
            [
                {
                    "Name": "ExampleRecentBreach",
                    "BreachDate": recent_date,
                    "PwnCount": 50000,
                    "DataClasses": ["Email addresses", "Passwords"],
                    "IsVerified": True,
                    "Description": "Ignored extra field",
                }
            ],
        )

    with patch("scanner.breach_leak.requests.get", side_effect=fake_get):
        res = collect_breach_leak("portal.sub.example.co.uk", db_path=str(tmp_path / "a_recent.db"))

    assert len(captured) == 1
    assert captured[0][0] == f"{HIBP_BREACHES_URL}?domain=example.co.uk"
    assert captured[0][1]["User-Agent"] == BREACH_LEAK_USER_AGENT == "recon-posture-scanner"

    assert res["apex_domain"] == "example.co.uk"
    assert res["hibp_catalogue"]["status"] == "ok"
    assert res["hibp_catalogue"]["breaches"] == [
        {
            "Name": "ExampleRecentBreach",
            "BreachDate": recent_date,
            "PwnCount": 50000,
            "DataClasses": ["Email addresses", "Passwords"],
            "IsVerified": True,
        }
    ]
    assert res["hibp_domain"]["status"] == "skipped_no_key"
    assert res["github_code"]["status"] == "skipped_no_token"

    scored = score_posture({**_clean_score_baseline(), "breach_leak": res})
    rules = {f["rule_id"]: f for f in scored["findings"]}
    assert "BREACH_DOMAIN_RECENT" in rules
    assert "BREACH_DOMAIN_OLD" not in rules
    recent = rules["BREACH_DOMAIN_RECENT"]
    assert recent["severity"] == "Medium"
    assert recent["points_deducted"] == 5
    assert "possible exposure" in recent["title"].lower()
    assert "confirmed leak" not in recent["evidence"].lower()
    assert "ExampleRecentBreach" in recent["evidence"]
    assert recent_date in recent["evidence"]
    assert "Email addresses, Passwords" in recent["evidence"]
    assert "heuristic" in recent["evidence"].lower()
    assert "verified by a human" in recent["evidence"].lower()
    assert HIBP_ATTRIBUTION in recent["evidence"]
    assert "rotate" in recent["remediation"].lower()
    assert "secret scanning" in recent["remediation"].lower()


def test_source_a_old_breach_only_triggers_low_finding(tmp_path) -> None:
    old_date = (datetime.now(timezone.utc).date() - timedelta(days=365 * 5)).isoformat()
    with patch(
        "scanner.breach_leak.requests.get",
        return_value=_mock_resp(
            200,
            [
                {
                    "Name": "OldCorp2020",
                    "BreachDate": old_date,
                    "PwnCount": 1200,
                    "DataClasses": ["Usernames"],
                    "IsVerified": False,
                }
            ],
        ),
    ):
        res = collect_breach_leak("example.com", db_path=str(tmp_path / "a_old.db"))

    scored = score_posture({**_clean_score_baseline(), "breach_leak": res})
    rules = {f["rule_id"]: f for f in scored["findings"]}
    assert "BREACH_DOMAIN_OLD" in rules
    assert "BREACH_DOMAIN_RECENT" not in rules
    old_f = rules["BREACH_DOMAIN_OLD"]
    assert old_f["severity"] == "Low"
    assert old_f["points_deducted"] == 2
    assert "OldCorp2020" in old_f["evidence"]
    assert old_date in old_f["evidence"]
    assert "Usernames" in old_f["evidence"]
    assert HIBP_ATTRIBUTION in old_f["evidence"]


def test_source_a_empty_list_returns_ok_and_no_breach_findings(tmp_path, monkeypatch) -> None:
    # 1) All three sources ok and empty -> 0 findings total and overall status ok
    monkeypatch.setenv("HIBP_API_KEY", "dummy-hibp-key")
    monkeypatch.setenv("GITHUB_TOKEN", "dummy-gh-token")

    def fake_get(url: str, **kwargs):
        if url.startswith(HIBP_BREACHES_URL):
            return _mock_resp(200, [])
        if url.startswith(HIBP_DOMAIN_URL):
            return _mock_resp(404, None)
        if url.startswith(GITHUB_CODE_SEARCH_URL):
            return _mock_resp(200, {"total_count": 0, "items": []})
        raise AssertionError(f"Unexpected URL: {url}")

    with patch("scanner.breach_leak.requests.get", side_effect=fake_get):
        res_all_ok = collect_breach_leak(
            "example.com",
            db_path=str(tmp_path / "empty_all_ok.db"),
            github_min_interval=0.0,
        )

    assert res_all_ok["breach_leak_status"] == "ok"
    assert res_all_ok["hibp_catalogue"]["status"] == "ok"
    assert res_all_ok["hibp_catalogue"]["breaches"] == []
    scored_all_ok = score_posture({**_clean_score_baseline(), "breach_leak": res_all_ok})
    assert scored_all_ok["posture_score"] == 100
    assert scored_all_ok["findings"] == []

    # 2) No keys: A returns [] -> A status is ok, zero breach deduction findings
    monkeypatch.delenv("HIBP_API_KEY", raising=False)
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    with patch("scanner.breach_leak.requests.get", return_value=_mock_resp(200, [])):
        res_no_keys = collect_breach_leak("example.com", db_path=str(tmp_path / "empty_nokeys.db"))

    assert res_no_keys["hibp_catalogue"]["status"] == "ok"
    scored_no_keys = score_posture({**_clean_score_baseline(), "breach_leak": res_no_keys})
    assert scored_no_keys["posture_score"] == 100
    assert [f["rule_id"] for f in scored_no_keys["findings"]] == ["BREACH_CHECK_INCOMPLETE"]


def test_source_b_no_key_skips_with_no_request(tmp_path, monkeypatch) -> None:
    monkeypatch.delenv("HIBP_API_KEY", raising=False)
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    called_urls: list[str] = []

    def fake_get(url: str, **kwargs):
        called_urls.append(url)
        return _mock_resp(200, [])

    with patch("scanner.breach_leak.requests.get", side_effect=fake_get):
        res = collect_breach_leak("example.com", db_path=str(tmp_path / "b_nokey.db"))

    assert res["hibp_domain"]["status"] == "skipped_no_key"
    assert len(called_urls) == 1
    assert not any(HIBP_DOMAIN_URL in u for u in called_urls)


def test_source_b_403_returns_not_verified_and_incomplete_without_crash(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("HIBP_API_KEY", "dummy-hibp-key")

    def fake_get(url: str, **kwargs):
        if url.startswith(HIBP_BREACHES_URL):
            return _mock_resp(200, [])
        if url.startswith(HIBP_DOMAIN_URL):
            assert kwargs["headers"]["hibp-api-key"] == "dummy-hibp-key"
            assert kwargs["headers"]["User-Agent"] == BREACH_LEAK_USER_AGENT
            return _mock_resp(403, {"statusCode": 403, "message": "Forbidden"})
        raise AssertionError(f"Unexpected URL: {url}")

    with patch("scanner.breach_leak.requests.get", side_effect=fake_get):
        res = collect_breach_leak("thirdparty.example", db_path=str(tmp_path / "b_403.db"))

    assert res["hibp_domain"]["status"] == "not_verified"
    assert res["hibp_domain"]["alias_count"] == 0
    assert res["hibp_domain"]["breach_names"] == []

    scored = score_posture({**_clean_score_baseline(), "breach_leak": res})
    rules = {f["rule_id"]: f for f in scored["findings"]}
    assert "BREACH_CHECK_INCOMPLETE" in rules
    assert rules["BREACH_CHECK_INCOMPLETE"]["severity"] == "Info"
    assert rules["BREACH_CHECK_INCOMPLETE"]["points_deducted"] == 0
    assert "not_verified" in rules["BREACH_CHECK_INCOMPLETE"]["evidence"]


def test_source_b_discards_alias_names_from_json_storage_and_reports(tmp_path, monkeypatch, capsys) -> None:
    monkeypatch.setenv("HIBP_API_KEY", "dummy-hibp-key")
    secret_alias_1 = "ceo.secret.alias.991"
    secret_alias_2 = "payroll.internal.alias.772"

    def fake_get(url: str, **kwargs):
        if url.startswith(HIBP_BREACHES_URL):
            return _mock_resp(200, [])
        if url.startswith(HIBP_DOMAIN_URL):
            return _mock_resp(
                200,
                {
                    secret_alias_1: ["Adobe", "LinkedIn"],
                    secret_alias_2: ["Adobe"],
                },
            )
        raise AssertionError(f"Unexpected URL: {url}")

    db_file = str(tmp_path / "aliases.db")
    with (
        _mock_clean_runner_deps(),
        patch("scanner.breach_leak.requests.get", side_effect=fake_get),
    ):
        scan_res = run_scan("example.com", authorized=True, save_to_db=True, db_path=db_file)

    assert scan_res["breach_leak"]["hibp_domain"]["status"] == "ok"
    assert scan_res["breach_leak"]["hibp_domain"]["alias_count"] == 2
    assert scan_res["breach_leak"]["hibp_domain"]["breach_names"] == ["Adobe", "LinkedIn"]

    serialized = json.dumps(scan_res)
    assert secret_alias_1 not in serialized
    assert secret_alias_2 not in serialized

    with sqlite3.connect(db_file) as conn:
        raw_col = conn.execute("SELECT breach_leak_json FROM scans WHERE id = ?", (scan_res["scan_id"],)).fetchone()[0]
    assert secret_alias_1 not in raw_col
    assert secret_alias_2 not in raw_col

    md = render_markdown_report(scan_res)
    assert secret_alias_1 not in md
    assert secret_alias_2 not in md
    assert HIBP_ATTRIBUTION in md

    cli._print_terminal_summary(scan_res)
    term_out = capsys.readouterr().out
    assert secret_alias_1 not in term_out
    assert secret_alias_2 not in term_out
    assert "Affected Aliases (B)  : 2" in term_out
    assert "Breach & Leak Exposure:" in term_out
    assert HIBP_ATTRIBUTION in term_out


def test_source_c_no_token_skips_with_no_request(tmp_path, monkeypatch) -> None:
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    called_urls: list[str] = []

    def fake_get(url: str, **kwargs):
        called_urls.append(url)
        return _mock_resp(200, [])

    with patch("scanner.breach_leak.requests.get", side_effect=fake_get):
        res = collect_breach_leak("example.com", db_path=str(tmp_path / "c_notoken.db"))

    assert res["github_code"]["status"] == "skipped_no_token"
    assert not any(GITHUB_CODE_SEARCH_URL in u for u in called_urls)


def test_source_c_hits_record_repo_path_url_only_and_never_send_text_match_accept(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", "dummy-gh-token")
    gh_requests: list[dict] = []

    def fake_get(url: str, **kwargs):
        if url.startswith(HIBP_BREACHES_URL):
            return _mock_resp(200, [])
        if url.startswith(GITHUB_CODE_SEARCH_URL):
            gh_requests.append({"url": url, "params": dict(kwargs.get("params") or {}), "headers": dict(kwargs.get("headers") or {})})
            term = kwargs["params"]["q"]
            if "password" in term:
                return _mock_resp(
                    200,
                    {
                        "total_count": 1,
                        "items": [
                            {
                                "name": "config.py",
                                "path": "src/config.py",
                                "sha": "abc123",
                                "html_url": "https://github.com/acme/web/blob/main/src/config.py",
                                "repository": {"full_name": "acme/web", "private": False},
                                "text_matches": [{"fragment": "SECRET_TEXT_SHOULD_NEVER_EXIST"}],
                            }
                        ],
                    },
                )
            if "filename:.env" in term:
                return _mock_resp(
                    200,
                    {
                        "total_count": 1,
                        "items": [
                            {
                                "path": ".env.prod",
                                "html_url": "https://github.com/acme/ops/blob/main/.env.prod",
                                "repository": {"full_name": "acme/ops"},
                            }
                        ],
                    },
                )
            return _mock_resp(200, {"total_count": 0, "items": []})
        raise AssertionError(f"Unexpected URL: {url}")

    with patch("scanner.breach_leak.requests.get", side_effect=fake_get):
        res = collect_breach_leak(
            "api.example.com",
            db_path=str(tmp_path / "c_hits.db"),
            github_min_interval=0.0,
        )

    assert len(gh_requests) == 4
    expected_queries = [
        '"example.com" password',
        '"example.com" api_key',
        '"example.com" secret',
        '"example.com" filename:.env',
    ]
    assert [r["params"]["q"] for r in gh_requests] == expected_queries
    for req in gh_requests:
        accept_hdr = req["headers"].get("Accept", "")
        assert "text-match" not in accept_hdr.lower()
        assert req["headers"]["User-Agent"] == BREACH_LEAK_USER_AGENT
        assert req["headers"]["Authorization"] == "Bearer dummy-gh-token"

    gh_data = res["github_code"]
    assert gh_data["status"] == "ok"
    assert gh_data["queries_run"] == 4
    assert gh_data["total_hits"] == 2
    assert len(gh_data["candidates"]) == 2
    for cand in gh_data["candidates"]:
        assert set(cand.keys()) == {"repository", "path", "html_url"}
    assert "SECRET_TEXT_SHOULD_NEVER_EXIST" not in json.dumps(res)

    scored = score_posture({**_clean_score_baseline(), "breach_leak": res})
    rules = {f["rule_id"]: f for f in scored["findings"]}
    assert "LEAK_CODE_SEARCH_CANDIDATES" in rules
    leak_f = rules["LEAK_CODE_SEARCH_CANDIDATES"]
    assert leak_f["severity"] == "Low"
    assert leak_f["points_deducted"] == 3
    assert "2 candidate hit(s)" in leak_f["evidence"]
    assert "acme/web/src/config.py" in leak_f["evidence"]
    assert "acme/ops/.env.prod" in leak_f["evidence"]


def test_source_c_429_skips_remaining_queries_and_marks_rate_limited(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", "dummy-gh-token")
    gh_calls: list[str] = []

    def fake_get(url: str, **kwargs):
        if url.startswith(HIBP_BREACHES_URL):
            return _mock_resp(200, [])
        if url.startswith(GITHUB_CODE_SEARCH_URL):
            gh_calls.append(kwargs["params"]["q"])
            if len(gh_calls) == 1:
                return _mock_resp(
                    200,
                    {"items": [{"repository": {"full_name": "acme/repo"}, "path": "a.py", "html_url": "https://github.com/acme/repo/blob/main/a.py"}]},
                )
            # Second query returns 429 without Retry-After (or >10s) -> must stop immediately
            return _mock_resp(429, {"message": "API rate limit exceeded"}, headers={"Retry-After": "60"})
        raise AssertionError(f"Unexpected URL: {url}")

    with patch("scanner.breach_leak.requests.get", side_effect=fake_get):
        res = collect_breach_leak(
            "example.com",
            db_path=str(tmp_path / "c_429.db"),
            github_min_interval=0.0,
        )

    assert len(gh_calls) == 2
    assert res["github_code"]["status"] == "rate_limited"
    assert res["github_code"]["queries_run"] == 2
    assert len(res["github_code"]["candidates"]) == 1

    # Also verify Retry-After <= 10s is honoured once, then succeeds
    gh_retry_calls: list[float] = []
    sleeps: list[float] = []

    def fake_get_retry(url: str, **kwargs):
        if url.startswith(HIBP_BREACHES_URL):
            return _mock_resp(200, [])
        gh_retry_calls.append(1)
        if len(gh_retry_calls) == 1:
            return _mock_resp(429, {}, headers={"Retry-After": "3"})
        return _mock_resp(200, {"items": []})

    with (
        patch("scanner.breach_leak.requests.get", side_effect=fake_get_retry),
        patch("scanner.breach_leak.time.sleep", side_effect=lambda s: sleeps.append(s)),
    ):
        res_retry = collect_breach_leak(
            "example.com",
            db_path=str(tmp_path / "c_retry.db"),
            github_min_interval=0.0,
        )

    assert 3.0 in sleeps
    assert res_retry["github_code"]["status"] == "ok"


def test_source_c_burst_spacing_enforces_at_least_7_seconds_between_queries(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", "dummy-gh-token")
    clock = [1000.0]
    gh_request_times: list[float] = []
    sleep_durations: list[float] = []

    def fake_monotonic() -> float:
        return clock[0]

    def fake_sleep(seconds: float) -> None:
        sleep_durations.append(seconds)
        clock[0] += seconds

    def fake_get(url: str, **kwargs):
        if url.startswith(HIBP_BREACHES_URL):
            return _mock_resp(200, [])
        if url.startswith(GITHUB_CODE_SEARCH_URL):
            gh_request_times.append(clock[0])
            return _mock_resp(200, {"items": []})
        raise AssertionError(f"Unexpected URL: {url}")

    monkeypatch.setattr("scanner.breach_leak.time.monotonic", fake_monotonic)
    monkeypatch.setattr("scanner.breach_leak.time.sleep", fake_sleep)

    with patch("scanner.breach_leak.requests.get", side_effect=fake_get):
        res = collect_breach_leak("example.com", db_path=str(tmp_path / "burst.db"))

    assert res["github_code"]["status"] == "ok"
    assert len(gh_request_times) == 4
    assert len(sleep_durations) == 3
    for prev_t, next_t in zip(gh_request_times, gh_request_times[1:]):
        assert next_t - prev_t >= 7.0


def test_api_keys_never_appear_in_findings_logs_or_exported_json(tmp_path, monkeypatch, caplog) -> None:
    hibp_sentinel = "HIBP-SENTINEL-SECRET-111222"
    gh_sentinel = "ghp_SENTINEL_GITHUB_TOKEN_333444"
    monkeypatch.setenv("HIBP_API_KEY", hibp_sentinel)
    monkeypatch.setenv("GITHUB_TOKEN", gh_sentinel)

    def failing_get(url: str, **kwargs):
        if url.startswith(HIBP_BREACHES_URL):
            return _mock_resp(200, [])
        if url.startswith(HIBP_DOMAIN_URL):
            raise RuntimeError(f"HIBP error echoing {hibp_sentinel}")
        if url.startswith(GITHUB_CODE_SEARCH_URL):
            raise RuntimeError(f"GitHub error echoing {gh_sentinel}")
        raise AssertionError(f"Unexpected URL: {url}")

    db_file = str(tmp_path / "secret_scrub.db")
    with (
        caplog.at_level(logging.DEBUG),
        _mock_clean_runner_deps(),
        patch("scanner.breach_leak.requests.get", side_effect=failing_get),
    ):
        scan_res = run_scan("example.com", authorized=True, save_to_db=True, db_path=db_file)

    assert hibp_sentinel not in caplog.text
    assert gh_sentinel not in caplog.text
    assert hibp_sentinel not in json.dumps(scan_res)
    assert gh_sentinel not in json.dumps(scan_res)

    monkeypatch.delenv("POSTURE_API_KEY", raising=False)
    test_app = app_module.create_app(db_path=db_file)
    client = test_app.test_client()
    export_resp = client.get(f"/api/scans/{scan_res['scan_id']}/export?format=json")
    assert export_resp.status_code == 200
    export_body = export_resp.get_data(as_text=True)
    assert hibp_sentinel not in export_body
    assert gh_sentinel not in export_body


def test_hostile_repo_name_and_non_github_url_in_web_ui() -> None:
    if shutil.which("node") is None:
        pytest.skip("Node.js not installed")

    app_js_path = (WEB_DIR / "app.js").as_posix()
    index_html_path = (WEB_DIR / "index.html").as_posix()

    node_script = r"""
const fs = require("node:fs");
const assert = require("node:assert/strict");

const html = fs.readFileSync(process.env.INDEX_HTML_PATH, "utf8");
const appJs = fs.readFileSync(process.env.APP_JS_PATH, "utf8");

const ENTITY_MAP = {
  "&lt;": "<", "&gt;": ">", "&quot;": '"', "&#39;": "'", "&#x27;": "'",
  "&times;": "\u00d7", "&mdash;": "\u2014", "&amp;": "&",
};
function decodeHtmlEntities(str) {
  return String(str).replace(/&(lt|gt|quot|#39|#x27|times|mdash|amp);/gi, (m) => ENTITY_MAP[m.toLowerCase()] ?? m);
}
function parseAttributes(attrText) {
  const attrs = {};
  const attrRe = /([^\s=/>]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;
  let m;
  while ((m = attrRe.exec(attrText)) !== null) {
    attrs[m[1].toLowerCase()] = decodeHtmlEntities(m[2] ?? m[3] ?? m[4] ?? "");
  }
  return attrs;
}
function parseHtmlFragment(htmlText) {
  const root = new FakeElement("root");
  const stack = [root];
  const VOID_TAGS = new Set(["IMG", "BR", "HR", "INPUT", "META", "LINK"]);
  const tagRe = /<\/?([a-zA-Z][a-zA-Z0-9-]*)(\s[^<>]*)?\/?>/g;
  let lastIndex = 0, match;
  while ((match = tagRe.exec(htmlText)) !== null) {
    if (match.index > lastIndex) {
      stack[stack.length - 1].childNodes.push({ isText: true, textContent: decodeHtmlEntities(htmlText.slice(lastIndex, match.index)) });
    }
    const full = match[0], tag = match[1].toUpperCase(), attrPart = match[2] || "";
    if (full.startsWith("</")) {
      for (let i = stack.length - 1; i > 0; i--) {
        if (stack[i].tagName === tag) { stack.length = i; break; }
      }
    } else {
      const el = new FakeElement(tag);
      const attrs = parseAttributes(attrPart);
      for (const [k, v] of Object.entries(attrs)) {
        if (k === "class") el.className = v; else if (k === "id") el.id = v;
        el.setAttribute(k, v);
      }
      stack[stack.length - 1].appendChild(el);
      if (!full.endsWith("/>") && !VOID_TAGS.has(tag)) stack.push(el);
    }
    lastIndex = tagRe.lastIndex;
  }
  if (lastIndex < htmlText.length) {
    stack[stack.length - 1].childNodes.push({ isText: true, textContent: decodeHtmlEntities(htmlText.slice(lastIndex)) });
  }
  return root;
}

class FakeClassList {
  constructor() { this.set = new Set(); }
  add(...names) { names.forEach((n) => this.set.add(n)); }
  remove(...names) { names.forEach((n) => this.set.delete(n)); }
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
    this.title = "";
    this.options = [];
    this.parentNode = null;
  }
  set className(val) { this.classList.set = new Set(String(val || "").split(/\s+/).filter(Boolean)); }
  get className() { return Array.from(this.classList.set).join(" "); }
  set textContent(val) { this._textContent = String(val ?? ""); this._innerHTML = ""; this.children = []; this.childNodes = []; }
  get textContent() { return this.childNodes.length > 0 ? this.childNodes.map((c) => c.textContent).join("") : this._textContent; }
  set innerHTML(val) {
    this._innerHTML = String(val ?? "");
    const parsed = parseHtmlFragment(this._innerHTML);
    this.childNodes = parsed.childNodes;
    this.children = parsed.children;
  }
  get innerHTML() { return this._innerHTML; }
  appendChild(child) {
    if (child && child.isText) { this.childNodes.push(child); return child; }
    child.parentNode = this;
    this.childNodes.push(child);
    this.children.push(child);
    if (this.tagName === "SELECT" && child.tagName === "OPTION") this.options.push(child);
    return child;
  }
  replaceChildren(...nodes) {
    this._innerHTML = ""; this._textContent = ""; this.children = []; this.childNodes = []; this.options = [];
    for (const node of nodes) {
      if (node.tagName === "FRAGMENT") for (const ch of node.children) this.appendChild(ch);
      else this.appendChild(node);
    }
  }
  setAttribute(k, v) { this.attributes[String(k).toLowerCase()] = String(v); }
  getAttribute(k) { return this.attributes[String(k).toLowerCase()] ?? null; }
  addEventListener(type, fn) { this.listeners[type] = this.listeners[type] || []; this.listeners[type].push(fn); }
  async dispatch(type, eventObj = {}) {
    const evt = { preventDefault() {}, stopPropagation() {}, target: this, ...eventObj };
    for (const fn of this.listeners[type] || []) await fn(evt);
  }
  querySelector(sel) { return sel === ".btn-label" ? new FakeElement("span") : null; }
  closest() { return null; }
  focus() {}
  scrollIntoView() {}
  remove() {}
}

const byId = new Map();
for (const match of html.matchAll(/<([a-zA-Z0-9]+)[^>]*\bid="([^"]+)"[^>]*>/g)) {
  const el = new FakeElement(match[1], match[2]);
  if (/class="[^"]*\bhidden\b/.test(match[0])) el.classList.add("hidden");
  byId.set(match[2], el);
}
global.window = { matchMedia: () => ({ matches: false, addEventListener() {} }), location: { href: "" } };
global.document = {
  getElementById(id) { if (!byId.has(id)) byId.set(id, new FakeElement("div", id)); return byId.get(id); },
  createElement(tag) { return new FakeElement(tag); },
  createDocumentFragment() { return new FakeElement("fragment"); },
  querySelectorAll() { return []; },
};
global.localStorage = { getItem: () => null, setItem() {} };
global.requestAnimationFrame = (fn) => fn();

let nextScanResponse = null;
global.fetch = async (url) => {
  if (url === "/api/scans") return { ok: true, json: async () => ({ scans: [] }) };
  if (url === "/api/scan") return { ok: true, json: async () => nextScanResponse };
  throw new Error("Unexpected fetch: " + url);
};

eval(appJs);

function findElements(node, pred, out = []) {
  if (pred(node)) out.push(node);
  for (const ch of node.children || []) findElements(ch, pred, out);
  return out;
}

(async () => {
  byId.get("authorizedCheck").checked = true;
  byId.get("targetInput").value = "example.com";

  const hostileRepo = 'evil/<img src=x onerror=alert(1)>';
  const hostilePath = '"><script>alert(1)</script>/.env';
  const evilUrl = "https://evil.example/steal";
  const jsUrl = "javascript:alert(1)";
  const validGhUrl = "https://github.com/acme/repo/blob/main/.env";

  nextScanResponse = {
    scan_id: 50,
    target: "https://example.com",
    hostname: "example.com",
    scanned_at: "2026-12-26T12:00:00Z",
    http_tls: { reachable: true, https_supported: true, waf_signals: [], headers: {}, security_headers: {}, server_banners: {} },
    dns: { records: {}, subdomains: [] },
    whois: {},
    open_ports: [],
    tech_stack: [],
    passive_checks: { cookies: [], exposed_paths: [] },
    breach_leak_status: "partial",
    breach_leak: {
      breach_leak_status: "partial",
      attribution: "Source: Have I Been Pwned (CC BY 4.0)",
      hibp_catalogue: {
        status: "ok",
        breaches: [
          {
            Name: 'Breach<img src=x onerror=alert(1)>',
            BreachDate: "2025-01-01",
            PwnCount: 100,
            DataClasses: ['"><script>alert(1)</script>'],
            IsVerified: true,
          },
        ],
      },
      hibp_domain: { status: "skipped_no_key", alias_count: 0, breach_names: [] },
      github_code: {
        status: "ok",
        queries_run: 4,
        total_hits: 3,
        candidates: [
          { repository: hostileRepo, path: hostilePath, html_url: evilUrl },
          { repository: "acme/js", path: "a.js", html_url: jsUrl },
          { repository: "acme/repo", path: ".env", html_url: validGhUrl },
        ],
      },
      notes: [],
      errors: [],
    },
    score: { posture_score: 92, exposure_risk_score: 8, grade: "A", risk_level: "Low", total_deductions: 8, findings_count: 0, severity_counts: {}, cdn_waf_detected: false, findings: [] },
    errors: [],
  };

  await byId.get("scanForm").dispatch("submit");

  const panelBody = byId.get("breachLeakResultsBody");
  assert.equal(panelBody.innerHTML, "");
  assert.equal(findElements(panelBody, (n) => n.tagName === "IMG" || n.tagName === "SCRIPT").length, 0);
  assert.equal(
    findElements(panelBody, (n) => Object.keys(n.attributes || {}).some((k) => k.toLowerCase().startsWith("on"))).length,
    0
  );
  assert.equal(panelBody.textContent.includes(hostileRepo), true);
  assert.equal(panelBody.textContent.includes(hostilePath), true);
  assert.equal(panelBody.textContent.includes("Source: Have I Been Pwned (CC BY 4.0)") || byId.get("breachLeakAttribution").textContent.includes("Source: Have I Been Pwned (CC BY 4.0)"), true);

  const links = findElements(panelBody, (n) => n.tagName === "A");
  assert.equal(links.length, 1, "Only https://github.com/ URL should render as an anchor link");
  assert.equal(links[0].href, validGhUrl);
  assert.equal(panelBody.textContent.includes(evilUrl), true);
  assert.equal(panelBody.textContent.includes(jsUrl), true);

  console.log("BREACH_UI_XSS_PASSED");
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
    assert proc.returncode == 0, f"Node test failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    assert "BREACH_UI_XSS_PASSED" in proc.stdout


def test_cache_hits_and_ttl_expiry(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("HIBP_API_KEY", "dummy-hibp-key")
    monkeypatch.setenv("GITHUB_TOKEN", "dummy-gh-token")
    db_file = str(tmp_path / "breach_cache.db")

    call_count = {"hibp_cat": 0, "hibp_dom": 0, "gh": 0}

    def fake_get(url: str, **kwargs):
        if url.startswith(HIBP_BREACHES_URL):
            call_count["hibp_cat"] += 1
            return _mock_resp(200, [])
        if url.startswith(HIBP_DOMAIN_URL):
            call_count["hibp_dom"] += 1
            return _mock_resp(404, None)
        if url.startswith(GITHUB_CODE_SEARCH_URL):
            call_count["gh"] += 1
            return _mock_resp(200, {"items": []})
        raise AssertionError(f"Unexpected URL: {url}")

    with patch("scanner.breach_leak.requests.get", side_effect=fake_get):
        first = collect_breach_leak("example.com", db_path=db_file, github_min_interval=0.0)
        second = collect_breach_leak("sub.example.com", db_path=db_file, github_min_interval=0.0)

    assert call_count == {"hibp_cat": 1, "hibp_dom": 1, "gh": 4}
    assert first["hibp_catalogue"]["from_cache"] is False
    assert second["hibp_catalogue"]["from_cache"] is True
    assert second["hibp_domain"]["from_cache"] is True
    assert second["github_code"]["from_cache"] is True

    # Expire GitHub cache (>6h) while HIBP (<24h) stays valid
    init_db(db_file)
    gh_expired_ts = (datetime.now(timezone.utc) - timedelta(hours=7)).isoformat()
    with sqlite3.connect(db_file) as conn:
        conn.execute(
            "UPDATE breach_cache SET fetched_at = ? WHERE apex_domain = ? AND source = ?",
            (gh_expired_ts, "example.com", "github_code"),
        )
    assert get_cached_breach_source("example.com", "github_code", ttl_hours=6.0, db_path=db_file) is None
    assert get_cached_breach_source("example.com", "hibp_catalogue", ttl_hours=24.0, db_path=db_file) is not None

    with patch("scanner.breach_leak.requests.get", side_effect=fake_get):
        third = collect_breach_leak("example.com", db_path=db_file, github_min_interval=0.0)
    assert call_count == {"hibp_cat": 1, "hibp_dom": 1, "gh": 8}
    assert third["hibp_catalogue"]["from_cache"] is True
    assert third["github_code"]["from_cache"] is False


def test_skip_flags_cli_api_and_runner_make_no_outbound_requests(tmp_path, monkeypatch) -> None:
    monkeypatch.delenv("POSTURE_API_KEY", raising=False)
    monkeypatch.setenv("HIBP_API_KEY", "dummy-hibp-key")
    monkeypatch.setenv("GITHUB_TOKEN", "dummy-gh-token")

    with patch(
        "cli.run_scan",
        return_value={
            "hostname": "example.com",
            "target": "https://example.com",
            "scanned_at": "now",
            "score": {"posture_score": 100, "grade": "A", "risk_level": "Low", "exposure_risk_score": 0, "findings_count": 0, "findings": []},
            "dns": {},
            "whois": {},
            "open_ports": [],
            "tech_stack": [],
            "http_tls": {},
            "breach_leak_status": "skipped",
            "breach_leak": {
                "breach_leak_status": "skipped",
                "hibp_catalogue": {"status": "skipped", "breaches": []},
                "hibp_domain": {"status": "skipped", "alias_count": 0, "breach_names": []},
                "github_code": {"status": "skipped", "total_hits": 0, "candidates": []},
            },
        },
    ) as mock_cli_run:
        rc = cli.main(["example.com", "--authorized", "--skip-breach-check", "--no-save", "--format", "json"])
    assert rc == 0
    assert mock_cli_run.call_args.kwargs["skip_breach_check"] is True

    test_app = app_module.create_app(db_path=str(tmp_path / "skip_breach_api.db"))
    client = test_app.test_client()
    with patch(
        "app.run_scan",
        return_value={"scan_id": 1, "hostname": "example.com", "breach_leak_status": "skipped"},
    ) as mock_api_run:
        resp = client.post(
            "/api/scan",
            json={"target": "example.com", "authorized": True, "skip_breach_check": True},
        )
    assert resp.status_code == 200
    assert mock_api_run.call_args.kwargs["skip_breach_check"] is True

    with (
        _mock_clean_runner_deps(),
        patch("scanner.breach_leak.requests.get") as mock_get,
    ):
        skipped_res = run_scan("example.com", authorized=True, save_to_db=False, skip_breach_check=True)
    mock_get.assert_not_called()
    assert skipped_res["breach_leak_status"] == "skipped"


def test_ip_literal_target_is_skipped_with_note() -> None:
    with patch("scanner.breach_leak.requests.get") as mock_get:
        res_v4 = collect_breach_leak("192.0.2.1", is_ip=True)
        res_v6 = collect_breach_leak("[2001:db8::1]")

    mock_get.assert_not_called()
    for res in (res_v4, res_v6):
        assert res["breach_leak_status"] == "skipped_ip"
        assert res["hibp_catalogue"]["status"] == "skipped_ip"
        assert res["hibp_domain"]["status"] == "skipped_ip"
        assert res["github_code"]["status"] == "skipped_ip"
        assert any("ip literal" in n.lower() for n in res["notes"])
        assert evaluate_breach_leak_findings(res) == []


def test_sqlite_roundtrip_and_migration_keep_breach_leak_result(tmp_path) -> None:
    db_file = str(tmp_path / "breach_roundtrip.db")
    # Simulate an older DB before breach_leak_status / breach_leak_json existed
    with sqlite3.connect(db_file) as conn:
        conn.executescript(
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
            );
            """
        )

    baseline = _clean_score_baseline()
    breach_payload = {
        "breach_leak_status": "ok",
        "domain": "example.com",
        "apex_domain": "example.com",
        "attribution": HIBP_ATTRIBUTION,
        "hibp_catalogue": {
            "status": "ok",
            "breaches": [
                {
                    "Name": "SampleBreach",
                    "BreachDate": date.today().isoformat(),
                    "PwnCount": 500,
                    "DataClasses": ["Passwords"],
                    "IsVerified": True,
                }
            ],
            "from_cache": False,
            "error": None,
        },
        "hibp_domain": {
            "status": "ok",
            "alias_count": 3,
            "breach_names": ["SampleBreach"],
            "from_cache": False,
            "error": None,
        },
        "github_code": {
            "status": "ok",
            "queries_run": 4,
            "total_hits": 1,
            "candidates": [
                {
                    "repository": "acme/web",
                    "path": ".env",
                    "html_url": "https://github.com/acme/web/blob/main/.env",
                }
            ],
            "from_cache": False,
            "error": None,
        },
        "notes": [],
        "errors": [],
    }
    scored = score_posture({**baseline, "breach_leak": breach_payload})
    full_scan = {
        "target": "https://example.com",
        "hostname": "example.com",
        "domain": "example.com",
        "scanned_at": "2026-12-26T00:00:00+00:00",
        "dns": {"records": {"A": [], "AAAA": [], "MX": [], "NS": [], "TXT": [], "CNAME": []}, "subdomains": []},
        "whois": baseline["whois"],
        "tech_stack": [],
        "http_tls": baseline["http_tls"],
        "open_ports": [],
        "passive_checks": baseline["passive_checks"],
        "breach_leak_status": "ok",
        "breach_leak": breach_payload,
        "score": scored,
        "errors": [],
    }

    scan_id = save_scan(full_scan, db_path=db_file)
    loaded = get_scan(scan_id, db_path=db_file)
    assert loaded is not None
    assert loaded["breach_leak_status"] == "ok"
    assert loaded["breach_leak"] == breach_payload


def test_module_deduction_cap_and_thread_pool_isolation_and_advisor_boundaries() -> None:
    recent_date = date.today().isoformat()
    old_date = "2018-01-01"
    combined_breach = {
        "breach_leak_status": "ok",
        "apex_domain": "example.com",
        "hibp_catalogue": {
            "status": "ok",
            "breaches": [
                {"Name": "RecentB", "BreachDate": recent_date, "DataClasses": ["Passwords"]},
                {"Name": "OldB", "BreachDate": old_date, "DataClasses": ["Emails"]},
            ],
        },
        "hibp_domain": {"status": "ok", "alias_count": 4, "breach_names": ["RecentB"]},
        "github_code": {
            "status": "ok",
            "total_hits": 2,
            "candidates": [
                {"repository": "acme/a", "path": ".env", "html_url": "https://github.com/acme/a/blob/main/.env"},
            ],
        },
    }
    scored = score_posture({**_clean_score_baseline(), "breach_leak": combined_breach})
    assert scored["total_deductions"] == 15
    assert scored["posture_score"] == 85

    # Verify runner runs collect_breach_leak in the thread pool without stalling sibling collectors
    events: list[str] = []
    sibling_gate = threading.Event()

    def slow_breach(*args, **kwargs):
        sibling_gate.wait(timeout=2.0)
        events.append("breach_done")
        return {
            "breach_leak_status": "partial",
            "hibp_catalogue": {"status": "ok", "breaches": []},
            "hibp_domain": {"status": "skipped_no_key", "alias_count": 0, "breach_names": []},
            "github_code": {"status": "skipped_no_token", "total_hits": 0, "candidates": []},
            "notes": [],
            "errors": [],
        }

    def fast_dns(*args, **kwargs):
        events.append("dns_done")
        sibling_gate.set()
        return {"records": {"A": ["93.184.216.34"], "AAAA": [], "MX": [], "NS": [], "TXT": [], "CNAME": []}, "subdomains": [], "errors": []}

    with (
        patch("scanner.runner.collect_dns_recon", side_effect=fast_dns),
        patch("scanner.runner.collect_whois", return_value={"days_until_expiration": 180, "dnssec_status": "signed", "error": None}),
        patch("scanner.runner.inspect_http_and_tls", return_value={**_clean_score_baseline()["http_tls"], "html_snippet": "", "set_cookies": [], "notes": []}),
        patch("scanner.runner.check_common_ports", return_value={"checked_ports": [443], "open_ports": [], "errors": []}),
        patch("scanner.runner.run_passive_checks", return_value={"cookies": [], "exposed_paths": [], "notes": []}),
        patch("scanner.runner.lookup_cves_for_tech_stack", return_value={"cve_lookup_status": "ok", "matches": [], "notes": [], "errors": []}),
        patch("scanner.runner.check_subdomain_takeovers", return_value={"takeover_check_status": "skipped_no_subdomains", "checked_count": 0, "candidates": [], "notes": [], "errors": []}),
        patch("scanner.runner.collect_email_auth", return_value={"email_auth_status": "skipped", "does_not_send_mail": False, "spf": {"status": "skipped"}, "dmarc": {"status": "skipped"}, "dkim": {"status": "skipped", "selectors_found": []}, "notes": [], "errors": []}),
        patch("scanner.runner.collect_caa", return_value={"caa_status": "skipped", "notes": [], "errors": []}),
        patch("scanner.runner.collect_hsts_preload", return_value={"hsts_preload_status": "skipped", "list_status": "unknown", "notes": [], "errors": []}),
        patch("scanner.runner.collect_breach_leak", side_effect=slow_breach),
    ):
        run_res = run_scan("example.com", authorized=True, save_to_db=False)
    assert events == ["dns_done", "breach_done"]
    assert run_res["breach_leak_status"] == "partial"

    # Advisor and assistant include breach_leak as untrusted data and prohibit downloading leaked content
    assert "downloading leaked content" in ADVISOR_SYS_INSTRUCTION.lower()
    assert "download leaked files" in ASSISTANT_SYS_INSTRUCTION.lower()
    adv_payload = build_advisor_scan_payload({"hostname": "example.com", "breach_leak": combined_breach})
    ast_payload = build_assistant_scan_payload({"hostname": "example.com", "breach_leak": combined_breach})
    assert adv_payload["breach_leak"]["github_code"]["candidates"][0]["repository"] == "acme/a"
    assert ast_payload["breach_leak"]["hibp_domain"]["alias_count"] == 4


def test_cli_prints_missing_keys_as_skipped_not_error(capsys) -> None:
    with (
        _mock_clean_runner_deps(),
        patch("scanner.breach_leak.requests.get", return_value=_mock_resp(200, [])),
    ):
        scan_res = run_scan("example.com", authorized=True, save_to_db=False)

    assert scan_res["errors"] == []
    cli._print_terminal_summary(scan_res)
    out = capsys.readouterr().out
    assert "Breach & Leak Exposure:" in out
    assert "HIBP Breach Catalogue : ok" in out
    assert "HIBP Domain Search    : skipped (no key)" in out
    assert "GitHub Code Search    : skipped (no token)" in out
    assert HIBP_ATTRIBUTION in out
    assert "COLLECTOR NOTES / NON-FATAL WARNINGS" not in out


def test_both_keys_end_to_end_shows_all_three_sources(tmp_path, monkeypatch, capsys) -> None:
    monkeypatch.setenv("HIBP_API_KEY", "dummy-hibp-key")
    monkeypatch.setenv("GITHUB_TOKEN", "dummy-gh-token")
    recent_date = (datetime.now(timezone.utc).date() - timedelta(days=30)).isoformat()

    def fake_get(url: str, **kwargs):
        if url.startswith(HIBP_BREACHES_URL):
            return _mock_resp(
                200,
                [{"Name": "CorpLeak", "BreachDate": recent_date, "PwnCount": 42, "DataClasses": ["Passwords"], "IsVerified": True}],
            )
        if url.startswith(HIBP_DOMAIN_URL):
            return _mock_resp(200, {"hidden.user@example.com": ["CorpLeak"]})
        if url.startswith(GITHUB_CODE_SEARCH_URL):
            q = kwargs["params"]["q"]
            if "secret" in q:
                return _mock_resp(
                    200,
                    {"items": [{"repository": {"full_name": "acme/infra"}, "path": "keys.yml", "html_url": "https://github.com/acme/infra/blob/main/keys.yml"}]},
                )
            return _mock_resp(200, {"items": []})
        raise AssertionError(f"Unexpected URL: {url}")

    db_file = str(tmp_path / "both_keys.db")
    with (
        _mock_clean_runner_deps(),
        patch("scanner.breach_leak.requests.get", side_effect=fake_get),
        patch("scanner.breach_leak.time.sleep"),
    ):
        scan_res = run_scan("example.com", authorized=True, save_to_db=True, db_path=db_file)

    assert scan_res["breach_leak_status"] == "ok"
    assert scan_res["breach_leak"]["hibp_catalogue"]["status"] == "ok"
    assert scan_res["breach_leak"]["hibp_domain"]["status"] == "ok"
    assert scan_res["breach_leak"]["github_code"]["status"] == "ok"
    assert "hidden.user@example.com" not in json.dumps(scan_res)

    cli._print_terminal_summary(scan_res)
    out = capsys.readouterr().out
    assert "HIBP Breach Catalogue : ok" in out
    assert "HIBP Domain Search    : ok" in out
    assert "GitHub Code Search    : ok" in out
    assert "CorpLeak" in out
    assert "Affected Aliases (B)  : 1 (breaches: CorpLeak)" in out
    assert "acme/infra/keys.yml" in out
    assert "hidden.user@example.com" not in out
    assert HIBP_ATTRIBUTION in out
