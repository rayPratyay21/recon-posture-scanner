"""Unit tests for HSTS preload-list membership check, scoring, caching, CLI/API flags, and SQLite persistence."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import sqlite3
from unittest.mock import MagicMock, patch

import requests

import app as app_module
import cli
from scanner.db import get_scan, save_scan
from scanner.hsts_preload import (
    _cache_file_path,
    collect_hsts_preload,
    get_cached_hsts_preload,
)
from scanner.runner import render_markdown_report, run_scan
from scanner.scorer import _evaluate_hsts_preload, score_posture


def _clean_scan_baseline(hsts_header: str | None = "max-age=31536000; includeSubDomains; preload") -> dict:
    headers = {
        "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "strict-origin-when-cross-origin",
    }
    if hsts_header is not None:
        headers["Strict-Transport-Security"] = hsts_header
    return {
        "http_tls": {
            "reachable": True,
            "https_supported": True,
            "tls_version": "TLSv1.3",
            "cert_status": "valid",
            "cert_days_remaining": 180,
            "headers": headers,
        },
        "whois": {"days_until_expiration": 180, "dnssec_status": "signed", "error": None},
        "tech_stack": [],
        "passive_checks": {"cookies": [], "exposed_paths": []},
        "open_ports": [],
    }


def _mock_preload_resp(payload: dict, status_code: int = 200) -> MagicMock:
    resp = MagicMock()
    resp.status_code = status_code
    resp.json.return_value = payload
    return resp


def test_preloaded_domain_with_compliant_header_produces_no_findings(tmp_path) -> None:
    hsts_val = "max-age=31536000; includeSubDomains; preload"
    baseline = _clean_scan_baseline(hsts_val)
    resp = _mock_preload_resp({"name": "example.com", "status": "preloaded"})

    with patch("scanner.hsts_preload.requests.get", return_value=resp) as mock_get:
        res = collect_hsts_preload("example.com", baseline["http_tls"], cache_dir=tmp_path)

    mock_get.assert_called_once()
    assert "https://hstspreload.org/api/v2/status?domain=example.com" in mock_get.call_args.args[0]
    assert res["hsts_preload_status"] == "ok"
    assert res["list_status"] == "preloaded"
    assert res["header_present"] is True
    assert res["header_value"] == hsts_val
    assert res["max_age"] == 31536000
    assert res["max_age_valid"] is True
    assert res["include_subdomains"] is True
    assert res["preload"] is True
    assert res["meets_requirements"] is True

    scored = score_posture({**baseline, "hsts_preload": res})
    assert scored["posture_score"] == 100
    assert scored["findings"] == []


def test_not_preloaded_missing_preload_directive_triggers_low_finding(tmp_path) -> None:
    hsts_val = "max-age=31536000; includeSubDomains"
    baseline = _clean_scan_baseline(hsts_val)
    resp = _mock_preload_resp({"name": "example.com", "status": "not_preloaded"})

    with patch("scanner.hsts_preload.requests.get", return_value=resp):
        res = collect_hsts_preload("example.com", baseline["http_tls"], cache_dir=tmp_path)

    assert res["hsts_preload_status"] == "ok"
    assert res["list_status"] == "not_preloaded"
    assert res["include_subdomains"] is True
    assert res["preload"] is False

    scored = score_posture({**baseline, "hsts_preload": res})
    assert scored["posture_score"] == 97
    assert len(scored["findings"]) == 1
    finding = scored["findings"][0]
    assert finding["rule_id"] == "HSTS_NOT_PRELOAD_READY"
    assert finding["severity"] == "Low"
    assert finding["points_deducted"] == 3
    assert hsts_val in finding["evidence"]
    assert "not_preloaded" in finding["evidence"]
    assert "preload" in finding["remediation"]
    assert "hstspreload.org" in finding["remediation"]

    # Also test hstspreload.org returning "unknown" (cleanly not in list) missing includeSubDomains + preload
    hsts_min = "max-age=31536000"
    baseline_min = _clean_scan_baseline(hsts_min)
    resp_unknown = _mock_preload_resp({"name": "other.example", "status": "unknown"})
    with patch("scanner.hsts_preload.requests.get", return_value=resp_unknown):
        res_unknown = collect_hsts_preload("other.example", baseline_min["http_tls"], cache_dir=tmp_path)
    scored_unknown = score_posture({**baseline_min, "hsts_preload": res_unknown})
    f_min = scored_unknown["findings"][0]
    assert f_min["rule_id"] == "HSTS_NOT_PRELOAD_READY"
    assert "includeSubDomains; preload" in f_min["remediation"]
    assert "hstspreload.org" in f_min["remediation"]


def test_short_max_age_triggers_medium_finding_and_renders_in_cli(tmp_path, capsys) -> None:
    hsts_val = "max-age=60"
    baseline = _clean_scan_baseline(hsts_val)
    resp = _mock_preload_resp({"name": "example.com", "status": "preloaded"})

    with patch("scanner.hsts_preload.requests.get", return_value=resp):
        res = collect_hsts_preload("example.com", baseline["http_tls"], cache_dir=tmp_path)

    scored = score_posture({**baseline, "hsts_preload": res})
    rules = {f["rule_id"]: f for f in scored["findings"]}
    assert set(rules) == {"HSTS_SHORT_MAX_AGE"}
    assert rules["HSTS_SHORT_MAX_AGE"]["severity"] == "Medium"
    assert rules["HSTS_SHORT_MAX_AGE"]["points_deducted"] == 5
    assert hsts_val in rules["HSTS_SHORT_MAX_AGE"]["evidence"]
    assert "preloaded" in rules["HSTS_SHORT_MAX_AGE"]["evidence"]

    # Also verify CLI summary renders both the Medium finding and HSTS preload status line
    with (
        patch("cli.run_scan", return_value={
            "hostname": "example.com",
            "target": "https://example.com",
            "scanned_at": "2026-12-22T00:00:00+00:00",
            "score": scored,
            "dns": {"subdomains": []},
            "whois": {"registrar": "Reg", "expiration_date": "2027-01-01", "days_until_expiration": 100, "dnssec_status": "signed"},
            "open_ports": [],
            "tech_stack": [],
            "http_tls": {**baseline["http_tls"], "http_redirects_to_https": True},
            "hsts_preload_status": "ok",
            "hsts_preload": res,
            "errors": [],
        }),
    ):
        rc = cli.main(["example.com", "--authorized", "--no-save"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "HSTS preload: preloaded" in out
    assert "[MEDIUM]" in out
    assert "HSTS_SHORT_MAX_AGE" in out


def test_pending_status_triggers_info_finding_with_zero_points(tmp_path) -> None:
    hsts_val = "max-age=31536000; includeSubDomains; preload"
    baseline = _clean_scan_baseline(hsts_val)
    resp = _mock_preload_resp({"name": "example.com", "status": "pending"})

    with patch("scanner.hsts_preload.requests.get", return_value=resp):
        res = collect_hsts_preload("example.com", baseline["http_tls"], cache_dir=tmp_path)

    scored = score_posture({**baseline, "hsts_preload": res})
    assert scored["posture_score"] == 100
    assert len(scored["findings"]) == 1
    finding = scored["findings"][0]
    assert finding["rule_id"] == "HSTS_PRELOAD_PENDING"
    assert finding["severity"] == "Info"
    assert finding["points_deducted"] == 0
    assert hsts_val in finding["evidence"]
    assert "pending" in finding["evidence"]


def test_list_api_timeout_sets_unavailable_and_completes_without_exception(tmp_path) -> None:
    hsts_val = "max-age=31536000; includeSubDomains; preload"
    baseline = _clean_scan_baseline(hsts_val)

    with patch("scanner.hsts_preload.requests.get", side_effect=requests.Timeout("timed out")):
        res = collect_hsts_preload("example.com", baseline["http_tls"], cache_dir=tmp_path)

    assert res["hsts_preload_status"] == "unavailable"
    assert res["list_status"] == "unknown"
    assert any("timed out" in n.lower() for n in res["notes"])

    scored = score_posture({**baseline, "hsts_preload": res})
    assert scored["posture_score"] == 100
    assert len(scored["findings"]) == 1
    assert scored["findings"][0]["rule_id"] == "HSTS_PRELOAD_UNKNOWN"
    assert scored["findings"][0]["severity"] == "Info"
    assert scored["findings"][0]["points_deducted"] == 0

    # End-to-end run_scan completes normally on API timeout
    with (
        patch("scanner.runner.collect_dns_recon", return_value={"records": {"A": ["93.184.216.34"], "AAAA": [], "MX": [], "NS": [], "TXT": [], "CNAME": []}, "subdomains": [], "wildcard_certs": [], "crtsh_available": True, "errors": []}),
        patch("scanner.runner.collect_whois", return_value={"days_until_expiration": 180, "dnssec_status": "signed", "error": None}),
        patch("scanner.runner.inspect_http_and_tls", return_value={**baseline["http_tls"], "html_snippet": "", "set_cookies": [], "notes": []}),
        patch("scanner.runner.check_common_ports", return_value={"checked_ports": [443], "open_ports": [], "errors": []}),
        patch("scanner.runner.run_passive_checks", return_value={"cookies": [], "exposed_paths": [], "notes": []}),
        patch("scanner.runner.lookup_cves_for_tech_stack", return_value={"cve_lookup_status": "ok", "matches": [], "notes": [], "errors": []}),
        patch("scanner.runner.check_subdomain_takeovers", return_value={"takeover_check_status": "skipped_no_subdomains", "checked_count": 0, "candidates": [], "notes": [], "errors": []}),
        patch("scanner.runner.collect_email_auth", return_value={"email_auth_status": "skipped", "does_not_send_mail": False, "spf": {"status": "skipped"}, "dmarc": {"status": "skipped"}, "dkim": {"status": "skipped", "selectors_found": []}, "notes": [], "errors": []}),
        patch("scanner.runner.collect_caa", return_value={"caa_status": "skipped", "notes": [], "errors": []}),
        patch("scanner.runner.collect_breach_leak", return_value={"breach_leak_status": "skipped", "notes": [], "errors": []}),
        patch("scanner.hsts_preload.requests.get", side_effect=requests.Timeout("list API down")),
    ):
        scan_res = run_scan("example.com", authorized=True, save_to_db=False)
    assert scan_res["hsts_preload_status"] == "unavailable"
    assert any(f["rule_id"] == "HSTS_PRELOAD_UNKNOWN" for f in scan_res["score"]["findings"])


def test_missing_hsts_header_suppresses_not_preload_ready_no_double_count(tmp_path) -> None:
    baseline = _clean_scan_baseline(hsts_header=None)
    resp = _mock_preload_resp({"name": "example.com", "status": "not_preloaded"})

    with patch("scanner.hsts_preload.requests.get", return_value=resp):
        res = collect_hsts_preload("example.com", baseline["http_tls"], cache_dir=tmp_path)

    assert res["header_present"] is False
    scored = score_posture({**baseline, "hsts_preload": res})
    rule_ids = {f["rule_id"] for f in scored["findings"]}
    assert "TLS_MISSING_HSTS" in rule_ids
    assert "HSTS_NOT_PRELOAD_READY" not in rule_ids
    assert scored["posture_score"] == 92  # only -8 from TLS_MISSING_HSTS


def test_skip_hsts_preload_flag_in_cli_api_and_runner_makes_no_outbound_request(tmp_path, monkeypatch) -> None:
    monkeypatch.delenv("POSTURE_API_KEY", raising=False)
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
            "hsts_preload_status": "skipped",
            "hsts_preload": {"hsts_preload_status": "skipped", "list_status": "unknown"},
        },
    ) as mock_cli_run:
        rc = cli.main(["example.com", "--authorized", "--skip-hsts-preload", "--no-save", "--format", "json"])
    assert rc == 0
    assert mock_cli_run.call_args.kwargs["skip_hsts_preload"] is True

    test_app = app_module.create_app(db_path=str(tmp_path / "skip_hsts.db"))
    client = test_app.test_client()
    with patch(
        "app.run_scan",
        return_value={"scan_id": 1, "hostname": "example.com", "hsts_preload_status": "skipped"},
    ) as mock_api_run:
        resp = client.post(
            "/api/scan",
            json={"target": "example.com", "authorized": True, "skip_hsts_preload": True},
        )
    assert resp.status_code == 200
    assert mock_api_run.call_args.kwargs["skip_hsts_preload"] is True

    # Runner skips hstspreload.org network call when skip_hsts_preload=True and for IP literals
    baseline = _clean_scan_baseline("max-age=31536000; includeSubDomains; preload")
    with (
        patch("scanner.runner.collect_dns_recon", return_value={"records": {"A": ["93.184.216.34"], "AAAA": [], "MX": [], "NS": [], "TXT": [], "CNAME": []}, "subdomains": [], "wildcard_certs": [], "crtsh_available": True, "errors": []}),
        patch("scanner.runner.collect_whois", return_value={"days_until_expiration": 180, "dnssec_status": "signed", "error": None}),
        patch("scanner.runner.inspect_http_and_tls", return_value={**baseline["http_tls"], "html_snippet": "", "set_cookies": [], "notes": []}),
        patch("scanner.runner.check_common_ports", return_value={"checked_ports": [443], "open_ports": [], "errors": []}),
        patch("scanner.runner.run_passive_checks", return_value={"cookies": [], "exposed_paths": [], "notes": []}),
        patch("scanner.runner.lookup_cves_for_tech_stack", return_value={"cve_lookup_status": "ok", "matches": [], "notes": [], "errors": []}),
        patch("scanner.runner.check_subdomain_takeovers", return_value={"takeover_check_status": "skipped_no_subdomains", "checked_count": 0, "candidates": [], "notes": [], "errors": []}),
        patch("scanner.runner.collect_email_auth", return_value={"email_auth_status": "skipped", "does_not_send_mail": False, "spf": {"status": "skipped"}, "dmarc": {"status": "skipped"}, "dkim": {"status": "skipped", "selectors_found": []}, "notes": [], "errors": []}),
        patch("scanner.runner.collect_caa", return_value={"caa_status": "skipped", "notes": [], "errors": []}),
        patch("scanner.runner.collect_breach_leak", return_value={"breach_leak_status": "skipped", "notes": [], "errors": []}),
        patch("scanner.hsts_preload.requests.get") as mock_get,
    ):
        skipped_res = run_scan("example.com", authorized=True, save_to_db=False, skip_hsts_preload=True)
    mock_get.assert_not_called()
    assert skipped_res["hsts_preload_status"] == "skipped"
    assert skipped_res["score"]["findings"] == []

    # IP literal also skips with collector note and zero outbound list calls
    with patch("scanner.hsts_preload.requests.get") as mock_ip_get:
        ip_res = collect_hsts_preload("93.184.216.34", baseline["http_tls"], is_ip=True, cache_dir=tmp_path)
    mock_ip_get.assert_not_called()
    assert ip_res["hsts_preload_status"] == "skipped_ip"
    assert any("ip literal" in note.lower() for note in ip_res["notes"])


def test_disk_cache_avoids_repeat_network_calls_for_24_hours(tmp_path) -> None:
    baseline = _clean_scan_baseline("max-age=31536000; includeSubDomains; preload")
    resp = _mock_preload_resp({"name": "cache.example", "status": "preloaded"})

    with patch("scanner.hsts_preload.requests.get", return_value=resp) as mock_get:
        first = collect_hsts_preload("cache.example", baseline["http_tls"], cache_dir=tmp_path)
        second = collect_hsts_preload(
            "cache.example",
            _clean_scan_baseline("max-age=60")["http_tls"],
            cache_dir=tmp_path,
        )

    assert mock_get.call_count == 1
    assert first["from_cache"] is False
    assert first["list_status"] == "preloaded"
    assert second["from_cache"] is True
    assert second["list_status"] == "preloaded"
    # Current scan header is freshly parsed even on a cache hit
    assert second["max_age"] == 60

    # Expire cache timestamp beyond 24 hours -> must re-query
    cache_path = _cache_file_path("cache.example", cache_dir=tmp_path)
    cached_obj = json.loads(cache_path.read_text(encoding="utf-8"))
    cached_obj["fetched_at"] = (datetime.now(timezone.utc) - timedelta(hours=25)).isoformat()
    cache_path.write_text(json.dumps(cached_obj), encoding="utf-8")

    assert get_cached_hsts_preload("cache.example", cache_dir=tmp_path) is None
    with patch("scanner.hsts_preload.requests.get", return_value=resp) as mock_get_expired:
        third = collect_hsts_preload("cache.example", baseline["http_tls"], cache_dir=tmp_path)
    assert mock_get_expired.call_count == 1
    assert third["from_cache"] is False


def test_sqlite_roundtrip_and_migration_preserve_hsts_preload(tmp_path) -> None:
    db_file = str(tmp_path / "hsts_roundtrip.db")
    baseline = _clean_scan_baseline("max-age=31536000")
    resp = _mock_preload_resp({"name": "example.com", "status": "not_preloaded"})
    with patch("scanner.hsts_preload.requests.get", return_value=resp):
        hsts_res = collect_hsts_preload("example.com", baseline["http_tls"], cache_dir=tmp_path)

    score = score_posture({**baseline, "hsts_preload": hsts_res})
    full_payload = {
        "target": "https://example.com",
        "hostname": "example.com",
        "domain": "example.com",
        "scanned_at": "2026-12-22T12:00:00+00:00",
        "dns": {"records": {"A": ["93.184.216.34"], "AAAA": [], "MX": [], "NS": [], "TXT": [], "CNAME": []}, "subdomains": []},
        "whois": {"days_until_expiration": 180, "dnssec_status": "signed", "error": None},
        "tech_stack": [],
        "http_tls": baseline["http_tls"],
        "open_ports": [],
        "passive_checks": baseline["passive_checks"],
        "hsts_preload_status": hsts_res["hsts_preload_status"],
        "hsts_preload": hsts_res,
        "score": score,
        "errors": [],
    }

    scan_id = save_scan(full_payload, db_path=db_file)
    loaded = get_scan(scan_id, db_path=db_file)
    assert loaded is not None
    assert loaded["hsts_preload_status"] == "ok"
    assert loaded["hsts_preload"]["list_status"] == "not_preloaded"
    assert loaded["hsts_preload"]["header_value"] == "max-age=31536000"
    assert [f["rule_id"] for f in loaded["score"]["findings"]] == ["HSTS_NOT_PRELOAD_READY"]

    md = render_markdown_report(loaded)
    assert "HSTS Preload: not preloaded" in md

    # Direct _evaluate_hsts_preload and legacy SQLite migration check
    direct_findings = []
    _evaluate_hsts_preload(hsts_res, direct_findings)
    assert [f.rule_id for f in direct_findings] == ["HSTS_NOT_PRELOAD_READY"]

    legacy_db = str(tmp_path / "legacy_hsts.db")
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
    migrated_id = save_scan(full_payload, db_path=legacy_db)
    migrated = get_scan(migrated_id, db_path=legacy_db)
    assert migrated is not None
    assert migrated["hsts_preload_status"] == "ok"
    assert migrated["hsts_preload"]["list_status"] == "not_preloaded"
