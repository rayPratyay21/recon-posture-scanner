"""Unit tests for NVD CVE cross-referencing, CPE range matching, caching, rate limits, and caps."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import logging
import sqlite3
from unittest.mock import MagicMock, patch

import requests

import app as app_module
import cli
from scanner.cve_lookup import (
    NVD_USER_AGENT,
    NvdRateLimiter,
    build_cpe_name,
    is_version_in_cve_configurations,
    lookup_cves_for_tech_stack,
)
from scanner.db import get_cached_cves, init_db
from scanner.runner import run_scan
from scanner.scorer import MAX_CVE_TOTAL_DEDUCTION, MAX_CVES_PER_TECH, score_posture


def _nvd_vuln(
    cve_id: str,
    cvss_score: float | None,
    vendor: str,
    product: str,
    *,
    criteria_version: str = "*",
    version_start_including: str | None = None,
    version_start_excluding: str | None = None,
    version_end_including: str | None = None,
    version_end_excluding: str | None = None,
    vulnerable: bool = True,
    negate: bool = False,
    severity: str = "HIGH",
    description: str = "Sample vulnerability description.",
) -> dict:
    cpe_match: dict = {
        "vulnerable": vulnerable,
        "criteria": f"cpe:2.3:a:{vendor}:{product}:{criteria_version}:*:*:*:*:*:*:*",
    }
    if version_start_including is not None:
        cpe_match["versionStartIncluding"] = version_start_including
    if version_start_excluding is not None:
        cpe_match["versionStartExcluding"] = version_start_excluding
    if version_end_including is not None:
        cpe_match["versionEndIncluding"] = version_end_including
    if version_end_excluding is not None:
        cpe_match["versionEndExcluding"] = version_end_excluding

    metrics: dict = {}
    if cvss_score is not None:
        metrics["cvssMetricV31"] = [
            {
                "type": "Primary",
                "cvssData": {"baseScore": cvss_score, "baseSeverity": severity},
            }
        ]

    return {
        "cve": {
            "id": cve_id,
            "descriptions": [{"lang": "en", "value": description}],
            "metrics": metrics,
            "configurations": [
                {
                    "nodes": [
                        {
                            "operator": "OR",
                            "negate": negate,
                            "cpeMatch": [cpe_match],
                        }
                    ]
                }
            ],
        }
    }


def _mock_nvd_response(vulnerabilities: list[dict], status_code: int = 200) -> MagicMock:
    resp = MagicMock()
    resp.status_code = status_code
    resp.json.return_value = {"vulnerabilities": vulnerabilities}
    return resp


def test_known_vendor_product_in_range_produces_cve_finding_with_severity_and_caveat(tmp_path) -> None:
    db_file = str(tmp_path / "cve_hit.db")
    tech_stack = [
        {"name": "Nginx", "category": "Web Server", "version": "1.22.1"},
        {"name": "jQuery", "category": "Frontend", "version": "3.4.0"},
        {"name": "WordPress", "category": "CMS", "version": "6.1.0"},
        {"name": "PHP", "category": "Backend", "version": "8.1.2"},
    ]

    captured_calls: list[dict] = []

    def fake_get(url: str, params: dict, headers: dict, timeout: float):
        captured_calls.append({"url": url, "params": params, "headers": headers, "timeout": timeout})
        vms = params["virtualMatchString"]
        if ":nginx:nginx:" in vms:
            return _mock_nvd_response(
                [
                    _nvd_vuln(
                        "CVE-2023-44487",
                        7.5,
                        "nginx",
                        "nginx",
                        version_start_including="1.20.0",
                        version_end_excluding="1.24.0",
                        severity="HIGH",
                        description="HTTP/2 rapid reset",
                    )
                ]
            )
        if ":jquery:jquery:" in vms:
            return _mock_nvd_response(
                [
                    _nvd_vuln(
                        "CVE-2020-11022",
                        6.1,
                        "jquery",
                        "jquery",
                        version_start_including="1.2.0",
                        version_end_excluding="3.5.0",
                        severity="MEDIUM",
                    )
                ]
            )
        if ":wordpress:wordpress:" in vms:
            return _mock_nvd_response(
                [
                    _nvd_vuln(
                        "CVE-2023-99999",
                        9.8,
                        "wordpress",
                        "wordpress",
                        version_end_including="6.1.0",
                        severity="CRITICAL",
                    )
                ]
            )
        return _mock_nvd_response(
            [
                _nvd_vuln(
                    "CVE-2022-31628",
                    3.5,
                    "php",
                    "php",
                    version_start_including="8.1.0",
                    version_end_excluding="8.1.10",
                    severity="LOW",
                )
            ]
        )

    with patch("scanner.cve_lookup.requests.get", side_effect=fake_get):
        cve_results = lookup_cves_for_tech_stack(tech_stack, timeout=8.0, db_path=db_file)

    assert cve_results["cve_lookup_status"] == "ok"
    assert len(captured_calls) == 4
    assert all(call["headers"]["User-Agent"] == NVD_USER_AGENT for call in captured_calls)
    assert all(call["timeout"] == 8.0 for call in captured_calls)
    assert captured_calls[0]["params"]["virtualMatchString"] == build_cpe_name("nginx", "nginx", "1.22.1")

    scored = score_posture({"http_tls": {"https_supported": True, "cert_status": "valid", "headers": {"Strict-Transport-Security": "max-age=1", "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer"}}, "cve_results": cve_results})
    by_rule = {f["rule_id"]: f for f in scored["findings"]}

    assert by_rule["CVE_2023_99999"]["severity"] == "Critical"
    assert by_rule["CVE_2023_44487"]["severity"] == "High"
    assert by_rule["CVE_2020_11022"]["severity"] == "Medium"
    assert by_rule["CVE_2022_31628"]["severity"] == "Low"

    # Total CVE deduction: 25 (Critical) + 15 (High) = 40 -> capped at 40, remaining 0
    assert by_rule["CVE_2023_99999"]["points_deducted"] == 25
    assert by_rule["CVE_2023_44487"]["points_deducted"] == 15
    assert by_rule["CVE_2020_11022"]["points_deducted"] == 0
    assert by_rule["CVE_2022_31628"]["points_deducted"] == 0
    assert scored["total_deductions"] == MAX_CVE_TOTAL_DEDUCTION

    for rule_id, finding in by_rule.items():
        cve_id = rule_id.replace("CVE_", "CVE-").replace("_", "-")
        assert f"https://nvd.nist.gov/vuln/detail/{cve_id}" in finding["evidence"]
        assert "heuristic" in finding["evidence"].lower()
        assert "version-string matching" in finding["evidence"].lower()
        assert "manually verify" in finding["evidence"].lower()


def test_version_outside_vulnerable_range_is_not_flagged(tmp_path) -> None:
    db_file = str(tmp_path / "cve_out_of_range.db")
    returned_vulns = [
        # Upper exclusive boundary equals detected 1.24.0 -> NOT vulnerable
        _nvd_vuln("CVE-2023-1001", 9.8, "nginx", "nginx", version_start_including="1.20.0", version_end_excluding="1.24.0"),
        # Upper inclusive strictly below 1.24.0 -> NOT vulnerable
        _nvd_vuln("CVE-2023-1002", 7.5, "nginx", "nginx", version_end_including="1.23.9"),
        # Exact CPE version mismatch (1.24.1 != 1.24.0) -> NOT vulnerable
        _nvd_vuln("CVE-2023-1003", 8.1, "nginx", "nginx", criteria_version="1.24.1"),
        # Different product -> NOT vulnerable
        _nvd_vuln("CVE-2023-1004", 9.0, "apache", "http_server", version_start_including="1.0.0", version_end_excluding="2.5.0"),
        # Non-vulnerable platform CPE -> NOT vulnerable
        _nvd_vuln("CVE-2023-1005", 7.0, "nginx", "nginx", version_end_excluding="9.9.9", vulnerable=False),
        # Negated node -> NOT vulnerable
        _nvd_vuln("CVE-2023-1006", 7.0, "nginx", "nginx", version_end_excluding="9.9.9", negate=True),
        # Start exclusive boundary equals 1.24.0 -> NOT vulnerable
        _nvd_vuln("CVE-2023-1007", 6.5, "nginx", "nginx", version_start_excluding="1.24.0", version_end_excluding="1.26.0"),
    ]

    with patch("scanner.cve_lookup.requests.get", return_value=_mock_nvd_response(returned_vulns)):
        res = lookup_cves_for_tech_stack(
            [{"name": "Nginx", "category": "Web Server", "version": "1.24.0"}],
            db_path=db_file,
        )

    assert res["cve_lookup_status"] == "ok"
    assert res["matches"] == []

    # Direct boundary sanity checks on version comparator
    in_range_cve = _nvd_vuln("CVE-2023-2000", 7.5, "nginx", "nginx", version_start_including="1.24.0", version_end_excluding="1.25.0")["cve"]
    assert is_version_in_cve_configurations(in_range_cve, "nginx", "nginx", "1.24.0") is True
    assert is_version_in_cve_configurations(in_range_cve, "nginx", "nginx", "1.24.10") is True
    assert is_version_in_cve_configurations(in_range_cve, "nginx", "nginx", "1.25.0") is False


def test_unmapped_tech_name_is_skipped_without_lookup(tmp_path) -> None:
    db_file = str(tmp_path / "cve_unmapped.db")
    with patch("scanner.cve_lookup.requests.get") as mock_get:
        res = lookup_cves_for_tech_stack(
            [
                {"name": "CustomEdgeProxy", "category": "Web Server", "version": "4.2.1"},
                {"name": "Cloudflare", "category": "CDN/WAF", "version": None},
            ],
            db_path=db_file,
        )

    mock_get.assert_not_called()
    assert res["cve_lookup_status"] == "ok"
    assert res["matches"] == []
    assert res["notes"] == []


def test_missing_version_adds_informational_note_without_lookup(tmp_path) -> None:
    db_file = str(tmp_path / "cve_missing_ver.db")
    with patch("scanner.cve_lookup.requests.get") as mock_get:
        res = lookup_cves_for_tech_stack(
            [
                {"name": "WordPress", "category": "CMS", "version": None},
                {"name": "Nginx", "category": "Web Server", "version": ""},
            ],
            db_path=db_file,
        )

    mock_get.assert_not_called()
    assert res["cve_lookup_status"] == "ok"
    assert res["matches"] == []
    assert len(res["notes"]) == 2
    assert any("WordPress" in note and "version not detected, cannot cross-reference CVEs" in note for note in res["notes"])
    assert any("Nginx" in note and "version not detected, cannot cross-reference CVEs" in note for note in res["notes"])


def test_nvd_timeout_and_500_degrade_gracefully_and_runner_continues(tmp_path) -> None:
    db_file = str(tmp_path / "cve_fail.db")

    with patch("scanner.cve_lookup.requests.get", side_effect=requests.Timeout("NVD timed out")):
        res_timeout = lookup_cves_for_tech_stack(
            [{"name": "Nginx", "category": "Web Server", "version": "1.22.1"}],
            db_path=db_file,
        )
    assert res_timeout["cve_lookup_status"] == "unavailable"
    assert res_timeout["matches"] == []
    assert any("unavailable" in note.lower() for note in res_timeout["notes"])

    # One item fails with HTTP 500, second succeeds -> isolated, partial status
    def partial_get(url: str, params: dict, headers: dict, timeout: float):
        if ":nginx:nginx:" in params["virtualMatchString"]:
            return _mock_nvd_response([], status_code=500)
        return _mock_nvd_response(
            [_nvd_vuln("CVE-2023-0001", 7.2, "php", "php", version_end_excluding="8.2.0")]
        )

    with patch("scanner.cve_lookup.requests.get", side_effect=partial_get):
        res_partial = lookup_cves_for_tech_stack(
            [
                {"name": "Nginx", "category": "Web Server", "version": "1.22.1"},
                {"name": "PHP", "category": "Backend", "version": "8.1.2"},
            ],
            db_path=db_file,
        )
    assert res_partial["cve_lookup_status"] == "partial"
    assert len(res_partial["matches"]) == 1
    assert res_partial["matches"][0]["tech_name"] == "PHP"

    # Full run_scan continues normally when NVD fails
    with (
        patch("scanner.runner.collect_dns_recon", return_value={"records": {}, "subdomains": [], "errors": []}),
        patch("scanner.runner.collect_whois", return_value={"days_until_expiration": 180, "dnssec_status": "signed", "error": None}),
        patch(
            "scanner.runner.inspect_http_and_tls",
            return_value={
                "reachable": True,
                "https_supported": True,
                "cert_status": "valid",
                "headers": {"Server": "nginx/1.22.1"},
                "set_cookies": [],
                "html_snippet": "",
                "notes": [],
            },
        ),
        patch("scanner.runner.check_common_ports", return_value={"checked_ports": [80, 443], "open_ports": [], "errors": []}),
        patch("scanner.runner.run_passive_checks", return_value={"cookies": [], "exposed_paths": [], "notes": []}),
        patch("scanner.runner.collect_email_auth", return_value={"email_auth_status": "skipped", "does_not_send_mail": False, "spf": {"status": "skipped"}, "dmarc": {"status": "skipped"}, "dkim": {"status": "skipped", "selectors_found": []}, "notes": [], "errors": []}),
        patch("scanner.runner.collect_caa", return_value={"caa_status": "skipped", "notes": [], "errors": []}),
        patch("scanner.runner.collect_hsts_preload", return_value={"hsts_preload_status": "skipped", "list_status": "unknown", "notes": [], "errors": []}),
        patch("scanner.runner.collect_breach_leak", return_value={"breach_leak_status": "skipped", "notes": [], "errors": []}),
        patch("scanner.cve_lookup.requests.get", side_effect=requests.ConnectionError("NVD offline")),
    ):
        scan_result = run_scan("example.com", authorized=True, save_to_db=False, db_path=db_file)

    assert scan_result["cve_lookup_status"] == "unavailable"
    assert scan_result["hostname"] == "example.com"
    assert "score" in scan_result


def test_rate_limiter_enforces_budget_under_burst(monkeypatch) -> None:
    clock = [100.0]
    request_times: list[float] = []
    sleeps: list[float] = []

    def fake_monotonic() -> float:
        return clock[0]

    def fake_sleep(duration: float) -> None:
        sleeps.append(duration)
        clock[0] += duration

    monkeypatch.setattr("scanner.cve_lookup.time.monotonic", fake_monotonic)
    monkeypatch.setattr("scanner.cve_lookup.time.sleep", fake_sleep)

    # Public budget: max 5 requests per rolling 30s
    limiter = NvdRateLimiter(max_requests=5, window_seconds=30.0)
    for _ in range(12):
        limiter.acquire()
        request_times.append(clock[0])

    assert len(request_times) == 12
    assert len(sleeps) >= 2
    for t in request_times:
        count_in_window = sum(1 for other in request_times if t <= other < t + 30.0)
        assert count_in_window <= 5

    # API key budget: max 50 requests per rolling 30s
    clock[0] = 200.0
    key_sleeps: list[float] = []
    monkeypatch.setattr("scanner.cve_lookup.time.sleep", lambda d: (key_sleeps.append(d), clock.__setitem__(0, clock[0] + d)))
    key_limiter = NvdRateLimiter(max_requests=50, window_seconds=30.0)
    key_times: list[float] = []
    for _ in range(55):
        key_limiter.acquire()
        key_times.append(clock[0])
    assert len(key_sleeps) == 1
    assert key_sleeps[0] == 30.0
    for t in key_times:
        assert sum(1 for other in key_times if t <= other < t + 30.0) <= 50


def test_api_key_sent_in_header_and_never_logged_or_leaked(tmp_path, monkeypatch, caplog) -> None:
    secret_key = "nvd-secret-api-key-999"
    monkeypatch.setenv("NVD_API_KEY", secret_key)
    db_file = str(tmp_path / "cve_key.db")

    seen_headers: list[dict] = []

    def fail_get(url: str, params: dict, headers: dict, timeout: float):
        seen_headers.append(dict(headers))
        raise RuntimeError(f"failed with {secret_key}")

    with patch("scanner.cve_lookup.requests.get", side_effect=fail_get):
        with caplog.at_level(logging.DEBUG):
            res = lookup_cves_for_tech_stack(
                [{"name": "Nginx", "category": "Web Server", "version": "1.22.1"}],
                db_path=db_file,
            )

    assert seen_headers[0]["apiKey"] == secret_key
    assert secret_key not in caplog.text
    assert all(secret_key not in err for err in res["errors"])
    assert all(secret_key not in note for note in res["notes"])


def test_sqlite_cve_cache_hit_and_ttl_expiry(tmp_path) -> None:
    db_file = str(tmp_path / "cve_cache.db")
    vuln = _nvd_vuln("CVE-2021-23017", 8.1, "nginx", "nginx", version_end_excluding="1.21.0")
    tech = [{"name": "Nginx", "category": "Web Server", "version": "1.20.0"}]

    with patch("scanner.cve_lookup.requests.get", return_value=_mock_nvd_response([vuln])) as mock_get:
        first = lookup_cves_for_tech_stack(tech, db_path=db_file)
        second = lookup_cves_for_tech_stack(tech, db_path=db_file)

    assert mock_get.call_count == 1
    assert first["matches"][0]["from_cache"] is False
    assert second["matches"][0]["from_cache"] is True
    assert second["matches"][0]["cves"][0]["cve_id"] == "CVE-2021-23017"

    # Expire cache timestamp beyond 7 days -> must re-query
    init_db(db_file)
    old_ts = (datetime.now(timezone.utc) - timedelta(days=8)).isoformat()
    with sqlite3.connect(db_file) as conn:
        conn.execute("UPDATE cve_cache SET fetched_at = ?", (old_ts,))

    assert get_cached_cves("nginx", "nginx", "1.20.0", ttl_days=7, db_path=db_file) is None
    with patch("scanner.cve_lookup.requests.get", return_value=_mock_nvd_response([vuln])) as mock_get_again:
        third = lookup_cves_for_tech_stack(tech, db_path=db_file)
    assert mock_get_again.call_count == 1
    assert third["matches"][0]["from_cache"] is False


def test_per_tech_top_n_and_total_deduction_caps() -> None:
    many_cves = [
        {
            "cve_id": f"CVE-2020-000{i}",
            "cvss_score": 9.8 if i < 3 else 8.0,
            "description": "High/Critical CVE",
            "nvd_url": f"https://nvd.nist.gov/vuln/detail/CVE-2020-000{i}",
            "cpe": "cpe:2.3:a:jquery:jquery:1.12.4:*:*:*:*:*:*:*",
            "tech_name": "jQuery",
            "tech_version": "1.12.4",
        }
        for i in range(9)
    ]

    scored = score_posture(
        {
            "http_tls": {
                "https_supported": True,
                "cert_status": "valid",
                "headers": {
                    "Strict-Transport-Security": "max-age=31536000",
                    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
                    "X-Content-Type-Options": "nosniff",
                    "Referrer-Policy": "strict-origin-when-cross-origin",
                },
            },
            "cve_results": {
                "cve_lookup_status": "ok",
                "matches": [
                    {
                        "tech_name": "jQuery",
                        "version": "1.12.4",
                        "cves": many_cves,
                    }
                ],
            },
        }
    )

    cve_findings = [f for f in scored["findings"] if f["category"] == "Known CVEs (NVD)"]
    assert len(cve_findings) == MAX_CVES_PER_TECH
    assert sum(f["points_deducted"] for f in cve_findings) == MAX_CVE_TOTAL_DEDUCTION
    assert scored["posture_score"] == 60


def test_skip_cve_flag_in_cli_and_api(tmp_path, monkeypatch) -> None:
    monkeypatch.delenv("POSTURE_API_KEY", raising=False)
    with patch("cli.run_scan", return_value={"hostname": "example.com", "target": "https://example.com", "scanned_at": "now", "score": {"posture_score": 100, "grade": "A", "risk_level": "Low", "exposure_risk_score": 0, "findings_count": 0, "findings": []}, "dns": {}, "whois": {}, "open_ports": [], "tech_stack": [], "http_tls": {}}) as mock_cli_run:
        rc = cli.main(["example.com", "--authorized", "--skip-cve", "--no-save", "--format", "json"])
    assert rc == 0
    assert mock_cli_run.call_args.kwargs["skip_cve"] is True

    test_app = app_module.create_app(db_path=str(tmp_path / "skip_cve.db"))
    client = test_app.test_client()
    with patch("app.run_scan", return_value={"scan_id": 1, "hostname": "example.com", "cve_lookup_status": "skipped"}) as mock_api_run:
        resp = client.post("/api/scan", json={"target": "example.com", "authorized": True, "skip_cve": True})
    assert resp.status_code == 200
    assert mock_api_run.call_args.kwargs["skip_cve"] is True
