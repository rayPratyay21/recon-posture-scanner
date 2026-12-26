"""Unit tests for passive subdomain takeover detection, scoring, persistence, and CLI/API flags."""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import dns.exception
import dns.resolver
import requests

import app as app_module
import cli
from scanner.db import get_scan, save_scan
from scanner.runner import render_markdown_report, run_scan
from scanner.scorer import MAX_TAKEOVER_TOTAL_DEDUCTION, TAKEOVER_POINTS_PER_CANDIDATE, score_posture
from scanner.takeover_check import _TAKEOVER_FINGERPRINTS, check_subdomain_takeovers, match_takeover_fingerprint


def _clean_scan_baseline() -> dict:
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
        "whois": {"days_until_expiration": 180, "dnssec_status": "signed"},
        "tech_stack": [],
        "passive_checks": {"cookies": [], "exposed_paths": []},
        "open_ports": [],
    }


def _mock_dns_answer(values: list[str]) -> MagicMock:
    ans = MagicMock()
    rdatas = [SimpleNamespace(to_text=lambda v=val: v) for val in values]
    ans.__iter__.return_value = iter(rdatas)
    return ans


def _mock_http_response(status_code: int, body: str, url: str = "https://example.com/") -> MagicMock:
    resp = MagicMock()
    resp.status_code = status_code
    resp.url = url
    resp.encoding = "utf-8"
    resp.iter_content.return_value = iter([body.encode("utf-8")])
    return resp


def test_fingerprint_table_is_curated_and_boundary_safe() -> None:
    assert 15 <= len(_TAKEOVER_FINGERPRINTS) <= 25
    assert match_takeover_fingerprint("my-docs.github.io.")["service"] == "GitHub Pages"
    assert match_takeover_fingerprint("evil-github.io") is None
    assert match_takeover_fingerprint("edge.custom-cdn.example.net") is None


def test_cname_matches_known_service_plus_nxdomain_is_flagged() -> None:
    def fake_resolve(qname: str, rdtype: str):
        if qname == "old-docs.example.com" and rdtype == "CNAME":
            return _mock_dns_answer(["stale-docs.github.io."])
        if qname == "stale-docs.github.io" and rdtype == "A":
            raise dns.resolver.NXDOMAIN()
        raise dns.resolver.NoAnswer()

    fake_resolver = MagicMock()
    fake_resolver.resolve.side_effect = fake_resolve

    with (
        patch("scanner.takeover_check.create_public_resolver", return_value=fake_resolver),
        patch("scanner.takeover_check.requests.get") as mock_get,
    ):
        res = check_subdomain_takeovers(["old-docs.example.com"])

    mock_get.assert_not_called()
    assert res["takeover_check_status"] == "ok"
    assert res["checked_count"] == 1
    assert len(res["candidates"]) == 1
    cand = res["candidates"][0]
    assert cand["subdomain"] == "old-docs.example.com"
    assert cand["cname"] == "stale-docs.github.io"
    assert cand["service"] == "GitHub Pages"
    assert cand["signal"] == "nxdomain"
    assert cand["nxdomain"] is True

    scored = score_posture({**_clean_scan_baseline(), "takeover_results": res})
    assert scored["posture_score"] == 100 - TAKEOVER_POINTS_PER_CANDIDATE
    finding = scored["findings"][0]
    assert finding["severity"] == "High"
    assert finding["points_deducted"] == TAKEOVER_POINTS_PER_CANDIDATE
    assert finding["category"] == "Subdomain Takeover"
    assert "GitHub Pages" in finding["evidence"]
    assert "There isn't a GitHub Pages site here" in finding["evidence"]
    assert "fingerprint-based heuristic" in finding["evidence"].lower()
    assert "manually verified" in finding["evidence"].lower()
    assert "remove the dangling dns cname record" in finding["remediation"].lower()


def test_cname_matches_known_service_plus_http_fingerprint_is_flagged() -> None:
    def fake_resolve(qname: str, rdtype: str):
        if qname == "shop.example.com" and rdtype == "CNAME":
            return _mock_dns_answer(["oldshop.myshopify.com."])
        if qname == "oldshop.myshopify.com" and rdtype == "A":
            return _mock_dns_answer(["23.227.38.65"])
        if qname == "app.example.com" and rdtype == "CNAME":
            return _mock_dns_answer(["deadapp.herokuapp.com."])
        if qname == "deadapp.herokuapp.com" and rdtype == "A":
            return _mock_dns_answer(["54.225.100.10"])
        raise dns.resolver.NoAnswer()

    fake_resolver = MagicMock()
    fake_resolver.resolve.side_effect = fake_resolve

    def fake_get(url: str, **kwargs):
        if url == "https://shop.example.com/":
            return _mock_http_response(404, "Sorry, this shop is currently unavailable.", url=url)
        if url == "https://app.example.com/":
            # Simulate unclaimed custom domain failing TLS hostname check, falling back to HTTP
            raise requests.exceptions.SSLError("hostname mismatch *.herokuapp.com")
        if url == "http://app.example.com/":
            return _mock_http_response(404, "<html><title>No such app</title></html>", url=url)
        raise AssertionError(f"Unexpected URL: {url}")

    with (
        patch("scanner.takeover_check.create_public_resolver", return_value=fake_resolver),
        patch("scanner.takeover_check.requests.get", side_effect=fake_get),
    ):
        res = check_subdomain_takeovers(["shop.example.com", "app.example.com"])

    assert res["takeover_check_status"] == "ok"
    assert res["checked_count"] == 2
    by_sub = {c["subdomain"]: c for c in res["candidates"]}
    assert set(by_sub) == {"app.example.com", "shop.example.com"}
    assert by_sub["shop.example.com"]["service"] == "Shopify"
    assert by_sub["shop.example.com"]["signal"] == "http_fingerprint"
    assert by_sub["shop.example.com"]["http_status"] == 404
    assert by_sub["app.example.com"]["service"] == "Heroku"
    assert by_sub["app.example.com"]["signal"] == "http_fingerprint"
    assert by_sub["app.example.com"]["matched_url"] == "http://app.example.com/"


def test_cname_matches_known_service_but_resolves_normally_is_not_flagged() -> None:
    def fake_resolve(qname: str, rdtype: str):
        if qname == "docs.example.com" and rdtype == "CNAME":
            return _mock_dns_answer(["active-org.github.io."])
        if qname == "active-org.github.io" and rdtype == "A":
            return _mock_dns_answer(["185.199.108.153"])
        raise dns.resolver.NoAnswer()

    fake_resolver = MagicMock()
    fake_resolver.resolve.side_effect = fake_resolve

    with (
        patch("scanner.takeover_check.create_public_resolver", return_value=fake_resolver),
        patch(
            "scanner.takeover_check.requests.get",
            return_value=_mock_http_response(200, "<html><body><h1>Active Documentation</h1></body></html>"),
        ),
    ):
        res = check_subdomain_takeovers(["docs.example.com"])

    assert res["takeover_check_status"] == "ok"
    assert res["checked_count"] == 1
    assert res["candidates"] == []

    scored = score_posture({**_clean_scan_baseline(), "takeover_results": res})
    assert scored["posture_score"] == 100
    assert scored["findings"] == []


def test_unmatched_cname_is_skipped_without_extra_dns_or_http_calls() -> None:
    calls: list[tuple[str, str]] = []

    def fake_resolve(qname: str, rdtype: str):
        calls.append((qname, rdtype))
        if qname == "cdn.example.com" and rdtype == "CNAME":
            return _mock_dns_answer(["edge.custom-provider.example.net."])
        if qname == "lookalike.example.com" and rdtype == "CNAME":
            return _mock_dns_answer(["not-github.io."])
        raise dns.resolver.NoAnswer()

    fake_resolver = MagicMock()
    fake_resolver.resolve.side_effect = fake_resolve

    with (
        patch("scanner.takeover_check.create_public_resolver", return_value=fake_resolver),
        patch("scanner.takeover_check.requests.get") as mock_get,
    ):
        res = check_subdomain_takeovers(["cdn.example.com", "lookalike.example.com"])

    mock_get.assert_not_called()
    assert calls == [("cdn.example.com", "CNAME"), ("lookalike.example.com", "CNAME")]
    assert res["takeover_check_status"] == "ok"
    assert res["candidates"] == []


def test_empty_subdomains_distinguishes_enumeration_failure_from_none_found() -> None:
    failed = check_subdomain_takeovers([], dns_errors=["crt.sh request timed out (5s limit)"])
    assert failed["takeover_check_status"] == "skipped_enumeration_failed"
    assert failed["candidates"] == []
    assert any("enumeration failed" in note.lower() for note in failed["notes"])

    no_subs = check_subdomain_takeovers([], dns_errors=["DNS: Using public resolvers directly."])
    assert no_subs["takeover_check_status"] == "skipped_no_subdomains"
    assert no_subs["candidates"] == []

    # Verify full run_scan wiring when crt.sh timed out
    with (
        patch(
            "scanner.runner.collect_dns_recon",
            return_value={
                "records": {"A": ["93.184.216.34"], "AAAA": [], "MX": [], "NS": [], "TXT": [], "CNAME": []},
                "subdomains": [],
                "errors": ["crt.sh request timed out (5s limit)"],
            },
        ),
        patch("scanner.runner.collect_whois", return_value={"days_until_expiration": 180, "dnssec_status": "signed", "error": None}),
        patch("scanner.runner.inspect_http_and_tls", return_value={**_clean_scan_baseline()["http_tls"], "html_snippet": "", "set_cookies": [], "notes": []}),
        patch("scanner.runner.check_common_ports", return_value={"checked_ports": [80, 443], "open_ports": [], "errors": []}),
        patch("scanner.runner.run_passive_checks", return_value={"cookies": [], "exposed_paths": [], "notes": []}),
        patch("scanner.runner.lookup_cves_for_tech_stack", return_value={"cve_lookup_status": "ok", "matches": [], "notes": [], "errors": []}),
        patch("scanner.runner.collect_email_auth", return_value={"email_auth_status": "skipped", "does_not_send_mail": False, "spf": {"status": "skipped"}, "dmarc": {"status": "skipped"}, "dkim": {"status": "skipped", "selectors_found": []}, "notes": [], "errors": []}),
        patch("scanner.runner.collect_caa", return_value={"caa_status": "skipped", "notes": [], "errors": []}),
        patch("scanner.runner.collect_hsts_preload", return_value={"hsts_preload_status": "skipped", "list_status": "unknown", "notes": [], "errors": []}),
        patch("scanner.runner.collect_breach_leak", return_value={"breach_leak_status": "skipped", "notes": [], "errors": []}),
    ):
        scan_result = run_scan("example.com", authorized=True, save_to_db=False)

    assert scan_result["takeover_check_status"] == "skipped_enumeration_failed"
    assert any("enumeration failed" in err.lower() for err in scan_result["errors"])
    md = render_markdown_report(scan_result)
    assert "skipped_enumeration_failed" in md


def test_per_subdomain_timeout_and_error_isolation_continues_scan() -> None:
    def fake_resolve(qname: str, rdtype: str):
        if qname == "dnstimeout.example.com" and rdtype == "CNAME":
            raise dns.exception.Timeout("DNS timed out")
        if qname == "httptimeout.example.com" and rdtype == "CNAME":
            return _mock_dns_answer(["slow-bucket.s3.amazonaws.com."])
        if qname == "slow-bucket.s3.amazonaws.com" and rdtype == "A":
            return _mock_dns_answer(["52.216.10.20"])
        if qname == "vuln.example.com" and rdtype == "CNAME":
            return _mock_dns_answer(["missing-bucket.s3.amazonaws.com."])
        if qname == "missing-bucket.s3.amazonaws.com" and rdtype == "A":
            return _mock_dns_answer(["52.216.10.21"])
        if qname == "healthy.example.com" and rdtype == "CNAME":
            return _mock_dns_answer(["edge.fastly.net."])
        if qname == "edge.fastly.net" and rdtype == "A":
            return _mock_dns_answer(["151.101.1.57"])
        raise dns.resolver.NoAnswer()

    fake_resolver = MagicMock()
    fake_resolver.resolve.side_effect = fake_resolve

    def fake_get(url: str, **kwargs):
        if "httptimeout.example.com" in url:
            raise requests.Timeout("HTTP read timed out")
        if "vuln.example.com" in url:
            return _mock_http_response(404, "<Error><Code>NoSuchBucket</Code></Error>", url=url)
        if "healthy.example.com" in url:
            return _mock_http_response(200, "<html>Welcome</html>", url=url)
        raise AssertionError(f"Unexpected URL: {url}")

    with (
        patch("scanner.takeover_check.create_public_resolver", return_value=fake_resolver),
        patch("scanner.takeover_check.requests.get", side_effect=fake_get),
    ):
        res = check_subdomain_takeovers(
            ["dnstimeout.example.com", "httptimeout.example.com", "vuln.example.com", "healthy.example.com"]
        )

    assert res["takeover_check_status"] == "partial"
    assert res["checked_count"] == 4
    assert len(res["candidates"]) == 1
    assert res["candidates"][0]["subdomain"] == "vuln.example.com"
    assert res["candidates"][0]["service"] == "AWS S3"
    assert len(res["errors"]) == 2
    assert any("2 of 4 subdomain(s) failed or timed out" in note for note in res["notes"])


def test_private_ip_resolution_blocks_http_probe_unless_allowed() -> None:
    def fake_resolve(qname: str, rdtype: str):
        if qname == "internal.example.com" and rdtype == "CNAME":
            return _mock_dns_answer(["internal-app.github.io."])
        if qname == "internal-app.github.io" and rdtype == "A":
            return _mock_dns_answer(["169.254.169.254"])
        raise dns.resolver.NoAnswer()

    fake_resolver = MagicMock()
    fake_resolver.resolve.side_effect = fake_resolve

    with (
        patch("scanner.takeover_check.create_public_resolver", return_value=fake_resolver),
        patch("scanner.takeover_check.requests.get") as mock_get,
    ):
        res = check_subdomain_takeovers(["internal.example.com"], allow_private=False)

    mock_get.assert_not_called()
    assert res["candidates"] == []
    assert any("private/reserved IP" in err for err in res["errors"])


def test_scorer_caps_multiple_takeover_candidates_and_runner_persists_to_sqlite(tmp_path) -> None:
    many_candidates = [
        {
            "subdomain": f"sub{i}.example.com",
            "cname": f"stale{i}.github.io",
            "service": "GitHub Pages",
            "cname_suffix": "github.io",
            "signature": "There isn't a GitHub Pages site here",
            "signal": "nxdomain",
            "nxdomain": True,
            "http_status": None,
            "matched_url": None,
        }
        for i in range(5)
    ]

    scored = score_posture(
        {
            **_clean_scan_baseline(),
            "takeover_results": {"takeover_check_status": "ok", "checked_count": 5, "candidates": many_candidates},
        }
    )
    takeover_findings = [f for f in scored["findings"] if f["category"] == "Subdomain Takeover"]
    assert len(takeover_findings) == 5
    assert all(f["severity"] == "High" for f in takeover_findings)
    assert sum(f["points_deducted"] for f in takeover_findings) == MAX_TAKEOVER_TOTAL_DEDUCTION
    assert scored["posture_score"] == 100 - MAX_TAKEOVER_TOTAL_DEDUCTION
    assert any("category cap" in f["evidence"].lower() for f in takeover_findings)

    # DB save/load roundtrip preserves takeover fields
    db_file = str(tmp_path / "takeover_roundtrip.db")
    payload = {
        "target": "https://example.com",
        "hostname": "example.com",
        "domain": "example.com",
        "scanned_at": "2026-12-22T00:00:00+00:00",
        "dns": {"records": {"A": [], "AAAA": [], "MX": [], "NS": [], "TXT": [], "CNAME": []}, "subdomains": ["sub0.example.com"]},
        "whois": _clean_scan_baseline()["whois"],
        "tech_stack": [],
        "http_tls": _clean_scan_baseline()["http_tls"],
        "open_ports": [],
        "passive_checks": _clean_scan_baseline()["passive_checks"],
        "cve_lookup_status": "ok",
        "cve_results": {"cve_lookup_status": "ok", "matches": [], "notes": [], "errors": []},
        "takeover_check_status": "ok",
        "takeover_results": {"takeover_check_status": "ok", "checked_count": 1, "candidates": many_candidates[:1], "notes": [], "errors": []},
        "score": scored,
        "errors": [],
    }
    scan_id = save_scan(payload, db_path=db_file)
    loaded = get_scan(scan_id, db_path=db_file)
    assert loaded is not None
    assert loaded["takeover_check_status"] == "ok"
    assert loaded["takeover_results"]["candidates"][0]["subdomain"] == "sub0.example.com"


def test_all_subdomains_failing_reports_unavailable_and_runner_runs_sequentially() -> None:
    fake_resolver = MagicMock()
    fake_resolver.resolve.side_effect = dns.exception.Timeout("DNS timed out")

    with patch("scanner.takeover_check.create_public_resolver", return_value=fake_resolver):
        res = check_subdomain_takeovers(["a.example.com", "b.example.com"])

    assert res["takeover_check_status"] == "unavailable"
    assert res["checked_count"] == 2
    assert res["candidates"] == []
    assert len(res["errors"]) == 2
    assert any("unavailable" in note.lower() for note in res["notes"])

    # Verify runner sequential order: dns_recon -> takeover_check -> score_posture
    order: list[str] = []

    def fake_dns(*args, **kwargs):
        order.append("dns")
        return {
            "records": {"A": ["93.184.216.34"], "AAAA": [], "MX": [], "NS": [], "TXT": [], "CNAME": []},
            "subdomains": ["docs.example.com"],
            "errors": [],
        }

    def fake_takeover(*args, **kwargs):
        order.append("takeover")
        assert kwargs["subdomains"] == ["docs.example.com"]
        return {"takeover_check_status": "ok", "checked_count": 1, "candidates": [], "notes": [], "errors": []}

    def fake_score(payload):
        order.append("score")
        assert "takeover_results" in payload
        return {
            "posture_score": 100,
            "exposure_risk_score": 0,
            "grade": "A",
            "risk_level": "Low",
            "total_deductions": 0,
            "findings_count": 0,
            "severity_counts": {},
            "cdn_waf_detected": False,
            "findings": [],
        }

    with (
        patch("scanner.runner.collect_dns_recon", side_effect=fake_dns),
        patch("scanner.runner.collect_whois", return_value={"days_until_expiration": 180, "dnssec_status": "signed", "error": None}),
        patch("scanner.runner.inspect_http_and_tls", return_value={**_clean_scan_baseline()["http_tls"], "html_snippet": "", "set_cookies": [], "notes": []}),
        patch("scanner.runner.check_common_ports", return_value={"checked_ports": [80, 443], "open_ports": [], "errors": []}),
        patch("scanner.runner.run_passive_checks", return_value={"cookies": [], "exposed_paths": [], "notes": []}),
        patch("scanner.runner.lookup_cves_for_tech_stack", return_value={"cve_lookup_status": "ok", "matches": [], "notes": [], "errors": []}),
        patch("scanner.runner.check_subdomain_takeovers", side_effect=fake_takeover),
        patch("scanner.runner.collect_email_auth", return_value={"email_auth_status": "skipped", "does_not_send_mail": False, "spf": {"status": "skipped"}, "dmarc": {"status": "skipped"}, "dkim": {"status": "skipped", "selectors_found": []}, "notes": [], "errors": []}),
        patch("scanner.runner.collect_caa", return_value={"caa_status": "skipped", "notes": [], "errors": []}),
        patch("scanner.runner.collect_hsts_preload", return_value={"hsts_preload_status": "skipped", "list_status": "unknown", "notes": [], "errors": []}),
        patch("scanner.runner.collect_breach_leak", return_value={"breach_leak_status": "skipped", "notes": [], "errors": []}),
        patch("scanner.runner.score_posture", side_effect=fake_score),
    ):
        run_scan("example.com", authorized=True, save_to_db=False)

    assert order == ["dns", "takeover", "score"]


def test_skip_takeover_check_flag_in_cli_api_and_runner(tmp_path, monkeypatch) -> None:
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
            "takeover_check_status": "skipped",
            "takeover_results": {"takeover_check_status": "skipped", "checked_count": 0, "candidates": []},
        },
    ) as mock_cli_run:
        rc = cli.main(["example.com", "--authorized", "--skip-takeover-check", "--no-save", "--format", "json"])
    assert rc == 0
    assert mock_cli_run.call_args.kwargs["skip_takeover_check"] is True

    test_app = app_module.create_app(db_path=str(tmp_path / "skip_takeover.db"))
    client = test_app.test_client()
    with patch(
        "app.run_scan",
        return_value={"scan_id": 1, "hostname": "example.com", "takeover_check_status": "skipped"},
    ) as mock_api_run:
        resp = client.post("/api/scan", json={"target": "example.com", "authorized": True, "skip_takeover_check": True})
    assert resp.status_code == 200
    assert mock_api_run.call_args.kwargs["skip_takeover_check"] is True

    # Verify runner passes skip_takeover_check cleanly and respects sequential dependency on dns_recon
    with (
        patch(
            "scanner.runner.collect_dns_recon",
            return_value={
                "records": {"A": ["93.184.216.34"], "AAAA": [], "MX": [], "NS": [], "TXT": [], "CNAME": []},
                "subdomains": ["docs.example.com"],
                "errors": [],
            },
        ),
        patch("scanner.runner.collect_whois", return_value={"days_until_expiration": 180, "dnssec_status": "signed", "error": None}),
        patch("scanner.runner.inspect_http_and_tls", return_value={**_clean_scan_baseline()["http_tls"], "html_snippet": "", "set_cookies": [], "notes": []}),
        patch("scanner.runner.check_common_ports", return_value={"checked_ports": [80, 443], "open_ports": [], "errors": []}),
        patch("scanner.runner.run_passive_checks", return_value={"cookies": [], "exposed_paths": [], "notes": []}),
        patch("scanner.runner.lookup_cves_for_tech_stack", return_value={"cve_lookup_status": "ok", "matches": [], "notes": [], "errors": []}),
        patch("scanner.runner.collect_email_auth", return_value={"email_auth_status": "skipped", "does_not_send_mail": False, "spf": {"status": "skipped"}, "dmarc": {"status": "skipped"}, "dkim": {"status": "skipped", "selectors_found": []}, "notes": [], "errors": []}),
        patch("scanner.runner.collect_caa", return_value={"caa_status": "skipped", "notes": [], "errors": []}),
        patch("scanner.runner.collect_hsts_preload", return_value={"hsts_preload_status": "skipped", "list_status": "unknown", "notes": [], "errors": []}),
        patch("scanner.runner.collect_breach_leak", return_value={"breach_leak_status": "skipped", "notes": [], "errors": []}),
        patch("scanner.takeover_check.create_public_resolver") as mock_res,
    ):
        skipped_res = run_scan("example.com", authorized=True, save_to_db=False, skip_takeover_check=True)
    mock_res.assert_not_called()
    assert skipped_res["takeover_check_status"] == "skipped"
