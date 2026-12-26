"""Unit tests for passive DNS-based CAA (RFC 8659) checks, scoring, persistence, and CLI/API flags."""

from __future__ import annotations

import sqlite3
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import dns.exception
import dns.resolver

import app as app_module
import cli
from scanner.caa_check import (
    apply_crtsh_wildcard_context,
    build_caa_lookup_chain,
    collect_caa,
)
from scanner.db import get_scan, save_scan
from scanner.dns_recon import fetch_crtsh_subdomains, parse_crtsh_payload, parse_crtsh_wildcards
from scanner.runner import render_markdown_report, run_scan
from scanner.scorer import _evaluate_caa, score_posture


def _clean_scan_baseline() -> dict:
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
            },
        },
        "whois": {"days_until_expiration": 180, "dnssec_status": "signed", "error": None},
        "tech_stack": [],
        "passive_checks": {"cookies": [], "exposed_paths": []},
        "open_ports": [],
    }


def _mock_caa_answer(records: list[str]) -> list:
    return [SimpleNamespace(to_text=lambda val=r: val) for r in records]


def _make_caa_resolver(caa_map: dict[str, list[str] | Exception]) -> tuple[MagicMock, list[str]]:
    queried: list[str] = []

    def fake_resolve(qname: str, rdtype: str):
        assert rdtype == "CAA"
        queried.append(qname)
        entry = caa_map.get(qname)
        if isinstance(entry, Exception):
            raise entry
        if entry:
            return _mock_caa_answer(entry)
        raise dns.resolver.NoAnswer()

    resolver = MagicMock()
    resolver.resolve.side_effect = fake_resolve
    return resolver, queried


def test_valid_issue_and_iodef_records_produce_no_findings() -> None:
    resolver, queried = _make_caa_resolver(
        {
            "example.com": [
                '0 issue "letsencrypt.org"',
                '0 iodef "mailto:security@example.com"',
            ]
        }
    )

    with patch("scanner.caa_check.create_public_resolver", return_value=resolver):
        res = collect_caa("example.com")

    assert queried == ["example.com"]
    assert res["caa_status"] == "ok"
    assert res["resolved_domain"] == "example.com"
    assert res["inherited"] is False
    assert len(res["issue"]) == 1
    assert res["issue"][0]["issuer"] == "letsencrypt.org"
    assert len(res["iodef"]) == 1
    assert res["iodef"][0]["value"] == "mailto:security@example.com"

    dns_clean = {"subdomains": ["www.example.com"], "wildcard_certs": [], "crtsh_available": True, "errors": []}
    res = apply_crtsh_wildcard_context(res, dns_clean)
    scored = score_posture({**_clean_scan_baseline(), "caa_results": res, "dns": dns_clean})
    assert scored["posture_score"] == 100
    assert scored["findings"] == []


def test_no_caa_at_subdomain_inherits_from_parent_and_stops_at_public_suffix() -> None:
    resolver, queried = _make_caa_resolver(
        {
            "sub.example.com": dns.resolver.NoAnswer(),
            "example.com": [
                '0 issue "digicert.com"',
                '0 iodef "https://example.com/caa-report"',
            ],
        }
    )

    with patch("scanner.caa_check.create_public_resolver", return_value=resolver):
        res = collect_caa("sub.example.com")

    assert queried == ["sub.example.com", "example.com"]
    assert "com" not in queried
    assert res["caa_status"] == "ok"
    assert res["domain"] == "sub.example.com"
    assert res["resolved_domain"] == "example.com"
    assert res["inherited"] is True
    assert res["checked_domains"] == ["sub.example.com", "example.com"]

    scored = score_posture({**_clean_scan_baseline(), "caa_results": res})
    assert not any(f["rule_id"] == "CAA_MISSING" for f in scored["findings"])
    assert scored["findings"] == []
    assert scored["posture_score"] == 100

    # Multi-label public suffix chain stops before co.uk
    assert build_caa_lookup_chain("a.b.example.co.uk") == [
        "a.b.example.co.uk",
        "b.example.co.uk",
        "example.co.uk",
    ]
    resolver_uk, queried_uk = _make_caa_resolver(
        {
            "a.b.example.co.uk": dns.resolver.NXDOMAIN(),
            "b.example.co.uk": dns.resolver.NoAnswer(),
            "example.co.uk": ['0 issue "letsencrypt.org"', '0 iodef "mailto:sec@example.co.uk"'],
        }
    )
    with patch("scanner.caa_check.create_public_resolver", return_value=resolver_uk):
        res_uk = collect_caa("a.b.example.co.uk")
    assert queried_uk == ["a.b.example.co.uk", "b.example.co.uk", "example.co.uk"]
    assert "co.uk" not in queried_uk
    assert res_uk["resolved_domain"] == "example.co.uk"
    assert res_uk["inherited"] is True

    # Full run_scan passes hostname so subdomain inherits parent CAA
    with (
        patch("scanner.runner.collect_dns_recon", return_value={"records": {"A": ["93.184.216.34"], "AAAA": [], "MX": [], "NS": [], "TXT": [], "CNAME": []}, "subdomains": ["sub.example.com"], "wildcard_certs": [], "crtsh_available": True, "errors": []}),
        patch("scanner.runner.collect_whois", return_value={"days_until_expiration": 180, "dnssec_status": "signed", "error": None}),
        patch("scanner.runner.inspect_http_and_tls", return_value={**_clean_scan_baseline()["http_tls"], "html_snippet": "", "set_cookies": [], "notes": []}),
        patch("scanner.runner.check_common_ports", return_value={"checked_ports": [443], "open_ports": [], "errors": []}),
        patch("scanner.runner.run_passive_checks", return_value={"cookies": [], "exposed_paths": [], "notes": []}),
        patch("scanner.runner.lookup_cves_for_tech_stack", return_value={"cve_lookup_status": "ok", "matches": [], "notes": [], "errors": []}),
        patch("scanner.runner.check_subdomain_takeovers", return_value={"takeover_check_status": "ok", "checked_count": 1, "candidates": [], "notes": [], "errors": []}),
        patch("scanner.runner.collect_email_auth", return_value={"email_auth_status": "skipped", "does_not_send_mail": False, "spf": {"status": "skipped"}, "dmarc": {"status": "skipped"}, "dkim": {"status": "skipped", "selectors_found": []}, "notes": [], "errors": []}),
        patch("scanner.runner.collect_hsts_preload", return_value={"hsts_preload_status": "skipped", "list_status": "unknown", "notes": [], "errors": []}),
        patch("scanner.runner.collect_breach_leak", return_value={"breach_leak_status": "skipped", "notes": [], "errors": []}),
        patch("scanner.caa_check.create_public_resolver", return_value=_make_caa_resolver({"sub.example.com": dns.resolver.NoAnswer(), "example.com": ['0 issue "digicert.com"', '0 iodef "mailto:sec@example.com"']})[0]),
    ):
        full_scan = run_scan("sub.example.com", authorized=True, save_to_db=False)
    assert full_scan["caa_status"] == "ok"
    assert full_scan["caa_results"]["resolved_domain"] == "example.com"
    assert full_scan["caa_results"]["inherited"] is True
    assert full_scan["score"]["posture_score"] == 100
    assert not any(f["rule_id"] == "CAA_MISSING" for f in full_scan["score"]["findings"])


def test_no_caa_anywhere_triggers_caa_missing_low() -> None:
    resolver, queried = _make_caa_resolver(
        {
            "sub.example.com": dns.resolver.NoAnswer(),
            "example.com": dns.resolver.NoAnswer(),
        }
    )

    with patch("scanner.caa_check.create_public_resolver", return_value=resolver):
        res = collect_caa("sub.example.com")

    assert queried == ["sub.example.com", "example.com"]
    assert res["caa_status"] == "ok"
    assert res["resolved_domain"] is None

    scored = score_posture({**_clean_scan_baseline(), "caa_results": res})
    assert scored["posture_score"] == 97
    assert len(scored["findings"]) == 1
    finding = scored["findings"][0]
    assert finding["rule_id"] == "CAA_MISSING"
    assert finding["severity"] == "Low"
    assert finding["points_deducted"] == 3
    assert '0 issue "letsencrypt.org"' in finding["remediation"]


def test_issue_deny_all_triggers_caa_deny_all_info_zero_points() -> None:
    deny_record = '0 issue ";"'
    resolver, _ = _make_caa_resolver({"example.com": [deny_record]})

    with patch("scanner.caa_check.create_public_resolver", return_value=resolver):
        res = collect_caa("example.com")

    assert res["deny_all"] is True
    scored = score_posture({**_clean_scan_baseline(), "caa_results": res})
    assert scored["posture_score"] == 100
    assert len(scored["findings"]) == 1
    finding = scored["findings"][0]
    assert finding["rule_id"] == "CAA_DENY_ALL"
    assert finding["severity"] == "Info"
    assert finding["points_deducted"] == 0
    assert deny_record in finding["evidence"]


def test_unknown_tag_with_critical_flag_triggers_medium_finding() -> None:
    crit_record = '128 customtag "strict-mode"'
    non_crit_record = '0 othertag "ignored"'
    resolver, _ = _make_caa_resolver(
        {
            "example.com": [
                '0 issue "letsencrypt.org"',
                '0 iodef "mailto:security@example.com"',
                crit_record,
                non_crit_record,
            ]
        }
    )

    with patch("scanner.caa_check.create_public_resolver", return_value=resolver):
        res = collect_caa("example.com")

    assert len(res["unknown_critical_tags"]) == 1
    assert res["unknown_critical_tags"][0]["tag"] == "customtag"
    assert len(res["unknown_non_critical_tags"]) == 1

    scored = score_posture({**_clean_scan_baseline(), "caa_results": res})
    assert scored["posture_score"] == 95
    assert len(scored["findings"]) == 1
    finding = scored["findings"][0]
    assert finding["rule_id"] == "CAA_UNKNOWN_CRITICAL_TAG"
    assert finding["severity"] == "Medium"
    assert finding["points_deducted"] == 5
    assert crit_record in finding["evidence"]
    assert non_crit_record not in finding["evidence"]


def test_malformed_record_triggers_caa_malformed_while_valid_records_still_parse() -> None:
    bad_tag_rec = '0 bad_tag "ca.example"'
    bad_syntax_rec = '0 issue "unclosed'
    valid_issue = '0 issue "letsencrypt.org"'
    valid_iodef = '0 iodef "mailto:security@example.com"'
    resolver, _ = _make_caa_resolver(
        {"example.com": [valid_issue, bad_tag_rec, valid_iodef, bad_syntax_rec]}
    )

    with patch("scanner.caa_check.create_public_resolver", return_value=resolver):
        res = collect_caa("example.com")

    assert res["caa_status"] == "ok"
    assert len(res["malformed_records"]) == 2
    assert len(res["issue"]) == 1
    assert res["issue"][0]["issuer"] == "letsencrypt.org"
    assert len(res["iodef"]) == 1
    assert res["iodef"][0]["value"] == "mailto:security@example.com"

    scored = score_posture({**_clean_scan_baseline(), "caa_results": res})
    assert scored["posture_score"] == 95
    rules = {f["rule_id"]: f for f in scored["findings"]}
    assert set(rules) == {"CAA_MALFORMED"}
    assert rules["CAA_MALFORMED"]["severity"] == "Medium"
    assert rules["CAA_MALFORMED"]["points_deducted"] == 5
    assert bad_tag_rec in rules["CAA_MALFORMED"]["evidence"]
    assert bad_syntax_rec in rules["CAA_MALFORMED"]["evidence"]


def test_missing_iodef_and_wildcard_rule_and_crtsh_unavailable_note() -> None:
    issue_record = '0 issue "letsencrypt.org"'
    resolver, _ = _make_caa_resolver({"example.com": [issue_record]})

    with patch("scanner.caa_check.create_public_resolver", return_value=resolver):
        base_res = collect_caa("example.com")

    # 1) crt.sh payload with *. entry triggers CAA_NO_WILDCARD_RULE (-2) + CAA_NO_REPORTING (0)
    mock_crt_entries = [{"name_value": "*.example.com\nwww.example.com"}]
    assert parse_crtsh_payload(mock_crt_entries, "example.com") == ["example.com", "www.example.com"]
    assert parse_crtsh_wildcards(mock_crt_entries, "example.com") == ["*.example.com"]

    with patch("scanner.dns_recon.requests.get") as mock_get:
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = mock_crt_entries
        mock_get.return_value = mock_resp
        crt_res = fetch_crtsh_subdomains("example.com")

    dns_with_wildcard = {
        "subdomains": crt_res["subdomains"],
        "wildcard_certs": crt_res["wildcard_certs"],
        "crtsh_available": True,
        "errors": [],
    }
    res_wc = apply_crtsh_wildcard_context({**base_res, "notes": list(base_res["notes"])}, dns_with_wildcard)
    scored_wc = score_posture({**_clean_scan_baseline(), "caa_results": res_wc, "dns": dns_with_wildcard})
    rules_wc = {f["rule_id"]: f for f in scored_wc["findings"]}
    assert set(rules_wc) == {"CAA_NO_WILDCARD_RULE", "CAA_NO_REPORTING"}
    assert rules_wc["CAA_NO_WILDCARD_RULE"]["severity"] == "Low"
    assert rules_wc["CAA_NO_WILDCARD_RULE"]["points_deducted"] == 2
    assert issue_record in rules_wc["CAA_NO_WILDCARD_RULE"]["evidence"]
    assert "*.example.com" in rules_wc["CAA_NO_WILDCARD_RULE"]["evidence"]
    assert rules_wc["CAA_NO_REPORTING"]["severity"] == "Info"
    assert rules_wc["CAA_NO_REPORTING"]["points_deducted"] == 0
    assert issue_record in rules_wc["CAA_NO_REPORTING"]["evidence"]
    assert scored_wc["posture_score"] == 98

    # 2) crt.sh unavailable -> skip CAA_NO_WILDCARD_RULE and add a collector note saying so
    dns_unavailable = {
        "subdomains": [],
        "wildcard_certs": [],
        "crtsh_available": False,
        "errors": ["crt.sh request timed out (5s limit)"],
    }
    res_unavail = apply_crtsh_wildcard_context({**base_res, "notes": list(base_res["notes"])}, dns_unavailable)
    assert any("CAA_NO_WILDCARD_RULE" in note and "crt.sh" in note.lower() for note in res_unavail["notes"])
    scored_unavail = score_posture({**_clean_scan_baseline(), "caa_results": res_unavail, "dns": dns_unavailable})
    assert {f["rule_id"] for f in scored_unavail["findings"]} == {"CAA_NO_REPORTING"}
    assert scored_unavail["posture_score"] == 100

    # 3) Direct 2-arg _evaluate_caa(caa_result, findings) call works cleanly
    direct_findings = []
    _evaluate_caa(res_wc, direct_findings)
    assert {f.rule_id for f in direct_findings} == {"CAA_NO_WILDCARD_RULE", "CAA_NO_REPORTING"}


def test_dns_timeout_records_note_and_raises_no_exception() -> None:
    timeout_exc = dns.resolver.LifetimeTimeout(
        timeout=3.0,
        errors=[
            ("Do53:1.1.1.1@53", False, 53, dns.exception.Timeout("timed out"), None),
        ],
    )
    resolver, _ = _make_caa_resolver({"example.com": timeout_exc})

    with patch("scanner.caa_check.create_public_resolver", return_value=resolver):
        res = collect_caa("example.com")

    assert res["caa_status"] == "unavailable"
    assert res["resolved_domain"] is None
    assert any("timed out" in note.lower() for note in res["notes"])
    # Timeout must NOT falsely trigger CAA_MISSING
    scored = score_posture({**_clean_scan_baseline(), "caa_results": res})
    assert scored["findings"] == []
    assert scored["posture_score"] == 100


def test_ip_literal_target_skips_with_note() -> None:
    with patch("scanner.caa_check.create_public_resolver") as mock_resolver:
        res_flag = collect_caa("93.184.216.34", is_ip=True)
        res_inferred = collect_caa("2001:db8::1")

    mock_resolver.assert_not_called()
    for res in (res_flag, res_inferred):
        assert res["caa_status"] == "skipped_ip"
        assert any("ip literal" in note.lower() for note in res["notes"])
        scored = score_posture({**_clean_scan_baseline(), "caa_results": res})
        assert scored["findings"] == []


def test_sqlite_roundtrip_and_migration_preserve_caa_results(tmp_path) -> None:
    db_file = str(tmp_path / "caa_roundtrip.db")
    resolver, _ = _make_caa_resolver(
        {
            "sub.example.com": dns.resolver.NoAnswer(),
            "example.com": ['0 issue "letsencrypt.org"', '128 customtag "strict"'],
        }
    )

    with patch("scanner.caa_check.create_public_resolver", return_value=resolver):
        caa_res = collect_caa("sub.example.com")

    score = score_posture({**_clean_scan_baseline(), "caa_results": caa_res})
    full_payload = {
        "target": "https://sub.example.com",
        "hostname": "sub.example.com",
        "domain": "example.com",
        "scanned_at": "2026-12-22T12:00:00+00:00",
        "dns": {"records": {"A": ["93.184.216.34"], "AAAA": [], "MX": [], "NS": [], "TXT": [], "CNAME": []}, "subdomains": []},
        "whois": {"days_until_expiration": 180, "dnssec_status": "signed", "error": None},
        "tech_stack": [],
        "http_tls": _clean_scan_baseline()["http_tls"],
        "open_ports": [],
        "passive_checks": _clean_scan_baseline()["passive_checks"],
        "caa_status": caa_res["caa_status"],
        "caa_results": caa_res,
        "score": score,
        "errors": [],
    }
    scan_id = save_scan(full_payload, db_path=db_file)
    loaded = get_scan(scan_id, db_path=db_file)
    assert loaded is not None
    assert loaded["caa_status"] == "ok"
    assert loaded["caa_results"]["resolved_domain"] == "example.com"
    assert loaded["caa_results"]["inherited"] is True
    assert loaded["caa_results"]["issue"][0]["issuer"] == "letsencrypt.org"
    assert loaded["caa_results"]["unknown_critical_tags"][0]["tag"] == "customtag"
    assert {f["rule_id"] for f in loaded["score"]["findings"]} == {
        "CAA_UNKNOWN_CRITICAL_TAG",
        "CAA_NO_REPORTING",
    }

    # Verify _SCANS_TABLE_MIGRATIONS adds caa columns to an older scans table
    legacy_db = str(tmp_path / "legacy_caa.db")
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
    assert migrated["caa_status"] == "ok"
    assert migrated["caa_results"]["resolved_domain"] == "example.com"


def test_cli_api_markdown_and_runner_skip_caa_integration(tmp_path, monkeypatch) -> None:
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
            "caa_status": "skipped",
            "caa_results": {"caa_status": "skipped"},
        },
    ) as mock_cli_run:
        rc = cli.main(["example.com", "--authorized", "--skip-caa", "--no-save", "--format", "json"])
    assert rc == 0
    assert mock_cli_run.call_args.kwargs["skip_caa"] is True

    test_app = app_module.create_app(db_path=str(tmp_path / "skip_caa.db"))
    client = test_app.test_client()
    with patch(
        "app.run_scan",
        return_value={"scan_id": 1, "hostname": "example.com", "caa_status": "skipped"},
    ) as mock_api_run:
        resp = client.post("/api/scan", json={"target": "example.com", "authorized": True, "skip_caa": True})
    assert resp.status_code == 200
    assert mock_api_run.call_args.kwargs["skip_caa"] is True

    with (
        patch("scanner.runner.collect_dns_recon", return_value={"records": {"A": ["93.184.216.34"], "AAAA": [], "MX": [], "NS": [], "TXT": [], "CNAME": []}, "subdomains": [], "wildcard_certs": [], "crtsh_available": True, "errors": []}),
        patch("scanner.runner.collect_whois", return_value={"days_until_expiration": 180, "dnssec_status": "signed", "error": None}),
        patch("scanner.runner.inspect_http_and_tls", return_value={**_clean_scan_baseline()["http_tls"], "html_snippet": "", "set_cookies": [], "notes": []}),
        patch("scanner.runner.check_common_ports", return_value={"checked_ports": [443], "open_ports": [], "errors": []}),
        patch("scanner.runner.run_passive_checks", return_value={"cookies": [], "exposed_paths": [], "notes": []}),
        patch("scanner.runner.lookup_cves_for_tech_stack", return_value={"cve_lookup_status": "ok", "matches": [], "notes": [], "errors": []}),
        patch("scanner.runner.check_subdomain_takeovers", return_value={"takeover_check_status": "skipped_no_subdomains", "checked_count": 0, "candidates": [], "notes": [], "errors": []}),
        patch("scanner.runner.collect_email_auth", return_value={"email_auth_status": "skipped", "does_not_send_mail": False, "spf": {"status": "skipped"}, "dmarc": {"status": "skipped"}, "dkim": {"status": "skipped", "selectors_found": []}, "notes": [], "errors": []}),
        patch("scanner.runner.collect_hsts_preload", return_value={"hsts_preload_status": "skipped", "list_status": "unknown", "notes": [], "errors": []}),
        patch("scanner.runner.collect_breach_leak", return_value={"breach_leak_status": "skipped", "notes": [], "errors": []}),
        patch("scanner.caa_check.create_public_resolver") as mock_caa_res,
    ):
        skipped_res = run_scan("example.com", authorized=True, save_to_db=False, skip_caa=True)
    mock_caa_res.assert_not_called()
    assert skipped_res["caa_status"] == "skipped"

    md = render_markdown_report(
        {
            "hostname": "example.com",
            "target": "https://example.com",
            "scanned_at": "2026-12-22T00:00:00+00:00",
            "score": {"posture_score": 100, "grade": "A", "risk_level": "Low", "exposure_risk_score": 0, "findings_count": 0, "findings": []},
            "caa_status": "ok",
            "caa_results": {
                "caa_status": "ok",
                "resolved_domain": "example.com",
                "inherited": False,
                "issue": [{"value": "letsencrypt.org"}],
                "issuewild": [],
                "iodef": [{"value": "mailto:sec@example.com"}],
            },
        }
    )
    assert "## CAA (Certification Authority Authorization)" in md
    assert "Passing check: no CAA findings." in md


def test_run_scan_end_to_end_caa_rules_and_overall_score_cap() -> None:
    base_http = {**_clean_scan_baseline()["http_tls"], "html_snippet": "", "set_cookies": [], "notes": []}

    # 1) Domain with no CAA record scores Low CAA_MISSING (-3)
    with (
        patch("scanner.runner.collect_dns_recon", return_value={"records": {"A": ["93.184.216.34"], "AAAA": [], "MX": [], "NS": [], "TXT": [], "CNAME": []}, "subdomains": [], "wildcard_certs": [], "crtsh_available": True, "errors": []}),
        patch("scanner.runner.collect_whois", return_value={"days_until_expiration": 180, "dnssec_status": "signed", "error": None}),
        patch("scanner.runner.inspect_http_and_tls", return_value=base_http),
        patch("scanner.runner.check_common_ports", return_value={"checked_ports": [443], "open_ports": [], "errors": []}),
        patch("scanner.runner.run_passive_checks", return_value={"cookies": [], "exposed_paths": [], "notes": []}),
        patch("scanner.runner.lookup_cves_for_tech_stack", return_value={"cve_lookup_status": "ok", "matches": [], "notes": [], "errors": []}),
        patch("scanner.runner.check_subdomain_takeovers", return_value={"takeover_check_status": "skipped_no_subdomains", "checked_count": 0, "candidates": [], "notes": [], "errors": []}),
        patch("scanner.runner.collect_email_auth", return_value={"email_auth_status": "skipped", "does_not_send_mail": False, "spf": {"status": "skipped"}, "dmarc": {"status": "skipped"}, "dkim": {"status": "skipped", "selectors_found": []}, "notes": [], "errors": []}),
        patch("scanner.runner.collect_hsts_preload", return_value={"hsts_preload_status": "skipped", "list_status": "unknown", "notes": [], "errors": []}),
        patch("scanner.runner.collect_breach_leak", return_value={"breach_leak_status": "skipped", "notes": [], "errors": []}),
        patch("scanner.caa_check.create_public_resolver", return_value=_make_caa_resolver({})[0]),
    ):
        missing_scan = run_scan("example.com", authorized=True, save_to_db=False)
    assert missing_scan["score"]["posture_score"] == 97
    assert [f["rule_id"] for f in missing_scan["score"]["findings"]] == ["CAA_MISSING"]

    # 2) Domain with issue (no issuewild) + crt.sh failed -> skips CAA_NO_WILDCARD_RULE and records collector note
    with (
        patch("scanner.runner.collect_dns_recon", return_value={"records": {"A": ["93.184.216.34"], "AAAA": [], "MX": [], "NS": [], "TXT": [], "CNAME": []}, "subdomains": [], "wildcard_certs": [], "crtsh_available": False, "errors": ["crt.sh request timed out (5s limit)"]}),
        patch("scanner.runner.collect_whois", return_value={"days_until_expiration": 180, "dnssec_status": "signed", "error": None}),
        patch("scanner.runner.inspect_http_and_tls", return_value=base_http),
        patch("scanner.runner.check_common_ports", return_value={"checked_ports": [443], "open_ports": [], "errors": []}),
        patch("scanner.runner.run_passive_checks", return_value={"cookies": [], "exposed_paths": [], "notes": []}),
        patch("scanner.runner.lookup_cves_for_tech_stack", return_value={"cve_lookup_status": "ok", "matches": [], "notes": [], "errors": []}),
        patch("scanner.runner.check_subdomain_takeovers", return_value={"takeover_check_status": "skipped_enumeration_failed", "checked_count": 0, "candidates": [], "notes": [], "errors": []}),
        patch("scanner.runner.collect_email_auth", return_value={"email_auth_status": "skipped", "does_not_send_mail": False, "spf": {"status": "skipped"}, "dmarc": {"status": "skipped"}, "dkim": {"status": "skipped", "selectors_found": []}, "notes": [], "errors": []}),
        patch("scanner.runner.collect_hsts_preload", return_value={"hsts_preload_status": "skipped", "list_status": "unknown", "notes": [], "errors": []}),
        patch("scanner.runner.collect_breach_leak", return_value={"breach_leak_status": "skipped", "notes": [], "errors": []}),
        patch("scanner.caa_check.create_public_resolver", return_value=_make_caa_resolver({"example.com": ['0 issue "letsencrypt.org"', '0 iodef "mailto:sec@example.com"']})[0]),
    ):
        unavail_scan = run_scan("example.com", authorized=True, save_to_db=False)
    assert unavail_scan["score"]["findings"] == []
    assert any("CAA_NO_WILDCARD_RULE" in err for err in unavail_scan["errors"])

    # 3) Overall score cap clamps posture_score at 0 when CAA deductions combine with severe baseline deductions
    heavy_baseline = _clean_scan_baseline()
    heavy_baseline["http_tls"]["https_supported"] = False
    heavy_baseline["passive_checks"]["exposed_paths"] = [
        {"path": "/.env", "exposed": True, "status_code": 200, "signature_matched": "env"},
        {"path": "/.git/HEAD", "exposed": True, "status_code": 200, "signature_matched": "git"},
    ]
    heavy_baseline["open_ports"] = [{"port": p, "state": "open"} for p in (21, 22, 445)]
    with patch("scanner.caa_check.create_public_resolver", return_value=_make_caa_resolver({"example.com": ['0 bad_tag "x"']})[0]):
        malformed_caa = collect_caa("example.com")
    capped = score_posture({**heavy_baseline, "caa_results": malformed_caa})
    assert capped["posture_score"] == 0
    assert capped["exposure_risk_score"] == 100
    assert any(f["rule_id"] == "CAA_MALFORMED" for f in capped["findings"])

