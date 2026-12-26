"""Unit tests for passive DNS-based SPF, DKIM, and DMARC checks."""

from __future__ import annotations

import sqlite3
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import dns.exception
import dns.resolver

import app as app_module
import cli
from scanner.db import get_scan, save_scan
from scanner.email_auth import COMMON_DKIM_SELECTORS, collect_email_auth
from scanner.runner import render_markdown_report, run_scan
from scanner.scorer import MAX_EMAIL_AUTH_TOTAL_DEDUCTION, score_posture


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


def _mock_dns_answer(records: list[str], *, quoted: bool = False) -> list:
    if quoted:
        return [SimpleNamespace(to_text=lambda val=r: f'"{val}"') for r in records]
    return [SimpleNamespace(to_text=lambda val=r: val) for r in records]


def _make_dns_resolver(
    *,
    mx: list[str] | Exception | None = None,
    apex_txt: list[str] | Exception | None = None,
    dmarc_txt: list[str] | Exception | None = None,
    dkim_map: dict[str, list[str] | Exception] | None = None,
) -> MagicMock:
    def fake_resolve(qname: str, rdtype: str):
        if qname == "example.com" and rdtype == "MX":
            if isinstance(mx, Exception):
                raise mx
            if not mx:
                raise dns.resolver.NoAnswer()
            return _mock_dns_answer(mx)

        if qname == "example.com" and rdtype == "TXT":
            if isinstance(apex_txt, Exception):
                raise apex_txt
            if not apex_txt:
                raise dns.resolver.NoAnswer()
            return _mock_dns_answer(apex_txt, quoted=True)

        if qname == "_dmarc.example.com" and rdtype == "TXT":
            if isinstance(dmarc_txt, Exception):
                raise dmarc_txt
            if not dmarc_txt:
                raise dns.resolver.NoAnswer()
            return _mock_dns_answer(dmarc_txt, quoted=True)

        if rdtype == "TXT" and qname.endswith("._domainkey.example.com"):
            selector = qname.split("._domainkey.", 1)[0]
            entry = (dkim_map or {}).get(selector)
            if isinstance(entry, Exception):
                raise entry
            if entry:
                return _mock_dns_answer(entry, quoted=True)
            raise dns.resolver.NXDOMAIN()

        raise dns.resolver.NoAnswer()

    resolver = MagicMock()
    resolver.resolve.side_effect = fake_resolve
    return resolver


def test_clean_spf_minus_all_plus_dmarc_reject_and_dkim_produces_no_findings() -> None:
    resolver = _make_dns_resolver(
        mx=["10 mail.example.com."],
        apex_txt=["v=spf1 include:_spf.example.net -all"],
        dmarc_txt=["v=DMARC1; p=reject; sp=reject; pct=100; rua=mailto:dmarc@example.com"],
        dkim_map={"google": ["v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A"]},
    )

    with patch("scanner.email_auth.create_public_resolver", return_value=resolver):
        res = collect_email_auth("example.com")

    assert res["email_auth_status"] == "ok"
    assert res["does_not_send_mail"] is False
    assert res["spf"]["policy"] == "strict"
    assert res["spf"]["dns_lookup_count"] == 1
    assert res["dmarc"]["policy"] == "reject"
    assert res["dmarc"]["subdomain_policy"] == "reject"
    assert res["dmarc"]["pct"] == 100
    assert res["dmarc"]["rua"] == ["mailto:dmarc@example.com"]
    assert res["dkim"]["selectors_found"] == [
        {
            "selector": "google",
            "fqdn": "google._domainkey.example.com",
            "record": "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A",
            "key_type": "rsa",
            "revoked": False,
        }
    ]
    assert res["findings"] == []

    scored = score_posture({**_clean_scan_baseline(), "email_auth": res})
    assert scored["posture_score"] == 100
    assert scored["findings"] == []

    # Clean result still appears in the Markdown report as a passing check
    md = render_markdown_report(
        {
            "hostname": "example.com",
            "target": "https://example.com",
            "scanned_at": "2026-12-22T00:00:00+00:00",
            "score": scored,
            "email_auth_status": "ok",
            "email_auth": res,
        }
    )
    assert "## Email Authentication (SPF, DKIM, DMARC)" in md
    assert "Passing check: no email authentication deductions." in md


def test_spf_plus_all_scores_critical() -> None:
    spf_txt = "v=spf1 ip4:203.0.113.0/24 +all"
    resolver = _make_dns_resolver(
        mx=["10 mail.example.com."],
        apex_txt=[spf_txt],
        dmarc_txt=["v=DMARC1; p=reject; rua=mailto:dmarc@example.com"],
        dkim_map={"default": ["v=DKIM1; k=rsa; p=ABC"]},
    )

    with patch("scanner.email_auth.create_public_resolver", return_value=resolver):
        res = collect_email_auth("example.com")

    scored = score_posture({**_clean_scan_baseline(), "email_auth": res})
    assert scored["posture_score"] == 75
    assert len(scored["findings"]) == 1
    finding = scored["findings"][0]
    assert finding["rule_id"] == "EMAIL_SPF_PERMISSIVE"
    assert finding["severity"] == "Critical"
    assert finding["points_deducted"] == 25
    assert spf_txt in finding["evidence"]
    assert "-all" in finding["remediation"]

    # Bare "all" without qualifier also defaults to +all under RFC 7208
    bare_resolver = _make_dns_resolver(
        mx=["10 mail.example.com."],
        apex_txt=["v=spf1 all"],
        dmarc_txt=["v=DMARC1; p=reject; rua=mailto:dmarc@example.com"],
        dkim_map={"default": ["v=DKIM1; k=rsa; p=ABC"]},
    )
    with patch("scanner.email_auth.create_public_resolver", return_value=bare_resolver):
        bare_res = collect_email_auth("example.com")
    assert any(f["rule_id"] == "EMAIL_SPF_PERMISSIVE" and f["severity"] == "Critical" for f in bare_res["findings"])


def test_two_spf_records_flags_multiple() -> None:
    spf1 = "v=spf1 include:_spf.google.com -all"
    spf2 = "v=spf1 include:spf.protection.outlook.com -all"
    resolver = _make_dns_resolver(
        mx=["10 mail.example.com."],
        apex_txt=[spf1, spf2],
        dmarc_txt=["v=DMARC1; p=reject; rua=mailto:dmarc@example.com"],
        dkim_map={"selector1": ["v=DKIM1; k=rsa; p=XYZ"]},
    )

    with patch("scanner.email_auth.create_public_resolver", return_value=resolver):
        res = collect_email_auth("example.com")

    scored = score_posture({**_clean_scan_baseline(), "email_auth": res})
    rules = {f["rule_id"]: f for f in scored["findings"]}
    assert set(rules) == {"EMAIL_SPF_MULTIPLE"}
    assert rules["EMAIL_SPF_MULTIPLE"]["severity"] == "High"
    assert rules["EMAIL_SPF_MULTIPLE"]["points_deducted"] == 10
    assert spf1 in rules["EMAIL_SPF_MULTIPLE"]["evidence"]
    assert spf2 in rules["EMAIL_SPF_MULTIPLE"]["evidence"]


def test_eleven_include_mechanisms_triggers_lookup_limit() -> None:
    includes = " ".join(f"include:s{i}.example.net" for i in range(1, 12))
    spf_txt = f"v=spf1 {includes} -all"
    resolver = _make_dns_resolver(
        mx=["10 mail.example.com."],
        apex_txt=[spf_txt],
        dmarc_txt=["v=DMARC1; p=reject; rua=mailto:dmarc@example.com"],
        dkim_map={"default": ["v=DKIM1; k=rsa; p=XYZ"]},
    )

    with patch("scanner.email_auth.create_public_resolver", return_value=resolver):
        res = collect_email_auth("example.com")

    assert res["spf"]["dns_lookup_count"] == 11
    scored = score_posture({**_clean_scan_baseline(), "email_auth": res})
    rules = {f["rule_id"]: f for f in scored["findings"]}
    assert set(rules) == {"EMAIL_SPF_LOOKUP_LIMIT"}
    assert rules["EMAIL_SPF_LOOKUP_LIMIT"]["severity"] == "Medium"
    assert rules["EMAIL_SPF_LOOKUP_LIMIT"]["points_deducted"] == 5
    assert spf_txt in rules["EMAIL_SPF_LOOKUP_LIMIT"]["evidence"]

    # Mixed mechanisms totaling exactly 10 (include, a, mx, ptr, exists, redirect) must NOT trigger limit
    ten_txt = (
        "v=spf1 include:a.ex include:b.ex include:c.ex include:d.ex include:e.ex "
        "a a:host.ex mx ptr exists:%{i}.rbl.ex -all"
    )
    ten_resolver = _make_dns_resolver(
        mx=["10 mail.example.com."],
        apex_txt=[ten_txt],
        dmarc_txt=["v=DMARC1; p=reject; rua=mailto:dmarc@example.com"],
        dkim_map={"default": ["v=DKIM1; k=rsa; p=XYZ"]},
    )
    with patch("scanner.email_auth.create_public_resolver", return_value=ten_resolver):
        ten_res = collect_email_auth("example.com")
    assert ten_res["spf"]["dns_lookup_count"] == 10
    assert ten_res["findings"] == []


def test_null_mx_and_no_mx_with_no_auth_produce_no_mail_findings() -> None:
    # RFC 7505 Null MX with no SPF or DMARC
    null_mx_resolver = _make_dns_resolver(mx=["0 ."], apex_txt=[], dmarc_txt=[])
    with patch("scanner.email_auth.create_public_resolver", return_value=null_mx_resolver):
        res_null_mx = collect_email_auth("example.com")

    assert res_null_mx["null_mx"] is True
    assert res_null_mx["does_not_send_mail"] is True
    assert res_null_mx["findings"] == []
    scored_null = score_posture({**_clean_scan_baseline(), "email_auth": res_null_mx})
    assert scored_null["posture_score"] == 100
    assert scored_null["findings"] == []

    # No MX and no SPF or DMARC -> also marked does_not_send_mail with no findings
    no_mx_resolver = _make_dns_resolver(mx=[], apex_txt=[], dmarc_txt=[])
    with patch("scanner.email_auth.create_public_resolver", return_value=no_mx_resolver):
        res_no_mx = collect_email_auth("example.com")
    assert res_no_mx["null_mx"] is False
    assert res_no_mx["does_not_send_mail"] is True
    assert res_no_mx["findings"] == []


def test_dmarc_policies_and_remaining_findings_rules() -> None:
    # p=none -> EMAIL_DMARC_MONITOR_ONLY (-5) + missing rua -> EMAIL_DMARC_NO_REPORTING (0)
    dmarc_none = "v=DMARC1; p=none"
    res_none_dns = _make_dns_resolver(
        mx=["10 mail.example.com."],
        apex_txt=["v=spf1 ~all"],
        dmarc_txt=[dmarc_none],
        dkim_map={},
    )
    with patch("scanner.email_auth.create_public_resolver", return_value=res_none_dns):
        res_none = collect_email_auth("example.com")

    assert res_none["dkim"]["note"] == "no DKIM selector found among common names."
    assert len(res_none["dkim"]["checked_selectors"]) == len(COMMON_DKIM_SELECTORS)
    scored_none = score_posture({**_clean_scan_baseline(), "email_auth": res_none})
    rules = {f["rule_id"]: f for f in scored_none["findings"]}
    assert set(rules) == {
        "EMAIL_SPF_SOFTFAIL",
        "EMAIL_DMARC_MONITOR_ONLY",
        "EMAIL_DMARC_NO_REPORTING",
        "EMAIL_DKIM_NOT_FOUND",
    }
    assert rules["EMAIL_DMARC_MONITOR_ONLY"]["severity"] == "Medium"
    assert rules["EMAIL_DMARC_MONITOR_ONLY"]["points_deducted"] == 5
    assert dmarc_none in rules["EMAIL_DMARC_MONITOR_ONLY"]["evidence"]
    assert rules["EMAIL_SPF_SOFTFAIL"]["severity"] == "Low"
    assert rules["EMAIL_SPF_SOFTFAIL"]["points_deducted"] == 2
    assert rules["EMAIL_DMARC_NO_REPORTING"]["severity"] == "Info"
    assert rules["EMAIL_DMARC_NO_REPORTING"]["points_deducted"] == 0
    assert rules["EMAIL_DKIM_NOT_FOUND"]["severity"] == "Info"
    assert rules["EMAIL_DKIM_NOT_FOUND"]["points_deducted"] == 0

    # p=quarantine with pct=50 -> EMAIL_DMARC_PARTIAL (-2), full pct=100 -> no finding
    partial_dns = _make_dns_resolver(
        mx=["10 mail.example.com."],
        apex_txt=["v=spf1 -all"],
        dmarc_txt=["v=DMARC1; p=quarantine; pct=50; rua=mailto:dmarc@example.com"],
        dkim_map={"k1": ["v=DKIM1; k=rsa; p=KEY"]},
    )
    with patch("scanner.email_auth.create_public_resolver", return_value=partial_dns):
        res_partial = collect_email_auth("example.com")
    assert [f["rule_id"] for f in res_partial["findings"]] == ["EMAIL_DMARC_PARTIAL"]
    assert res_partial["findings"][0]["points_deducted"] == 2

    full_quarantine_dns = _make_dns_resolver(
        mx=["10 mail.example.com."],
        apex_txt=["v=spf1 -all"],
        dmarc_txt=["v=DMARC1; p=quarantine; pct=100; rua=mailto:dmarc@example.com"],
        dkim_map={"k1": ["v=DKIM1; k=rsa; p=KEY"]},
    )
    with patch("scanner.email_auth.create_public_resolver", return_value=full_quarantine_dns):
        res_full_q = collect_email_auth("example.com")
    assert res_full_q["findings"] == []

    # Domain sends mail (has MX) but misses both SPF and DMARC -> -10 + -10
    missing_both_dns = _make_dns_resolver(
        mx=["10 mail.example.com."],
        apex_txt=[],
        dmarc_txt=[],
        dkim_map={"default": ["v=DKIM1; p=KEY"]},
    )
    with patch("scanner.email_auth.create_public_resolver", return_value=missing_both_dns):
        res_missing = collect_email_auth("example.com")
    missing_rules = {f["rule_id"]: f for f in res_missing["findings"]}
    assert set(missing_rules) == {"EMAIL_SPF_MISSING", "EMAIL_DMARC_MISSING"}
    assert missing_rules["EMAIL_SPF_MISSING"]["severity"] == "High"
    assert missing_rules["EMAIL_SPF_MISSING"]["points_deducted"] == 10
    assert missing_rules["EMAIL_DMARC_MISSING"]["severity"] == "High"
    assert missing_rules["EMAIL_DMARC_MISSING"]["points_deducted"] == 10

    # Category cap bounds total email_auth deduction at MAX_EMAIL_AUTH_TOTAL_DEDUCTION
    capped_score = score_posture(
        {
            **_clean_scan_baseline(),
            "email_auth": {
                "email_auth_status": "ok",
                "domain": "example.com",
                "does_not_send_mail": False,
                "spf": {
                    "status": "ok",
                    "records": ["v=spf1 " + " ".join(f"include:x{i}.net" for i in range(11)) + " +all"],
                    "record": "v=spf1 " + " ".join(f"include:x{i}.net" for i in range(11)) + " +all",
                    "terminal_mechanism": "+all",
                    "all_qualifier": "+",
                    "dns_lookup_count": 11,
                },
                "dmarc": {"status": "missing", "records": [], "record": None},
                "dkim": {"status": "ok", "selectors_found": [{"selector": "default"}]},
            },
        }
    )
    email_deduction = sum(f["points_deducted"] for f in capped_score["findings"])
    assert email_deduction <= MAX_EMAIL_AUTH_TOTAL_DEDUCTION


def test_dmarc_timeout_records_note_and_returns_spf_and_dkim_without_raising() -> None:
    resolver = _make_dns_resolver(
        mx=["10 mail.example.com."],
        apex_txt=["v=spf1 -all"],
        dmarc_txt=dns.exception.Timeout("DMARC query timed out"),
        dkim_map={"selector1": ["v=DKIM1; k=ed25519; p=PUBKEY"]},
    )

    with patch("scanner.email_auth.create_public_resolver", return_value=resolver):
        res = collect_email_auth("example.com")

    assert res["email_auth_status"] == "partial"
    assert res["spf"]["status"] == "ok"
    assert res["spf"]["policy"] == "strict"
    assert res["dmarc"]["status"] == "unavailable"
    assert len(res["dkim"]["selectors_found"]) == 1
    assert res["dkim"]["selectors_found"][0]["selector"] == "selector1"
    assert res["dkim"]["selectors_found"][0]["key_type"] == "ed25519"
    assert any("dmarc" in note.lower() and "timed out" in note.lower() for note in res["notes"])
    # Timeout on _dmarc must NOT falsely emit EMAIL_DMARC_MISSING
    assert not any(f["rule_id"] == "EMAIL_DMARC_MISSING" for f in res["findings"])


def test_ip_literal_skips_email_auth_with_note() -> None:
    with patch("scanner.email_auth.create_public_resolver") as mock_resolver:
        res = collect_email_auth("93.184.216.34", is_ip=True)

    mock_resolver.assert_not_called()
    assert res["email_auth_status"] == "skipped_ip"
    assert any("ip literal" in note.lower() for note in res["notes"])
    assert res["findings"] == []


def test_sqlite_roundtrip_and_migration_preserve_email_auth(tmp_path) -> None:
    db_file = str(tmp_path / "email_auth_roundtrip.db")
    resolver = _make_dns_resolver(
        mx=["10 mail.example.com."],
        apex_txt=["v=spf1 +all"],
        dmarc_txt=["v=DMARC1; p=none"],
        dkim_map={"mail": ["v=DKIM1; k=rsa; p=ABC"]},
    )
    with patch("scanner.email_auth.create_public_resolver", return_value=resolver):
        email_res = collect_email_auth("example.com")

    score = score_posture({**_clean_scan_baseline(), "email_auth": email_res})
    full_payload = {
        "target": "https://example.com",
        "hostname": "example.com",
        "domain": "example.com",
        "scanned_at": "2026-12-22T12:00:00+00:00",
        "dns": {"records": {"A": ["93.184.216.34"], "AAAA": [], "MX": ["10 mail.example.com."], "NS": [], "TXT": [], "CNAME": []}, "subdomains": []},
        "whois": {"days_until_expiration": 180, "dnssec_status": "signed", "error": None},
        "tech_stack": [],
        "http_tls": _clean_scan_baseline()["http_tls"],
        "open_ports": [],
        "passive_checks": _clean_scan_baseline()["passive_checks"],
        "email_auth_status": email_res["email_auth_status"],
        "email_auth": email_res,
        "score": score,
        "errors": [],
    }
    scan_id = save_scan(full_payload, db_path=db_file)
    loaded = get_scan(scan_id, db_path=db_file)
    assert loaded is not None
    assert loaded["email_auth_status"] == "ok"
    assert loaded["email_auth"]["spf"]["terminal_mechanism"] == "+all"
    assert loaded["email_auth"]["dmarc"]["policy"] == "none"
    assert loaded["email_auth"]["dkim"]["selectors_found"][0]["selector"] == "mail"
    assert any(f["rule_id"] == "EMAIL_SPF_PERMISSIVE" for f in loaded["score"]["findings"])

    # Also verify _SCANS_TABLE_MIGRATIONS adds email_auth columns to a legacy scans table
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
    migrated_id = save_scan(full_payload, db_path=legacy_db)
    migrated = get_scan(migrated_id, db_path=legacy_db)
    assert migrated is not None
    assert migrated["email_auth_status"] == "ok"
    assert migrated["email_auth"]["spf"]["all_qualifier"] == "+"


def test_cli_api_and_runner_skip_email_auth_integration(tmp_path, monkeypatch) -> None:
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
            "email_auth_status": "skipped",
            "email_auth": {"email_auth_status": "skipped"},
        },
    ) as mock_cli_run:
        rc = cli.main(["example.com", "--authorized", "--skip-email-auth", "--no-save", "--format", "json"])
    assert rc == 0
    assert mock_cli_run.call_args.kwargs["skip_email_auth"] is True

    test_app = app_module.create_app(db_path=str(tmp_path / "skip_email.db"))
    client = test_app.test_client()
    with patch(
        "app.run_scan",
        return_value={"scan_id": 1, "hostname": "example.com", "email_auth_status": "skipped"},
    ) as mock_api_run:
        resp = client.post("/api/scan", json={"target": "example.com", "authorized": True, "skip_email_auth": True})
    assert resp.status_code == 200
    assert mock_api_run.call_args.kwargs["skip_email_auth"] is True

    # Verify runner integrates email_auth in parallel pool and skips DNS when skip_email_auth=True
    with (
        patch("scanner.runner.collect_dns_recon", return_value={"records": {"A": ["93.184.216.34"], "AAAA": [], "MX": [], "NS": [], "TXT": [], "CNAME": []}, "subdomains": [], "errors": []}),
        patch("scanner.runner.collect_whois", return_value={"days_until_expiration": 180, "dnssec_status": "signed", "error": None}),
        patch("scanner.runner.inspect_http_and_tls", return_value={**_clean_scan_baseline()["http_tls"], "html_snippet": "", "set_cookies": [], "notes": []}),
        patch("scanner.runner.check_common_ports", return_value={"checked_ports": [443], "open_ports": [], "errors": []}),
        patch("scanner.runner.run_passive_checks", return_value={"cookies": [], "exposed_paths": [], "notes": []}),
        patch("scanner.runner.lookup_cves_for_tech_stack", return_value={"cve_lookup_status": "ok", "matches": [], "notes": [], "errors": []}),
        patch("scanner.runner.check_subdomain_takeovers", return_value={"takeover_check_status": "skipped_no_subdomains", "checked_count": 0, "candidates": [], "notes": [], "errors": []}),
        patch("scanner.runner.collect_caa", return_value={"caa_status": "skipped", "notes": [], "errors": []}),
        patch("scanner.runner.collect_hsts_preload", return_value={"hsts_preload_status": "skipped", "list_status": "unknown", "notes": [], "errors": []}),
        patch("scanner.runner.collect_breach_leak", return_value={"breach_leak_status": "skipped", "notes": [], "errors": []}),
        patch("scanner.email_auth.create_public_resolver") as mock_email_res,
    ):
        skipped_res = run_scan("example.com", authorized=True, save_to_db=False, skip_email_auth=True)
    mock_email_res.assert_not_called()
    assert skipped_res["email_auth_status"] == "skipped"
